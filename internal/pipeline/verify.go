package pipeline

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/discover"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/scope"
)

// VerifyRate is the most --verify-dns lookups per second. Only names that
// look intercepted are asked about, so a low rate costs little (the 111
// names of the sweep that prompted this take about 11 s) and keeps pqsweep
// a light user of a resolver it doesn't run.
const VerifyRate = 10

// Verifier is --verify-dns: a second resolver, asked only about names
// whose answer from the configured resolver looks like a substitute.
// Answers are compared by kind (no such name, some address, the same
// suspect address), never address for address: CDN and geo-balanced names
// legitimately get different addresses from different resolvers.
type Verifier struct {
	r      NameResolver
	server string // "ip:port"
	wait   func(context.Context) error

	mu       sync.Mutex
	cache    map[string]discover.Lookup
	checks   madeUpChecks // from planning, for the same suspect addresses
	failures int          // lookups in a row that got no answer
}

// verifyGiveUp is how many lookups in a row may get no answer before the
// second resolver isn't asked again. Networks that filter DNS often block
// other resolvers too, and each lookup would wait for its timeout.
const verifyGiveUp = 3

// GaveUp reports whether the second resolver stopped being asked.
func (v *Verifier) GaveUp() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.failures >= verifyGiveUp
}

// NewVerifier asks r, which resolves through server ("ip:port"), at most
// VerifyRate times a second.
func NewVerifier(r NameResolver, server string) *Verifier {
	return &Verifier{r: r, server: server, wait: RateLimiter(VerifyRate), cache: map[string]discover.Lookup{}}
}

// ParseVerifyDNS reads --verify-dns: an IP address, or IP:port (port 53
// by default).
func ParseVerifyDNS(s string) (string, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("--verify-dns: %q isn't an IP address or IP:port", s)
	}
	return netip.AddrPortFrom(a, 53).String(), nil
}

// name is how a lookup through the verifier is recorded in dns.resolver.
func (v *Verifier) name() string { return "verify-dns " + v.server }

// lookup asks the second resolver about host, once per run.
func (v *Verifier) lookup(ctx context.Context, host string) discover.Lookup {
	v.mu.Lock()
	defer v.mu.Unlock()
	if l, ok := v.cache[host]; ok {
		return l
	}
	if v.failures >= verifyGiveUp { // nothing is sent, so nothing waits
		l := discover.Lookup{Status: model.StatusDNSError, Detail: fmt.Sprintf("not asked: it failed %d times in a row", verifyGiveUp)}
		v.cache[host] = l
		return l
	}
	if err := v.wait(ctx); err != nil {
		return discover.Lookup{Status: model.StatusDNSError, Err: err, Detail: "interrupted"}
	}
	l := v.r.Resolve(ctx, host)
	if ctx.Err() != nil {
		return discover.Lookup{Status: model.StatusDNSError, Err: ctx.Err(), Detail: "interrupted"}
	}
	if l.Status == model.StatusDNSError {
		v.failures++
	} else {
		v.failures = 0
	}
	v.cache[host] = l
	return l
}

// replan asks about a name at planning if its answer was intercepted (a
// block-page address, or the answer for names that can't exist), and only
// then. It returns the name's jobs, changed as the answer says.
func (v *Verifier) replan(ctx context.Context, n *name, l discover.Lookup, js []Job, o NameOptions, checks madeUpChecks) []Job {
	var suspect []Job
	why := ""
	for _, j := range js {
		if ic := j.Base.Interception; j.Base.Status == model.StatusIntercepted && ic != nil {
			suspect = append(suspect, j)
			if why == "" {
				why = interceptWhy(ic)
			}
		}
	}
	if len(suspect) == 0 {
		return js
	}
	configured := addrStrings(l.Addrs)
	vl := v.lookup(ctx, n.host)
	if vl.Status == model.StatusNXDomain {
		kept := slices.DeleteFunc(slices.Clone(js), func(j Job) bool { return j.Base.Status == model.StatusIntercepted })
		return append(kept, v.nxdomainJobs(n, configured, why, o, checks)...)
	}
	fresh := v.freshAddrs(vl, suspect, n.typed(), o)
	if len(fresh) == 0 {
		return v.leave(js, vl, suspect, n.typed(), o)
	}
	kept := slices.DeleteFunc(slices.Clone(js), func(j Job) bool { return j.Base.Status == model.StatusIntercepted })
	moved := nameJobs(n, discover.Lookup{Addrs: fresh, Canonical: vl.Canonical, Resolver: v.name()}, o, checks)
	for i := range moved {
		moved[i].Base.DNS.ConfiguredAnswer = configured
	}
	return append(kept, moved...)
}

// freshAddrs is what the second resolver answered that isn't a suspect
// address, in the address families that were intercepted, selected as
// for any name (--all-ips). typed is whether the user typed the name.
func (v *Verifier) freshAddrs(vl discover.Lookup, suspect []Job, typed bool, o NameOptions) []netip.Addr {
	if vl.Status != "" {
		return nil
	}
	var fresh []netip.Addr
	for _, a := range vl.Addrs {
		if v.unusable(a, suspect, typed, o) == "" {
			fresh = append(fresh, a)
		}
	}
	return discover.Select(fresh, o.AllIPs)
}

// unusable says why a, from the second resolver, can't replace the
// suspect answer; "" if it can. typed is whether the user typed the name:
// one that wasn't isn't sent to a special-purpose address outside --scope
// on the second resolver's word, as it isn't on the first's. IPv4-mapped
// addresses are compared as their IPv4 form.
func (v *Verifier) unusable(a netip.Addr, suspect []Job, typed bool, o NameOptions) string {
	sameFamily := false
	for _, j := range suspect {
		if j.Endpoint.IP.Unmap() == a.Unmap() {
			return "the same answer"
		}
		sameFamily = sameFamily || j.Endpoint.IP.Unmap().Is4() == a.Unmap().Is4()
	}
	if ic := v.checks.interception(a, o.Scope); ic != nil {
		switch ic.Kind {
		case model.InterceptSinkhole:
			return "the unspecified address"
		case model.InterceptAddrSignature:
			return assess.Article(ic.Product) + " " + ic.Product + " block-page address"
		}
		return "the configured resolver's answer for names that can't exist"
	}
	if !sameFamily {
		return "only another address family"
	}
	if class, special := scope.SpecialPurpose(a); special && !typed && !o.Scope.Contains(a) {
		return assess.Article(class) + " " + class + " address, outside --scope"
	}
	return ""
}

// leave notes on intercepted jobs what the second resolver said.
func (v *Verifier) leave(js []Job, vl discover.Lookup, suspect []Job, typed bool, o NameOptions) []Job {
	note, _ := v.verdict(vl, suspect, typed, o)
	out := slices.Clone(js)
	for i, j := range out {
		if j.Base.Status == model.StatusIntercepted && j.Base.Interception != nil {
			ic := *j.Base.Interception
			ic.VerifyDNS = note
			out[i].Base.Interception = &ic
		}
	}
	return out
}

// verdict says why the second resolver's answer leaves a name
// intercepted, and whether it was the same answer.
func (v *Verifier) verdict(vl discover.Lookup, suspect []Job, typed bool, o NameOptions) (note string, same bool) {
	switch {
	case vl.Status == model.StatusDNSError && vl.Detail != "":
		return v.server + " gave no answer (" + vl.Detail + ")", false
	case vl.Status != "" || len(vl.Addrs) == 0:
		return v.server + " gave no answer", false
	}
	var parts []string
	same = true
	for _, a := range vl.Addrs {
		why := v.unusable(a, suspect, typed, o)
		same = same && why == "the same answer"
		parts = append(parts, a.String()+" ("+why+")")
	}
	if same {
		return v.server + " gave the same answer", true
	}
	return v.server + " answered " + strings.Join(parts, ", ") + ", so it wasn't probed", false
}

// sameSharedCert is the note for a shared-certificate group whose name
// the second resolver gave the same answer for. A filter's block page is
// then the less likely explanation, unless the certificate is a known
// block page's; it isn't ruled out, because a filter on the network path
// can rewrite plain DNS to any resolver.
const sameSharedCert = ", so a default or misconfigured certificate is likelier than a filter (a filter on the network path can rewrite plain DNS too)"

// Leftover is the records of pending, the intercepted records Recheck was
// given, whose name and port got no record in done: the run was cut short
// before their replacement was written. They are written as they were, so
// no name drops out of the results.
func Leftover(pending, done []model.Result) []model.Result {
	type key struct {
		host string
		port int
	}
	got := map[key]bool{}
	for _, r := range done {
		if r.FQDN != nil {
			got[key{*r.FQDN, r.Port}] = true
		}
	}
	var out []model.Result
	for _, r := range pending {
		if r.FQDN == nil || got[key{*r.FQDN, r.Port}] {
			continue
		}
		if r.Interception != nil && r.Interception.VerifyDNS == "" {
			ic := *r.Interception
			ic.VerifyDNS = "interrupted before its answer was used"
			r = intercept(r, ic)
		}
		out = append(out, r)
	}
	return out
}

func (v *Verifier) nxdomainJobs(n *name, configured []string, why string, o NameOptions, checks madeUpChecks) []Job {
	msg := fmt.Sprintf("the configured resolver answered %s (%s); --verify-dns %s says no such host", strings.Join(configured, ", "), why, v.server)
	js := nameJobs(n, discover.Lookup{Status: model.StatusNXDomain, Err: errors.New(msg), Resolver: v.name()}, o, checks)
	for i := range js {
		js[i].Base.DNS.ConfiguredAnswer = configured
	}
	return js
}

// Recheck asks the second resolver about the names the probes showed
// were intercepted (a shared certificate that covers none of them). It returns
// the records to write as they are (every other record, and names left
// intercepted, with what the second resolver said) and the jobs to run
// instead: an NXDOMAIN record for each port of a name that doesn't exist
// there, and probes of a name's address from the second resolver.
func (v *Verifier) Recheck(ctx context.Context, rs []model.Result, o NameOptions) (now []model.Result, jobs []Job) {
	byName := map[string][]model.Result{}
	var order []string
	for _, r := range rs {
		ic := r.Interception
		if r.Status != model.StatusIntercepted || ic == nil || r.FQDN == nil || ic.Kind != model.InterceptSharedCert {
			now = append(now, r)
			continue
		}
		if _, ok := byName[*r.FQDN]; !ok {
			order = append(order, *r.FQDN)
		}
		byName[*r.FQDN] = append(byName[*r.FQDN], r)
	}
	for _, host := range order {
		recs := byName[host]
		first := recs[0]
		n := newName(host)
		n.inputs = first.Inputs
		var configured []string
		var suspect []Job
		for _, r := range recs {
			p := uint16(r.Port)
			if !n.hasPort[p] {
				n.hasPort[p] = true
				n.ports = append(n.ports, p)
			}
			if r.Source == model.SourceInput {
				n.typedOn[p] = true
			} else {
				n.source = r.Source
			}
			if !slices.Contains(configured, r.IP) {
				configured = append(configured, r.IP)
			}
			if a, err := netip.ParseAddr(r.IP); err == nil {
				suspect = append(suspect, Job{Endpoint: model.Endpoint{IP: a}})
			}
		}
		vl := v.lookup(ctx, host)
		if vl.Status == model.StatusNXDomain {
			jobs = append(jobs, v.nxdomainJobs(n, configured, "probably a block page", o, v.checks)...)
			continue
		}
		if fresh := v.freshAddrs(vl, suspect, n.typed(), o); len(fresh) > 0 {
			moved := nameJobs(n, discover.Lookup{Addrs: fresh, Canonical: vl.Canonical, Resolver: v.name()}, o, v.checks)
			for i := range moved {
				moved[i].Base.DNS.ConfiguredAnswer = configured
			}
			jobs = append(jobs, moved...)
			continue
		}
		note, same := v.verdict(vl, suspect, n.typed(), o)
		for _, r := range recs {
			ic := *r.Interception
			ic.VerifyDNS = note
			if same && ic.Product == "" {
				ic.VerifyDNS += sameSharedCert
			}
			now = append(now, intercept(r, ic))
		}
	}
	return now, jobs
}

// interceptWhy says, for an NXDOMAIN from the second resolver, what the
// configured resolver's answer was.
func interceptWhy(ic *model.Interception) string {
	switch ic.Kind {
	case model.InterceptAddrSignature:
		return "a " + ic.Product + " block-page address"
	case model.InterceptAnswersEverything:
		return "which the resolver also gives for names that can't exist"
	case model.InterceptSinkhole:
		return "the unspecified address, a sinkhole filter's answer"
	}
	return "probably a block page"
}

func addrStrings(as []netip.Addr) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return out
}
