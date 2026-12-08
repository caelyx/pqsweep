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
	// planned holds, for each name planned at some address, what Recheck
	// needs to know beyond the records it is given.
	planned map[string]plannedName
}

// plannedName is what planning knew of a name: the configured resolver's
// whole answer, and the addresses its jobs were planned at.
type plannedName struct {
	answer []netip.Addr
	addrs  []netip.Addr
}

// remember notes how a name was planned, for Recheck.
func (v *Verifier) remember(host string, answer []netip.Addr, js []Job) {
	var addrs []netip.Addr
	for _, j := range js {
		if a := j.Endpoint.IP; a.IsValid() && !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.planned == nil {
		v.planned = map[string]plannedName{}
	}
	v.planned[host] = plannedName{answer: answer, addrs: addrs}
}

// suspicion is what is known of a name whose answer looks like a
// substitute, for weighing the second resolver's answer.
type suspicion struct {
	suspect []netip.Addr // the answers that look like a substitute
	others  []netip.Addr // the name's other planned addresses
	typed   bool         // the user typed the name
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
// block-page address, the unspecified address, or the answer for names
// that can't exist), and only then. It returns the name's jobs, changed as
// the answer says.
func (v *Verifier) replan(ctx context.Context, n *name, l discover.Lookup, js []Job, o NameOptions, checks madeUpChecks) []Job {
	s := suspicion{typed: n.typed()}
	why := ""
	var kept []Job
	for _, j := range js {
		if ic := j.Base.Interception; j.Base.Status == model.StatusIntercepted && ic != nil {
			s.suspect = append(s.suspect, j.Endpoint.IP)
			if why == "" {
				why = interceptWhy(ic)
			}
			continue
		}
		kept = append(kept, j)
		if !slices.Contains(s.others, j.Endpoint.IP) {
			s.others = append(s.others, j.Endpoint.IP)
		}
	}
	if len(s.suspect) == 0 {
		return js
	}
	configured := addrStrings(l.Addrs)
	vl := v.lookup(ctx, n.host)
	if vl.Status == model.StatusNXDomain {
		if len(s.others) > 0 {
			return leave(js, v.disagree(s.others))
		}
		return append(kept, v.nxdomainJobs(n, configured, why, o, checks)...)
	}
	fresh := v.freshAddrs(vl, s, o)
	if len(fresh) == 0 {
		note, _ := v.verdict(vl, s, o)
		return leave(js, note)
	}
	moved := nameJobs(n, discover.Lookup{Addrs: fresh, Canonical: vl.Canonical, Resolver: v.name()}, o, checks)
	for i := range moved {
		moved[i].Base.DNS.ConfiguredAnswer = configured
	}
	return append(kept, moved...)
}

// disagree is the note for a name the second resolver says doesn't
// exist, though the configured resolver gave it other addresses that
// aren't suspect. Those keep their records (probed, or out of scope, as
// planned), so the name isn't also reported as nxdomain, which would
// contradict them: which resolver is right isn't known. The suspect
// records stay intercepted, with this note.
func (v *Verifier) disagree(others []netip.Addr) string {
	has := ", which has its own record"
	if len(others) > 1 {
		has = ", which have their own records"
	}
	return v.server + " says no such host, but the configured resolver also answered " + strings.Join(addrStrings(others), ", ") + has
}

// freshAddrs is what the second resolver answered that can replace the
// suspect answer (see unusable), selected as for any name (--all-ips).
func (v *Verifier) freshAddrs(vl discover.Lookup, s suspicion, o NameOptions) []netip.Addr {
	if vl.Status != "" {
		return nil
	}
	var fresh []netip.Addr
	for _, a := range vl.Addrs {
		if v.unusable(a, s, o) == "" {
			fresh = append(fresh, a)
		}
	}
	return discover.Select(fresh, o.AllIPs)
}

// unusable says why a, from the second resolver, can't replace the
// suspect answer; "" if it can. It can't if the name is already planned
// there, nor, for a name the user didn't type, if it is a special-purpose
// address outside --scope: the first resolver's answer wouldn't have been
// probed there either. IPv4-mapped addresses are compared as their IPv4
// form.
func (v *Verifier) unusable(a netip.Addr, s suspicion, o NameOptions) string {
	sameFamily := false
	for _, b := range s.suspect {
		if b.Unmap() == a.Unmap() {
			return "the same answer"
		}
		sameFamily = sameFamily || b.Unmap().Is4() == a.Unmap().Is4()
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
	for _, b := range s.others {
		if b.Unmap() == a.Unmap() {
			return "already planned from the configured resolver's answer"
		}
	}
	if !sameFamily {
		return "only another address family"
	}
	if class, special := scope.SpecialPurpose(a); special && !s.typed && !o.Scope.Contains(a) {
		return assess.Article(class) + " " + class + " address, outside --scope"
	}
	return ""
}

// leave notes on intercepted jobs what the second resolver said.
func leave(js []Job, note string) []Job {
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
func (v *Verifier) verdict(vl discover.Lookup, s suspicion, o NameOptions) (note string, same bool) {
	switch {
	case vl.Status == model.StatusDNSError && vl.Detail != "":
		return v.server + " gave no answer (" + vl.Detail + ")", false
	case vl.Status != "" || len(vl.Addrs) == 0:
		return v.server + " gave no answer", false
	}
	var parts []string
	same = true
	for _, a := range vl.Addrs {
		why := v.unusable(a, s, o)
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
// there (unless the configured resolver gave it another address that was
// probed), and probes of a name's address from the second resolver.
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
		n := newName(host)
		n.inputs = recs[0].Inputs
		var configured []string
		var s suspicion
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
			if a, err := netip.ParseAddr(r.IP); err == nil && !slices.Contains(s.suspect, a) {
				s.suspect = append(s.suspect, a)
			}
		}
		s.typed = n.typed()
		// The records of the name's other addresses were written
		// already; planning knew of them, and of the whole answer.
		v.mu.Lock()
		pn, ok := v.planned[host]
		v.mu.Unlock()
		if ok {
			configured = addrStrings(pn.answer)
			for _, a := range pn.addrs {
				if !slices.Contains(s.suspect, a) {
					s.others = append(s.others, a)
				}
			}
		}
		vl := v.lookup(ctx, host)
		var note string
		same := false
		switch fresh := v.freshAddrs(vl, s, o); {
		case vl.Status == model.StatusNXDomain && len(s.others) == 0:
			jobs = append(jobs, v.nxdomainJobs(n, configured, "probably a block page", o, v.checks)...)
			continue
		case vl.Status == model.StatusNXDomain:
			note = v.disagree(s.others)
		case len(fresh) > 0:
			moved := nameJobs(n, discover.Lookup{Addrs: fresh, Canonical: vl.Canonical, Resolver: v.name()}, o, v.checks)
			for i := range moved {
				moved[i].Base.DNS.ConfiguredAnswer = configured
			}
			jobs = append(jobs, moved...)
			continue
		default:
			note, same = v.verdict(vl, s, o)
		}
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
