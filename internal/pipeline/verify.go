package pipeline

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/caelyx/pqsweep/internal/discover"
	"github.com/caelyx/pqsweep/internal/model"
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

	mu     sync.Mutex
	cache  map[string]discover.Lookup
	checks madeUpChecks // from planning, for the same suspect addresses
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
	var l discover.Lookup
	if err := v.wait(ctx); err != nil {
		l = discover.Lookup{Status: model.StatusDNSError, Err: err, Detail: "interrupted"}
	} else {
		l = v.r.Resolve(ctx, host)
	}
	v.cache[host] = l
	return l
}

// replan asks about a name at planning if its answer was intercepted (a
// block-page address, or the answer for names that can't exist) or, for
// a name found by enumeration, is only what made-up names under its
// domain get. It returns the name's jobs, changed as the answer says.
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
	wildcard := len(suspect) == 0 && !n.asserted && n.domain != "" && checks.onlyWildcard(n.domain, l) && len(checks.wildcard[n.domain]) > 0
	if wildcard {
		why = "which names that don't exist under " + n.domain + " get too"
	}
	if len(suspect) == 0 && !wildcard {
		return js
	}
	configured := addrStrings(l.Addrs)
	vl := v.lookup(ctx, n.host)
	if vl.Status == model.StatusNXDomain {
		kept := slices.DeleteFunc(slices.Clone(js), func(j Job) bool { return wildcard || j.Base.Status == model.StatusIntercepted })
		return append(kept, v.nxdomainJobs(n, configured, why, o, checks)...)
	}
	if wildcard {
		return js // an address: wildcard DNS answers there too, which says nothing new
	}
	fresh := v.freshAddrs(vl, suspect, o)
	if len(fresh) == 0 {
		return v.leave(js, vl)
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
// for any name (--all-ips).
func (v *Verifier) freshAddrs(vl discover.Lookup, suspect []Job, o NameOptions) []netip.Addr {
	if vl.Status != "" {
		return nil
	}
	var families []bool // is4 of each intercepted address
	var seen []netip.Addr
	for _, j := range suspect {
		seen = append(seen, j.Endpoint.IP)
		families = append(families, j.Endpoint.IP.Is4())
	}
	var fresh []netip.Addr
	for _, a := range vl.Addrs {
		if !slices.Contains(seen, a) && v.checks.interception(a, o.Scope) == nil && slices.Contains(families, a.Is4()) {
			fresh = append(fresh, a)
		}
	}
	return discover.Select(fresh, o.AllIPs)
}

// leave notes on intercepted jobs what the second resolver said.
func (v *Verifier) leave(js []Job, vl discover.Lookup) []Job {
	note := v.verdict(vl)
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

// verdict says why the second resolver's answer leaves a name intercepted.
func (v *Verifier) verdict(vl discover.Lookup) string {
	switch {
	case vl.Status == model.StatusDNSError && vl.Detail != "":
		return v.server + " gave no answer (" + vl.Detail + ")"
	case vl.Status != "" || len(vl.Addrs) == 0:
		return v.server + " gave no answer"
	}
	return v.server + " gave the same answer"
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
// were intercepted (a shared certificate, or a block page's). It returns
// the records to write as they are (every other record, and names left
// intercepted, with what the second resolver said) and the jobs to run
// instead: an NXDOMAIN record for each port of a name that doesn't exist
// there, and probes of a name's address from the second resolver.
func (v *Verifier) Recheck(ctx context.Context, rs []model.Result, o NameOptions) (now []model.Result, jobs []Job) {
	byName := map[string][]model.Result{}
	var order []string
	for _, r := range rs {
		ic := r.Interception
		if r.Status != model.StatusIntercepted || ic == nil || r.FQDN == nil ||
			(ic.Kind != model.InterceptSharedCert && ic.Kind != model.InterceptCertSignature) {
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
		n := &name{host: host, inputs: first.Inputs, asserted: first.Source == model.SourceInput, source: first.Source, hasPort: map[uint16]bool{}}
		var configured []string
		var suspect []Job
		for _, r := range recs {
			if p := uint16(r.Port); !n.hasPort[p] {
				n.hasPort[p] = true
				n.ports = append(n.ports, p)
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
		if fresh := v.freshAddrs(vl, suspect, o); len(fresh) > 0 {
			moved := nameJobs(n, discover.Lookup{Addrs: fresh, Canonical: vl.Canonical, Resolver: v.name()}, o, v.checks)
			for i := range moved {
				moved[i].Base.DNS.ConfiguredAnswer = configured
			}
			jobs = append(jobs, moved...)
			continue
		}
		note := v.verdict(vl)
		for _, r := range recs {
			ic := *r.Interception
			ic.VerifyDNS = note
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
