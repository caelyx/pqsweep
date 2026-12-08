package pipeline

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/caelyx/pqsweep/internal/discover"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
	"github.com/caelyx/pqsweep/internal/scope"
	"github.com/caelyx/pqsweep/internal/target"
)

// EnumerationTargets returns the domains that will be enumerated, applying
// the scope guard rail: enumeration finds names that may resolve
// to systems the user doesn't own, so it needs --scope or an explicit
// --include-out-of-scope.
func EnumerationTargets(ts []model.Target, noEnum, haveScope, includeOutOfScope bool) ([]string, error) {
	if noEnum {
		return nil, nil
	}
	var domains []string
	for _, t := range ts {
		if t.Kind == model.KindDomain && !slices.Contains(domains, t.Name) {
			domains = append(domains, t.Name)
		}
	}
	if len(domains) > 0 && !haveScope && !includeOutOfScope {
		return nil, errors.New("enumerating domains finds names that may resolve to systems you don't own; " +
			"give --scope with your address ranges, use --include-out-of-scope to probe them anyway, or use --no-enum")
	}
	return domains, nil
}

// ErrTooLarge matches (with errors.Is) a plan refused for its size; it is a
// usage error.
var ErrTooLarge = errors.New("too many endpoints")

// MaxNameEndpoints is the most endpoints PlanNames will plan from names
// (names × ports), whatever --force says: unlike address ranges, name jobs
// are held in memory, at about 4 kB each.
const MaxNameEndpoints = 1 << 18

// CheckPlanned applies --max-hosts to what was actually planned after
// enumeration and resolution: the address endpoints plus the name endpoints
// that will be probed. force lifts it.
func CheckPlanned(addrEndpoints, nameEndpoints, maxHosts uint64, force bool) error {
	total := target.AddSaturating(addrEndpoints, nameEndpoints)
	if force || total <= maxHosts {
		return nil
	}
	return fmt.Errorf("%w: after enumeration and resolution the plan is %d endpoints (addresses × ports, %d of them from names), over --max-hosts %d; raise --max-hosts or use --force to allow it",
		ErrTooLarge, total, nameEndpoints, maxHosts)
}

// ProbeCount is the number of jobs that will actually be probed.
func ProbeCount(jobs []Job) int {
	n := 0
	for _, j := range jobs {
		if j.Base.Status == "" {
			n++
		}
	}
	return n
}

// NameResolver resolves one host name (implemented by discover.Resolver).
type NameResolver interface {
	Resolve(ctx context.Context, host string) discover.Lookup
}

// NameOptions configures PlanNames.
type NameOptions struct {
	Resolver          NameResolver
	Enumerator        discover.Enumerator // nil disables enumeration
	Scope             scope.Set
	Ports             []uint16 // --ports, for targets without an explicit port
	NoEnum            bool     // --no-enum
	IncludeOutOfScope bool     // --include-out-of-scope
	AllIPs            bool     // --all-ips
	// OnResolve, if set, is told how many names are about to be resolved
	// (for the progress display).
	OnResolve func(names int)
	// MadeUpLabel returns a random label for the made-up-name checks
	// (randomLabel if nil).
	MadeUpLabel func() string
	// Warn, if set, receives warnings for the operator.
	Warn func(string)
	// Verify, with --verify-dns, asks a second resolver about names whose
	// answer looks like a substitute.
	Verify *Verifier
}

// name is one host to resolve, merged across every target that produced it.
type name struct {
	host   string
	inputs []string
	// typedOn holds the ports it was typed by the user with (as an FQDN
	// or an enumeration apex): it is asserted on those ports only. On the
	// others it came from enumeration.
	typedOn map[uint16]bool
	source  model.Source // enumerator, for the ports it was found on
	domain  string       // the enumerated domain it was found under, for derived names
	ports   []uint16
	hasPort map[uint16]bool // the ports in ports
}

func newName(host string) *name {
	return &name{host: host, typedOn: map[uint16]bool{}, hasPort: map[uint16]bool{}}
}

// typed reports whether the user typed the name, on any port.
func (n *name) typed() bool { return len(n.typedOn) > 0 }

// sourceOn is the source of the name's records on port p.
func (n *name) sourceOn(p uint16) model.Source {
	if n.typedOn[p] {
		return model.SourceInput
	}
	return n.source
}

// PlanNames turns FQDN and domain targets into jobs:
// domains are enumerated (unless NoEnum) and their apex probed as an FQDN;
// every name is resolved; user-asserted names are probed whatever their
// address, on the ports they were typed with; derived names, and typed
// names on ports only enumeration gave them, are probed only if their
// address is in scope (or IncludeOutOfScope, except at special-purpose
// addresses), and are otherwise emitted as skipped_out_of_scope.
// Unresolvable names are emitted with status nxdomain or dns_error.
func PlanNames(ctx context.Context, ts []model.Target, o NameOptions) ([]Job, error) {
	names := map[string]*name{}
	add := func(host, input string, asserted bool, source model.Source, ports []uint16) {
		n := names[host]
		if n == nil {
			n = newName(host)
			names[host] = n
		}
		if !slices.Contains(n.inputs, input) {
			n.inputs = append(n.inputs, input)
		}
		if !asserted && n.source == "" {
			n.source = source
		}
		for _, p := range ports {
			if !n.hasPort[p] { // a set: -p 1-65535 would make a scan of n.ports quadratic
				n.hasPort[p] = true
				n.ports = append(n.ports, p)
			}
			if asserted {
				n.typedOn[p] = true
			}
		}
	}
	portsFor := func(t model.Target) []uint16 {
		if t.Port != 0 {
			return []uint16{t.Port}
		}
		return o.Ports
	}

	enumerated := map[string][]discover.Name{}
	for _, t := range ts {
		if t.Kind == model.KindAddrs {
			continue
		}
		add(t.Name, t.Input, true, model.SourceInput, portsFor(t))
		if t.Kind != model.KindDomain || o.NoEnum || o.Enumerator == nil {
			continue
		}
		found, done := enumerated[t.Name]
		if !done {
			var err error
			if found, err = o.Enumerator.Enumerate(ctx, t.Name); err != nil {
				return nil, err
			}
			enumerated[t.Name] = found
		}
		for _, n := range found {
			add(n.Host, t.Input, false, n.Source, portsFor(t))
			if names[n.Host].domain == "" {
				names[n.Host].domain = t.Name
			}
		}
	}

	hosts := slices.Sorted(maps.Keys(names))
	var planned uint64
	for _, n := range names {
		planned += uint64(len(n.ports))
	}
	if planned > MaxNameEndpoints {
		return nil, fmt.Errorf("%w: %d names on their ports make %d endpoints, more than the %d that can be planned from names in one run (they are held in memory, and --force doesn't lift this); use fewer ports or split the targets",
			ErrTooLarge, len(names), planned, MaxNameEndpoints)
	}
	if len(hosts) == 0 {
		return nil, nil
	}
	if o.OnResolve != nil {
		o.OnResolve(len(hosts))
	}
	checks := checkMadeUpNames(ctx, o, slices.Sorted(maps.Keys(enumerated)))
	if o.Verify != nil {
		o.Verify.checks = checks
	}
	lookups := make([]discover.Lookup, len(hosts))
	var g errgroup.Group
	g.SetLimit(discover.DefaultConcurrency)
	for i, h := range hosts {
		g.Go(func() error {
			lookups[i] = o.Resolver.Resolve(ctx, h)
			return nil
		})
	}
	g.Wait()

	var jobs []Job
	dropped := map[string]int{}
	for i, h := range hosts {
		n := names[h]
		if !n.typed() && n.source == model.SourceDNSX && checks.onlyWildcard(n.domain, lookups[i]) {
			dropped[n.domain]++ // found only because it resolves, and so does every name there
			continue
		}
		js := nameJobs(n, lookups[i], o, checks)
		if o.Verify != nil {
			js = o.Verify.replan(ctx, n, lookups[i], js, o, checks)
			o.Verify.remember(h, lookups[i].Addrs, js)
		}
		jobs = append(jobs, js...)
	}
	checks.warn(o, dropped)
	return interleaveByIP(jobs), nil
}

// interleaveByIP reorders jobs round-robin across addresses. Names sorted
// alphabetically often sit behind one load balancer; queued back to back
// they would hold every worker slot while only --per-host endpoints on that
// address can be in flight.
func interleaveByIP(jobs []Job) []Job {
	var order []netip.Addr
	groups := map[netip.Addr][]Job{}
	for _, j := range jobs {
		ip := j.Endpoint.IP
		if _, ok := groups[ip]; !ok {
			order = append(order, ip)
		}
		groups[ip] = append(groups[ip], j)
	}
	out := make([]Job, 0, len(jobs))
	for len(out) < len(jobs) {
		for _, ip := range order {
			if g := groups[ip]; len(g) > 0 {
				out = append(out, g[0])
				groups[ip] = g[1:]
			}
		}
	}
	return out
}

func nameJobs(n *name, l discover.Lookup, o NameOptions, checks madeUpChecks) []Job {
	base := func(ep model.Endpoint) model.Result {
		r := probe.Blank(ep, time.Now())
		host := n.host
		r.FQDN, r.Inputs, r.Source = &host, n.inputs, n.sourceOn(ep.Port)
		if l.Canonical != "" {
			r.CNAMEChain = []string{l.Canonical}
		}
		if l.Resolver != "" {
			r.DNS = &model.DNSInfo{Resolver: l.Resolver}
		}
		return r
	}

	var jobs []Job
	if l.Status != "" || len(l.Addrs) == 0 {
		status := l.Status
		if status == "" {
			status = model.StatusNXDomain
		}
		for _, p := range n.ports {
			ep := model.Endpoint{Port: p, SNI: n.host}
			b := base(ep)
			b.Status, b.Scope = status, model.ScopeUnknown
			if n.typedOn[p] {
				b.Scope = model.ScopeAsserted
			}
			if l.Err != nil {
				msg := l.Err.Error()
				b.Error = &msg
			}
			if status == model.StatusDNSError {
				b.Cause = model.Cause{Kind: model.CauseLookup, Detail: l.Detail}
			}
			jobs = append(jobs, Job{Endpoint: ep, Base: b})
		}
		return jobs
	}
	for _, a := range discover.Select(l.Addrs, o.AllIPs) {
		for _, p := range n.ports {
			ep := model.Endpoint{IP: a, Port: p, SNI: n.host}
			b := base(ep)
			switch {
			case n.typedOn[p]:
				b.Scope = model.ScopeAsserted
			case o.Scope.Contains(a):
				b.Scope = model.ScopeIn
			case o.IncludeOutOfScope:
				b.Scope = model.ScopeOut
				// A public name at an address that is only meaningful
				// locally doesn't lead to its owner's system.
				if class, special := scope.SpecialPurpose(a); special {
					b.Status = model.StatusSkippedOutOfScope
					msg := class + " address, where an enumerated name is probed only if --scope covers it"
					b.Error = &msg
				}
			default:
				b.Scope, b.Status = model.ScopeOut, model.StatusSkippedOutOfScope
			}
			// Evidence that the answer isn't the name's own: never
			// probed, whatever the scope said.
			if ic := checks.interception(a, o.Scope); ic != nil {
				b.Status, b.Error, b.Interception = model.StatusIntercepted, nil, ic
			}
			jobs = append(jobs, Job{Endpoint: ep, Base: b})
		}
	}
	return jobs
}
