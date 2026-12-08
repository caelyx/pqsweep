package pipeline

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/caelyx/pqsweep/internal/discover"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/scope"
)

type fakeResolver map[string]discover.Lookup

func (f fakeResolver) Resolve(_ context.Context, host string) discover.Lookup {
	if l, ok := f[host]; ok {
		return l
	}
	return discover.Lookup{Status: model.StatusNXDomain, Err: errors.New("no such host")}
}

func lookup(ips ...string) discover.Lookup {
	var l discover.Lookup
	for _, s := range ips {
		l.Addrs = append(l.Addrs, netip.MustParseAddr(s))
	}
	return l
}

type fakeEnumerator struct {
	mu     sync.Mutex
	names  map[string][]string
	calls  []string
	failOn string
}

func (f *fakeEnumerator) Enumerate(_ context.Context, domain string) ([]discover.Name, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, domain)
	if domain == f.failOn {
		return nil, errors.New("enumeration failed")
	}
	var out []discover.Name
	for _, h := range f.names[domain] {
		out = append(out, discover.Name{Host: h, Source: "subfinder"})
	}
	return out, nil
}

func scopeOf(t *testing.T, entries ...string) scope.Set {
	t.Helper()
	s, err := scope.Build(targets(t, entries...), nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// key is how the tests address a job: host ip port.
func jobKey(j Job) string {
	ip := ""
	if j.Endpoint.IP.IsValid() {
		ip = j.Endpoint.IP.String()
	}
	return fmt.Sprintf("%s %s %d", j.Endpoint.SNI, ip, j.Endpoint.Port)
}

func byKey(t *testing.T, jobs []Job) map[string]Job {
	t.Helper()
	m := map[string]Job{}
	for _, j := range jobs {
		k := jobKey(j)
		if _, dup := m[k]; dup {
			t.Errorf("duplicate job %s", k)
		}
		m[k] = j
	}
	return m
}

func TestPlanNamesAssertedFQDNIsScannedRegardlessOfScope(t *testing.T) {
	res := fakeResolver{"www.example.org": lookup("203.0.113.5")}
	jobs, err := PlanNames(context.Background(), targets(t, "www.example.org"), NameOptions{
		Resolver: res, Ports: []uint16{443, 8443}, Scope: scopeOf(t, "10.0.0.0/8"),
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	for _, k := range []string{"www.example.org 203.0.113.5 443", "www.example.org 203.0.113.5 8443"} {
		j, ok := m[k]
		if !ok {
			t.Fatalf("missing job %s; got %v", k, keys(m))
		}
		b := j.Base
		if b.Status != "" || b.Scope != model.ScopeAsserted || b.Source != "input" || *b.FQDN != "www.example.org" ||
			!slices.Equal(b.Inputs, []string{"www.example.org"}) {
			t.Errorf("%s base = %+v", k, b)
		}
	}
	if len(jobs) != 2 {
		t.Errorf("jobs = %v", keys(m))
	}
}

func keys(m map[string]Job) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func TestPlanNamesEnumeratesAndGatesDerivedNamesOnScope(t *testing.T) {
	res := fakeResolver{
		"example.com":     lookup("10.0.0.1"),
		"www.example.com": lookup("10.0.0.2"),
		"api.example.com": lookup("1.2.3.4"),
		"cdn.example.com": {Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.3")}, Canonical: "edge.cdn.test"},
	}
	enum := &fakeEnumerator{names: map[string][]string{"example.com": {"www.example.com", "api.example.com", "cdn.example.com", "gone.example.com"}}}
	o := NameOptions{Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "10.0.0.0/8")}

	jobs, err := PlanNames(context.Background(), targets(t, "example.com"), o)
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	check := func(k string, status model.Status, sc model.Scope, source string) Job {
		t.Helper()
		j, ok := m[k]
		if !ok {
			t.Fatalf("missing job %q; got %v", k, keys(m))
		}
		if j.Base.Status != status || j.Base.Scope != sc || string(j.Base.Source) != source || !slices.Equal(j.Base.Inputs, []string{"example.com"}) {
			t.Errorf("%s: status %q scope %q source %q inputs %v", k, j.Base.Status, j.Base.Scope, j.Base.Source, j.Base.Inputs)
		}
		return j
	}
	check("example.com 10.0.0.1 443", "", model.ScopeAsserted, "input") // the apex is probed as an FQDN
	check("www.example.com 10.0.0.2 443", "", model.ScopeIn, "subfinder")
	skipped := check("api.example.com 1.2.3.4 443", model.StatusSkippedOutOfScope, model.ScopeOut, "subfinder")
	if skipped.Base.IP != "1.2.3.4" || skipped.Base.TLS.Versions["1.3"] != model.NotTested {
		t.Errorf("skipped record = %+v", skipped.Base)
	}
	cdn := check("cdn.example.com 10.0.0.3 443", "", model.ScopeIn, "subfinder")
	if !slices.Equal(cdn.Base.CNAMEChain, []string{"edge.cdn.test"}) {
		t.Errorf("cname_chain = %v", cdn.Base.CNAMEChain)
	}
	gone := check("gone.example.com  443", model.StatusNXDomain, model.ScopeUnknown, "subfinder")
	if gone.Base.IP != "" || gone.Base.Error == nil {
		t.Errorf("nxdomain record = %+v", gone.Base)
	}
	if len(jobs) != 5 {
		t.Errorf("jobs = %v", keys(m))
	}

	// --include-out-of-scope probes the derived name instead of skipping it.
	o.IncludeOutOfScope = true
	jobs, _ = PlanNames(context.Background(), targets(t, "example.com"), o)
	if j := byKey(t, jobs)["api.example.com 1.2.3.4 443"]; j.Base.Status != "" || j.Base.Scope != model.ScopeOut {
		t.Errorf("--include-out-of-scope: %+v", j.Base)
	}
}

func TestPlanNamesNoEnumProbesOnlyTheApex(t *testing.T) {
	enum := &fakeEnumerator{}
	jobs, err := PlanNames(context.Background(), targets(t, "example.com"), NameOptions{
		Resolver: fakeResolver{"example.com": lookup("10.0.0.1")}, Enumerator: enum, Ports: []uint16{443}, NoEnum: true,
	})
	if err != nil || len(jobs) != 1 || len(enum.calls) != 0 {
		t.Errorf("jobs %d, err %v, enumerate calls %v", len(jobs), err, enum.calls)
	}
}

func TestPlanNamesMergesInputsAndPorts(t *testing.T) {
	res := fakeResolver{"example.com": lookup("10.0.0.1"), "www.example.com": lookup("10.0.0.2")}
	enum := &fakeEnumerator{names: map[string][]string{"example.com": {"www.example.com"}}}
	jobs, err := PlanNames(context.Background(), targets(t, "example.com", "www.example.com:8443", "domain:example.com"), NameOptions{
		Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "10.0.0.0/8"),
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	if len(enum.calls) != 1 {
		t.Errorf("example.com enumerated %d times, want once", len(enum.calls))
	}
	// www was typed (asserted, port 8443) and enumerated (default port
	// 443): only the port it was typed with is asserted; on the other it
	// is an enumerated name, gated on scope like any other.
	for k, want := range map[string]struct {
		scope  model.Scope
		source model.Source
	}{
		"www.example.com 10.0.0.2 443":  {model.ScopeIn, model.SourceSubfinder},
		"www.example.com 10.0.0.2 8443": {model.ScopeAsserted, model.SourceInput},
	} {
		b := m[k].Base
		if b.Scope != want.scope || b.Source != want.source ||
			!slices.Equal(b.Inputs, []string{"example.com", "www.example.com:8443", "domain:example.com"}) {
			t.Errorf("%s: scope %q source %q inputs %v; want scope %q source %q", k, b.Scope, b.Source, b.Inputs, want.scope, want.source)
		}
	}
	if len(jobs) != 3 {
		t.Errorf("jobs = %v", keys(m))
	}
}

// A name typed with one port and found by enumeration on others is
// asserted only on the port it was typed with: on the enumeration's ports
// it gets the scope check and the special-purpose check like any
// enumerated name.
func TestPlanNamesAssertsOnlyTheTypedPorts(t *testing.T) {
	res := fakeResolver{
		"example.com":       lookup("10.0.0.1"),
		"www.example.com":   lookup("93.184.216.34"),
		"local.example.com": lookup("127.0.0.1"),
	}
	enum := &fakeEnumerator{names: map[string][]string{"example.com": {"www.example.com", "local.example.com"}}}
	for _, include := range []bool{false, true} {
		jobs, err := PlanNames(context.Background(), targets(t, "www.example.com:8443", "local.example.com:8443", "example.com"), NameOptions{
			Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "10.0.0.0/8"), IncludeOutOfScope: include, MadeUpLabel: madeUp,
		})
		if err != nil {
			t.Fatal(err)
		}
		m := byKey(t, jobs)
		for _, k := range []string{"www.example.com 93.184.216.34 8443", "local.example.com 127.0.0.1 8443"} {
			if b := m[k].Base; b.Status != "" || b.Scope != model.ScopeAsserted || b.Source != model.SourceInput {
				t.Errorf("include %v, %s (typed): status %q scope %q source %q", include, k, b.Status, b.Scope, b.Source)
			}
		}
		www := m["www.example.com 93.184.216.34 443"].Base
		if www.Scope != model.ScopeOut || www.Source != model.SourceSubfinder || (www.Status == "") != include {
			t.Errorf("include %v, www.example.com:443 (enumerated, out of scope): status %q scope %q source %q", include, www.Status, www.Scope, www.Source)
		}
		if local := m["local.example.com 127.0.0.1 443"].Base; local.Status != model.StatusSkippedOutOfScope || local.Scope != model.ScopeOut {
			t.Errorf("include %v, local.example.com:443 (enumerated, loopback): status %q scope %q", include, local.Status, local.Scope)
		}
	}
}

func TestPlanNamesAddressSelection(t *testing.T) {
	res := fakeResolver{"multi.example.org": lookup("10.0.0.1", "10.0.0.2", "2001:db8::1")}
	ts := targets(t, "multi.example.org")
	jobs, _ := PlanNames(context.Background(), ts, NameOptions{Resolver: res, Ports: []uint16{443}})
	if got := keys(byKey(t, jobs)); !slices.Equal(got, []string{"multi.example.org 10.0.0.1 443", "multi.example.org 2001:db8::1 443"}) {
		t.Errorf("one per family: %v", got)
	}
	jobs, _ = PlanNames(context.Background(), ts, NameOptions{Resolver: res, Ports: []uint16{443}, AllIPs: true})
	if len(jobs) != 3 {
		t.Errorf("--all-ips: %d jobs, want 3", len(jobs))
	}
}

func TestPlanNamesReportsEnumerationErrors(t *testing.T) {
	enum := &fakeEnumerator{failOn: "example.com"}
	_, err := PlanNames(context.Background(), targets(t, "example.com"), NameOptions{
		Resolver: fakeResolver{}, Enumerator: enum, Ports: []uint16{443},
	})
	if err == nil || !strings.Contains(err.Error(), "enumeration failed") {
		t.Errorf("err = %v", err)
	}
}

// Many names behind one address must not queue back to back, or they hold
// every worker slot while only --per-host of them can run.
func TestPlanNamesInterleavesAddresses(t *testing.T) {
	res := fakeResolver{
		"a.example.org": lookup("10.0.0.1"), "b.example.org": lookup("10.0.0.1"), "c.example.org": lookup("10.0.0.1"),
		"d.example.org": lookup("10.0.0.2"), "e.example.org": lookup("10.0.0.3"),
	}
	jobs, err := PlanNames(context.Background(), targets(t, "a.example.org", "b.example.org", "c.example.org", "d.example.org", "e.example.org"),
		NameOptions{Resolver: res, Ports: []uint16{443}})
	if err != nil {
		t.Fatal(err)
	}
	var ips []string
	for _, j := range jobs {
		ips = append(ips, j.Endpoint.IP.String())
	}
	if want := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.1", "10.0.0.1"}; !slices.Equal(ips, want) {
		t.Errorf("job addresses = %v, want %v", ips, want)
	}
}

// OnResolve announces the resolution stage for the live view.
func TestPlanNamesAnnouncesResolution(t *testing.T) {
	res := fakeResolver{"example.com": lookup("10.0.0.1"), "www.example.com": lookup("10.0.0.2")}
	enum := &fakeEnumerator{names: map[string][]string{"example.com": {"www.example.com"}}}
	var announced []int
	_, err := PlanNames(context.Background(), []model.Target{{Input: "domain:example.com", Kind: model.KindDomain, Name: "example.com"}},
		NameOptions{Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "10.0.0.0/8"),
			OnResolve: func(n int) { announced = append(announced, n) }})
	if err != nil || len(announced) != 1 || announced[0] != 2 {
		t.Errorf("announced %v (%v), want [2]", announced, err)
	}
}

// With --include-out-of-scope, an enumerated name at a special-purpose
// address is skipped unless the scope covers the address; a typed name is
// probed wherever it resolves.
func TestPlanNamesSkipsEnumeratedNamesAtSpecialPurposeAddresses(t *testing.T) {
	res := fakeResolver{
		"example.com":           lookup("127.0.0.1"),
		"localhost.example.com": lookup("127.0.0.1"),
		"intranet.example.com":  lookup("10.1.2.3"),
		"meta.example.com":      lookup("169.254.169.254"),
		"mapped.example.com":    lookup("::ffff:192.168.0.1"),
		"lab.example.com":       lookup("10.9.9.9"),
		"bench.example.com":     lookup("198.18.0.1"),
		"docs.example.com":      lookup("192.0.2.1"),
		"nat64.example.com":     lookup("64:ff9b::7f00:1"),
		"sixtofour.example.com": lookup("2002:a01:203::1"),
		"www.example.com":       lookup("1.2.3.4"),
		"typed.example.com":     lookup("10.1.2.4"),
	}
	enum := &fakeEnumerator{names: map[string][]string{"example.com": {"localhost.example.com", "intranet.example.com",
		"meta.example.com", "mapped.example.com", "lab.example.com", "bench.example.com", "docs.example.com",
		"nat64.example.com", "sixtofour.example.com", "www.example.com", "typed.example.com"}}}
	jobs, err := PlanNames(context.Background(), targets(t, "example.com", "typed.example.com"), NameOptions{
		Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "10.9.0.0/16"), IncludeOutOfScope: true, AllIPs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Job{}
	for _, j := range jobs {
		got[j.Endpoint.SNI] = j
	}
	for host, class := range map[string]string{"localhost.example.com": "loopback", "intranet.example.com": "private",
		"meta.example.com": "link-local", "mapped.example.com": "private", "bench.example.com": "benchmarking",
		"docs.example.com": "documentation", "nat64.example.com": "loopback (NAT64)", "sixtofour.example.com": "private (6to4)"} {
		b := got[host].Base
		if b.Status != model.StatusSkippedOutOfScope || b.Scope != model.ScopeOut || b.Error == nil || !strings.Contains(*b.Error, class) || !strings.Contains(*b.Error, "--scope") {
			t.Errorf("%s: status %q scope %q error %v; want skipped, naming a %s address", host, b.Status, b.Scope, b.Error, class)
		}
	}
	for host, sc := range map[string]model.Scope{"example.com": model.ScopeAsserted, "typed.example.com": model.ScopeAsserted,
		"lab.example.com": model.ScopeIn, "www.example.com": model.ScopeOut} {
		if b := got[host].Base; b.Status != "" || b.Scope != sc || b.Error != nil {
			t.Errorf("%s: status %q scope %q error %v; want probed with scope %q", host, b.Status, b.Scope, b.Error, sc)
		}
	}
}

// A name that fails to resolve carries the resolver's failure as a typed
// cause, and the verdict's reason is built from that.
func TestPlanNamesCarriesTheLookupFailureAsACause(t *testing.T) {
	res := fakeResolver{"slow.example.org": discover.Lookup{Status: model.StatusDNSError,
		Err: errors.New("resolving slow.example.org failed: timed out"), Detail: "timed out"}}
	jobs, err := PlanNames(context.Background(), targets(t, "slow.example.org"), NameOptions{Resolver: res, Ports: []uint16{443}})
	if err != nil || len(jobs) != 1 {
		t.Fatalf("jobs %v, err %v", jobs, err)
	}
	if c := jobs[0].Base.Cause; c.Kind != model.CauseLookup || c.Detail != "timed out" {
		t.Errorf("cause = %+v, want the lookup failure", c)
	}
	out, _ := collect(t, context.Background(), jobs, &fakeProber{}, Options{})
	if len(out) != 1 || out[0].Assessment.Reason != "DNS error: timed out" || *out[0].Error != "resolving slow.example.org failed: timed out" {
		t.Errorf("record = %+v", out)
	}
}
