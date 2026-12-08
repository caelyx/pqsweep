package pipeline

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/discover"
	"github.com/caelyx/pqsweep/internal/model"
)

const verifyServer = "192.0.2.53:53"

func newTestVerifier(answers fakeResolver) (*Verifier, *askingResolver, *int) {
	res := &askingResolver{fakeResolver: answers}
	waits := 0
	v := NewVerifier(res, verifyServer)
	v.wait = func(context.Context) error { waits++; return nil }
	return v, res, &waits
}

// At planning: names intercepted by a block-page address are asked about
// again. NXDOMAIN there becomes nxdomain; another address is probed
// instead; the same answer leaves them intercepted. Only those names are
// sent to the second resolver.
func TestVerifyDNSAtPlanning(t *testing.T) {
	res := fakeResolver{
		"gone.example.org": lookup("208.91.112.55"),
		"real.example.org": lookup("208.91.112.55"),
		"same.example.org": lookup("208.91.112.55"),
		"fine.example.org": lookup("198.51.100.1"),
	}
	v, asked, waits := newTestVerifier(fakeResolver{
		"real.example.org": lookup("198.51.100.5"),
		"same.example.org": lookup("208.91.112.55"),
	})
	jobs, err := PlanNames(context.Background(), targets(t, "gone.example.org", "real.example.org", "same.example.org", "fine.example.org"), NameOptions{
		Resolver: res, Ports: []uint16{443}, Scope: scopeOf(t, "10.0.0.0/8"), MadeUpLabel: madeUp, Verify: v,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	gone, ok := m["gone.example.org  443"]
	if !ok || gone.Base.Status != model.StatusNXDomain || gone.Base.DNS == nil ||
		gone.Base.DNS.Resolver != "verify-dns "+verifyServer || !slices.Equal(gone.Base.DNS.ConfiguredAnswer, []string{"208.91.112.55"}) ||
		*gone.Base.Error != "the configured resolver answered 208.91.112.55 (a FortiGuard DNS filter block-page address); --verify-dns 192.0.2.53:53 says no such host" {
		t.Errorf("gone: %v %+v %+v", keys(m), gone.Base.Status, gone.Base.DNS)
	}
	real, ok := m["real.example.org 198.51.100.5 443"]
	if !ok || real.Base.Status != "" || real.Base.DNS.Resolver != "verify-dns "+verifyServer || real.Base.Scope != model.ScopeAsserted {
		t.Errorf("real: %v %+v", keys(m), real.Base)
	}
	same := m["same.example.org 208.91.112.55 443"].Base
	if same.Status != model.StatusIntercepted || same.Interception.VerifyDNS != verifyServer+" gave the same answer" {
		t.Errorf("same: %s %+v", same.Status, same.Interception)
	}
	if fine := m["fine.example.org 198.51.100.1 443"].Base; fine.Status != "" || fine.DNS != nil {
		t.Errorf("fine: %+v", fine)
	}
	if asked.asked["fine.example.org"] != 0 || len(asked.asked) != 3 || *waits != 3 {
		t.Errorf("second resolver asked %v (%d waits); want only the three intercepted names, each rate-limited", asked.asked, *waits)
	}
}

// A name enumerated under a domain whose made-up names resolve, found
// only at that answer, is asked about too. NXDOMAIN there says the name
// doesn't exist; an address says nothing new (wildcard DNS answers there
// too), and the name is probed as planned.
func TestVerifyDNSForNamesAtAWildcardAnswer(t *testing.T) {
	res := fakeResolver{
		"example.com":         lookup("192.0.2.20"),
		"nxcheck.example.com": lookup("192.0.2.9"),
		"ghost.example.com":   lookup("192.0.2.9"),
		"wild.example.com":    lookup("192.0.2.9"),
	}
	enum := sourcedEnumerator{"example.com": {
		{Host: "ghost.example.com", Source: model.SourceSubfinder},
		{Host: "wild.example.com", Source: model.SourceSubfinder},
	}}
	v, asked, _ := newTestVerifier(fakeResolver{"wild.example.com": lookup("192.0.2.99")})
	jobs, err := PlanNames(context.Background(), targets(t, "example.com"), NameOptions{
		Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "192.0.2.0/24"), MadeUpLabel: madeUp, Verify: v,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	if g := m["ghost.example.com  443"].Base; g.Status != model.StatusNXDomain ||
		!strings.Contains(*g.Error, "the configured resolver answered 192.0.2.9 (which names that don't exist under example.com get too)") {
		t.Errorf("ghost: %v %+v", keys(m), g)
	}
	if w := m["wild.example.com 192.0.2.9 443"].Base; w.Status != "" || w.DNS != nil {
		t.Errorf("wild: %+v", w)
	}
	if asked.asked["example.com"] != 0 {
		t.Errorf("asked %v; the apex isn't at the wildcard answer", asked.asked)
	}
}

// After probing: names the grouper intercepted are asked about. Records
// to write now and jobs to probe come back; each name is asked once,
// whatever its ports.
func TestVerifyDNSAfterProbing(t *testing.T) {
	v, asked, _ := newTestVerifier(fakeResolver{
		"moved.example.org": lookup("198.51.100.6", "2001:db8::6"),
		"same.example.org":  lookup("203.0.113.66"),
	})
	intercepted := func(name string, port int) model.Result {
		r := servedResult(served{name, "203.0.113.66", "Portal", "p", model.No})
		r.Port, r.Source, r.Inputs = port, model.SourceInput, []string{name}
		r.DNS = &model.DNSInfo{Resolver: "system"}
		return intercept(r, model.Interception{Kind: model.InterceptSharedCert, Names: 12})
	}
	ok := servedResult(served{"ok.example.org", "198.51.100.9", "ok.example.org", "ok", model.Yes})
	in := []model.Result{
		intercepted("gone.example.org", 443), intercepted("gone.example.org", 8443),
		intercepted("moved.example.org", 443), intercepted("same.example.org", 443), ok,
	}
	now, jobs := v.Recheck(context.Background(), in, NameOptions{Scope: scopeOf(t, "10.0.0.0/8")})
	byName := map[string][]model.Result{}
	for _, r := range now {
		byName[*r.FQDN] = append(byName[*r.FQDN], r)
	}
	if s := byName["same.example.org"]; len(s) != 1 || s[0].Status != model.StatusIntercepted || s[0].Assessment.Tier != model.TierNotAssessed ||
		!strings.HasSuffix(s[0].Assessment.Reason, "--verify-dns: "+verifyServer+" gave the same answer") {
		t.Errorf("same: %+v", s)
	}
	if o := byName["ok.example.org"]; len(o) != 1 || o[0].Status != model.StatusOK {
		t.Errorf("ok: %+v", o)
	}
	if len(now) != 2 {
		t.Errorf("%d records to write now, want 2", len(now))
	}
	// Jobs: the NXDOMAIN records (one per port, emitted without probing)
	// and the moved name at its new address.
	m := byKey(t, jobs)
	for _, k := range []string{"gone.example.org  443", "gone.example.org  8443"} {
		g, found := m[k]
		if !found || g.Base.Status != model.StatusNXDomain || !strings.Contains(*g.Base.Error, "answered 203.0.113.66 (probably a block page)") {
			t.Errorf("%s: %v %+v", k, keys(m), g.Base)
		}
	}
	j, found := m["moved.example.org 198.51.100.6 443"]
	if len(jobs) != 3 || !found || j.Base.Status != "" || j.Base.Scope != model.ScopeAsserted ||
		j.Base.DNS.Resolver != "verify-dns "+verifyServer || !slices.Equal(j.Base.DNS.ConfiguredAnswer, []string{"203.0.113.66"}) {
		t.Errorf("jobs %v: %+v", keys(m), j.Base)
	}
	if asked.asked["gone.example.org"] != 1 || asked.asked["ok.example.org"] != 0 {
		t.Errorf("asked %v", asked.asked)
	}
}

func TestParseVerifyDNS(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.53": "192.0.2.53:53", "192.0.2.53:5353": "192.0.2.53:5353", "2001:db8::53": "[2001:db8::53]:53"} {
		if got, err := ParseVerifyDNS(in); err != nil || got != want {
			t.Errorf("ParseVerifyDNS(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "dns.example", "192.0.2.53,192.0.2.54"} {
		if _, err := ParseVerifyDNS(bad); err == nil {
			t.Errorf("ParseVerifyDNS(%q) accepted", bad)
		}
	}
}

var _ = netip.Addr{}
var _ discover.Lookup
