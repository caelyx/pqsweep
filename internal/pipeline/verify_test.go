package pipeline

import (
	"context"
	"errors"
	"fmt"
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
// only at that answer, isn't intercepted, so it isn't sent to the second
// resolver: only flagged names are. It is probed as planned.
func TestVerifyDNSLeavesNamesAtAWildcardAnswer(t *testing.T) {
	res := fakeResolver{
		"example.com":         lookup("192.0.2.20"),
		"nxcheck.example.com": lookup("192.0.2.9"),
		"ghost.example.com":   lookup("192.0.2.9"),
	}
	enum := sourcedEnumerator{"example.com": {{Host: "ghost.example.com", Source: model.SourceSubfinder}}}
	v, asked, _ := newTestVerifier(fakeResolver{})
	jobs, err := PlanNames(context.Background(), targets(t, "example.com"), NameOptions{
		Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "192.0.2.0/24"), MadeUpLabel: madeUp, Verify: v,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	if g, ok := m["ghost.example.com 192.0.2.9 443"]; !ok || g.Base.Status != "" {
		t.Errorf("ghost: %v %+v", keys(m), g.Base)
	}
	if len(asked.asked) != 0 {
		t.Errorf("asked %v; no name was flagged", asked.asked)
	}
}

// When the second resolver's answer can't replace the suspect one, the
// note says what it answered, not that it was the same.
func TestVerifyDNSSaysWhatItAnswered(t *testing.T) {
	v, _, _ := newTestVerifier(fakeResolver{
		"umbrella.example.org": lookup("146.112.61.106"),
		"v6.example.org":       lookup("2001:db8::6"),
		"same.example.org":     lookup("203.0.113.66"),
		"mixed.example.org":    lookup("203.0.113.66", "146.112.61.106"),
	})
	var in []model.Result
	for _, n := range []string{"umbrella.example.org", "v6.example.org", "same.example.org", "mixed.example.org"} {
		r := servedResult(served{n, "203.0.113.66", "Portal", "p", model.No})
		in = append(in, intercept(r, model.Interception{Kind: model.InterceptSharedCert, Names: 12}))
	}
	now, jobs := v.Recheck(context.Background(), in, NameOptions{Scope: scopeOf(t, "10.0.0.0/8")})
	if len(jobs) != 0 || len(now) != 4 {
		t.Fatalf("%d now, %d jobs", len(now), len(jobs))
	}
	want := map[string]string{
		"umbrella.example.org": verifyServer + " answered 146.112.61.106 (a Cisco Umbrella block-page address), so it wasn't probed",
		"v6.example.org":       verifyServer + " answered 2001:db8::6 (only another address family), so it wasn't probed",
		"same.example.org":     verifyServer + " gave the same answer, so a default or misconfigured certificate is likelier than a filter (a filter on the network path can rewrite plain DNS too)",
		"mixed.example.org":    verifyServer + " answered 203.0.113.66 (the same answer), 146.112.61.106 (a Cisco Umbrella block-page address), so it wasn't probed",
	}
	for _, r := range now {
		if got := r.Interception.VerifyDNS; got != want[*r.FQDN] {
			t.Errorf("%s: %q\n want %q", *r.FQDN, got, want[*r.FQDN])
		}
	}
}

// A second resolver giving the same answer for a shared-certificate group
// makes a default or misconfigured certificate the likelier explanation,
// and the reason says so, without claiming proof. When the certificate is
// a known block page's, it doesn't.
func TestVerifyDNSSameAnswerForASharedCertificate(t *testing.T) {
	v, _, _ := newTestVerifier(fakeResolver{"a.example.org": lookup("203.0.113.66"), "b.example.org": lookup("203.0.113.66")})
	a := servedResult(served{"a.example.org", "203.0.113.66", "ingress default", "p", model.No})
	b := servedResult(served{"b.example.org", "203.0.113.66", "Fortiguard SDNS Blocked Page", "f", model.No})
	in := []model.Result{
		intercept(a, model.Interception{Kind: model.InterceptSharedCert, Names: 12}),
		intercept(b, model.Interception{Kind: model.InterceptSharedCert, Names: 12, Product: "FortiGuard DNS filter"}),
	}
	now, _ := v.Recheck(context.Background(), in, NameOptions{})
	for _, r := range now {
		reason := r.Assessment.Reason
		if r.Status != model.StatusIntercepted || strings.Contains(reason, "probably a filter's") {
			t.Errorf("%s: %s %q", *r.FQDN, r.Status, reason)
		}
		likelier := strings.Contains(reason, "gave the same answer, so a default or misconfigured certificate is likelier than a filter (a filter on the network path can rewrite plain DNS too)")
		if want := *r.FQDN == "a.example.org"; likelier != want || !strings.HasSuffix(reason, "gave the same answer") && !likelier {
			t.Errorf("%s: %q", *r.FQDN, reason)
		}
	}
}

// A second resolver that doesn't answer isn't asked about every name in
// turn, each waiting for its timeout: after 3 failures in a row it isn't
// asked again, and the names stay intercepted, saying so.
func TestVerifyDNSStopsAskingAfterFailures(t *testing.T) {
	failing := fakeResolver{}
	var in []model.Result
	for i := range 6 {
		n := fmt.Sprintf("n%d.example.org", i)
		failing[n] = discover.Lookup{Status: model.StatusDNSError, Err: errors.New("i/o timeout"), Detail: "timeout"}
		r := servedResult(served{n, "203.0.113.66", "Portal", "p", model.No})
		in = append(in, intercept(r, model.Interception{Kind: model.InterceptSharedCert, Names: 12}))
	}
	v, asked, waits := newTestVerifier(failing)
	now, _ := v.Recheck(context.Background(), in, NameOptions{})
	if len(asked.asked) != 3 || !v.GaveUp() {
		t.Errorf("asked %v, gave up %v", asked.asked, v.GaveUp())
	}
	// Names not asked don't wait for the rate limiter either.
	if *waits != 3 {
		t.Errorf("waited for the rate limiter %d times, want 3 (once per lookup sent)", *waits)
	}
	last := now[len(now)-1]
	if last.Status != model.StatusIntercepted || !strings.Contains(last.Interception.VerifyDNS, "not asked: it failed 3 times in a row") {
		t.Errorf("last: %s %q", last.Status, last.Interception.VerifyDNS)
	}
}

// Records whose replacement was never written (the run was cut short) are
// written as they were, so no name drops out of the results.
func TestLeftoverKeepsNamesTheSecondRunDidntReach(t *testing.T) {
	rec := func(n string, port int) model.Result {
		r := servedResult(served{n, "203.0.113.66", "Portal", "p", model.No})
		r.Port = port
		return intercept(r, model.Interception{Kind: model.InterceptSharedCert, Names: 12})
	}
	pending := []model.Result{rec("a.example.org", 443), rec("a.example.org", 8443), rec("b.example.org", 443)}
	done := []model.Result{servedResult(served{"a.example.org", "198.51.100.1", "a.example.org", "a", model.Yes})}
	got := Leftover(pending, done)
	if len(got) != 2 || *got[0].FQDN != "a.example.org" || got[0].Port != 8443 || *got[1].FQDN != "b.example.org" {
		t.Fatalf("got %+v", got)
	}
	if got[1].Status != model.StatusIntercepted || !strings.Contains(got[1].Interception.VerifyDNS, "interrupted") {
		t.Errorf("got %s %q", got[1].Status, got[1].Interception.VerifyDNS)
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
		!strings.HasSuffix(s[0].Assessment.Reason, "--verify-dns: "+verifyServer+" gave the same answer, so a default or misconfigured certificate is likelier than a filter (a filter on the network path can rewrite plain DNS too)") ||
		strings.Contains(s[0].Assessment.Reason, "probably a filter's") {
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

// The second resolver's answer is never the unspecified address, which
// reaches the scanning machine, for any name; nor, for a name the user
// didn't type, a special-purpose address outside --scope. Either leaves
// the name intercepted, saying what it answered.
func TestVerifyDNSRejectsAddressesThatArentTheNames(t *testing.T) {
	res := fakeResolver{
		"example.com":        lookup("198.51.100.1"),
		"zero.example.com":   lookup("208.91.112.55"),
		"loop.example.com":   lookup("208.91.112.55"),
		"lan.example.com":    lookup("208.91.112.55"),
		"typed.example.org":  lookup("208.91.112.55"),
		"typed0.example.org": lookup("208.91.112.55"),
	}
	enum := &fakeEnumerator{names: map[string][]string{"example.com": {"zero.example.com", "loop.example.com", "lan.example.com"}}}
	v, _, _ := newTestVerifier(fakeResolver{
		"zero.example.com":   lookup("0.0.0.0"),
		"loop.example.com":   lookup("127.0.0.1"),
		"lan.example.com":    lookup("10.0.0.5"),
		"typed.example.org":  lookup("127.0.0.2"),
		"typed0.example.org": lookup("::ffff:0.0.0.0", "::"),
	})
	jobs, err := PlanNames(context.Background(), targets(t, "example.com", "typed.example.org", "typed0.example.org"), NameOptions{
		Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "10.0.0.0/8"), IncludeOutOfScope: true, MadeUpLabel: madeUp, Verify: v,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	for k, note := range map[string]string{
		"zero.example.com 208.91.112.55 443":   verifyServer + " answered 0.0.0.0 (the unspecified address), so it wasn't probed",
		"loop.example.com 208.91.112.55 443":   verifyServer + " answered 127.0.0.1 (a loopback address, outside --scope), so it wasn't probed",
		"typed0.example.org 208.91.112.55 443": verifyServer + " answered ::ffff:0.0.0.0 (the unspecified address), :: (the unspecified address), so it wasn't probed",
	} {
		b := m[k].Base
		if b.Status != model.StatusIntercepted || b.Interception == nil || b.Interception.VerifyDNS != note {
			t.Errorf("%s: %v %s %+v\n want note %q", k, keys(m), b.Status, b.Interception, note)
		}
	}
	for k, sc := range map[string]model.Scope{
		"lan.example.com 10.0.0.5 443":    model.ScopeIn,
		"typed.example.org 127.0.0.2 443": model.ScopeAsserted,
	} {
		if b, ok := m[k]; !ok || b.Base.Status != "" || b.Base.Scope != sc {
			t.Errorf("%s: %v %+v; want probed with scope %s", k, keys(m), b.Base, sc)
		}
	}
	for _, j := range jobs {
		if j.Endpoint.IP.Unmap().IsUnspecified() && j.Base.Status == "" {
			t.Errorf("%s: a probe of the unspecified address", jobKey(j))
		}
	}
}

// With --all-ips, an address the second resolver gives that the
// configured resolver gave too is already planned: it isn't planned
// again, at planning or after probing.
func TestVerifyDNSDoesntPlanAnAddressTwice(t *testing.T) {
	v, _, _ := newTestVerifier(fakeResolver{"h.example.org": lookup("198.51.100.5"), "g.example.org": lookup("198.51.100.7")})
	res := fakeResolver{"h.example.org": lookup("146.112.61.104", "198.51.100.5"), "g.example.org": lookup("203.0.113.66", "198.51.100.7")}
	jobs, err := PlanNames(context.Background(), targets(t, "h.example.org", "g.example.org"), NameOptions{
		Resolver: res, Ports: []uint16{443}, MadeUpLabel: madeUp, Verify: v, AllIPs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs) // fails on a duplicate
	note := verifyServer + " answered 198.51.100.5 (already planned from the configured resolver's answer), so it wasn't probed"
	if b := m["h.example.org 146.112.61.104 443"].Base; b.Status != model.StatusIntercepted || b.Interception.VerifyDNS != note {
		t.Errorf("block page: %s %+v", b.Status, b.Interception)
	}
	if b := m["h.example.org 198.51.100.5 443"].Base; b.Status != "" || b.DNS != nil {
		t.Errorf("configured answer: %s %+v", b.Status, b.DNS)
	}
	if len(jobs) != 4 {
		t.Errorf("jobs %v", keys(m))
	}
	// After probing: g.example.org's 203.0.113.66 was a suspect group.
	r := servedResult(served{"g.example.org", "203.0.113.66", "Portal", "p", model.No})
	r.Source = model.SourceInput
	now, again := v.Recheck(context.Background(), []model.Result{intercept(r, model.Interception{Kind: model.InterceptSharedCert, Names: 12})}, NameOptions{AllIPs: true})
	if len(again) != 0 || len(now) != 1 || now[0].Status != model.StatusIntercepted ||
		now[0].Interception.VerifyDNS != verifyServer+" answered 198.51.100.7 (already planned from the configured resolver's answer), so it wasn't probed" {
		t.Errorf("after probing: %d jobs, %+v", len(again), now)
	}
}

// When the second resolver says a name doesn't exist, but the configured
// resolver also gave it an address that isn't suspect (another address
// family, say), that address is probed as planned, and the name isn't
// also reported as nxdomain: the two resolvers disagree, so the suspect
// records stay intercepted, saying what the second one said.
func TestVerifyDNSNXDomainDoesntContradictAProbe(t *testing.T) {
	v, _, _ := newTestVerifier(fakeResolver{})
	res := fakeResolver{"h.example.org": lookup("146.112.61.104", "2001:db8::5"), "g.example.org": lookup("203.0.113.66", "2001:db8::7")}
	jobs, err := PlanNames(context.Background(), targets(t, "h.example.org", "g.example.org"), NameOptions{
		Resolver: res, Ports: []uint16{443}, MadeUpLabel: madeUp, Verify: v,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	note := verifyServer + " says no such host, but the configured resolver also answered 2001:db8::5, which has its own record"
	if b := m["h.example.org 146.112.61.104 443"].Base; b.Status != model.StatusIntercepted || b.Interception.VerifyDNS != note {
		t.Errorf("block page: %v %s %+v", keys(m), b.Status, b.Interception)
	}
	if b := m["h.example.org 2001:db8::5 443"].Base; b.Status != "" {
		t.Errorf("other family: %s", b.Status)
	}
	if _, ok := m["h.example.org  443"]; ok || len(jobs) != 4 {
		t.Errorf("jobs %v; want no nxdomain record beside the probe", keys(m))
	}
	// After probing: the same rule.
	r := servedResult(served{"g.example.org", "203.0.113.66", "Portal", "p", model.No})
	now, again := v.Recheck(context.Background(), []model.Result{intercept(r, model.Interception{Kind: model.InterceptSharedCert, Names: 12})}, NameOptions{})
	if len(again) != 0 || len(now) != 1 || now[0].Status != model.StatusIntercepted ||
		now[0].Interception.VerifyDNS != verifyServer+" says no such host, but the configured resolver also answered 2001:db8::7, which has its own record" {
		t.Errorf("after probing: %d jobs, %+v", len(again), now)
	}
}

// After probing, dns.configured_answer is the configured resolver's whole
// answer, not only the address that was probed.
func TestVerifyDNSRecordsTheWholeConfiguredAnswer(t *testing.T) {
	v, _, _ := newTestVerifier(fakeResolver{"g.example.org": lookup("198.51.100.6")})
	res := fakeResolver{"g.example.org": lookup("203.0.113.66", "203.0.113.67")}
	if _, err := PlanNames(context.Background(), targets(t, "g.example.org"), NameOptions{
		Resolver: res, Ports: []uint16{443}, MadeUpLabel: madeUp, Verify: v,
	}); err != nil {
		t.Fatal(err)
	}
	r := servedResult(served{"g.example.org", "203.0.113.66", "Portal", "p", model.No})
	r.Source = model.SourceInput
	_, again := v.Recheck(context.Background(), []model.Result{intercept(r, model.Interception{Kind: model.InterceptSharedCert, Names: 12})}, NameOptions{})
	if len(again) != 1 || again[0].Endpoint.IP != netip.MustParseAddr("198.51.100.6") ||
		!slices.Equal(again[0].Base.DNS.ConfiguredAnswer, []string{"203.0.113.66", "203.0.113.67"}) {
		t.Errorf("jobs %+v", again)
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
