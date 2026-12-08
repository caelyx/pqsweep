package assess

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

// goodPQ is a GOOD endpoint that was served a certificate.
func goodPQ(covers *model.TriState) model.Result {
	r := build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes, v12: yes})
	r.Cert = &model.Cert{SubjectCN: "Fortiguard SDNS Blocked Page", CoversName: covers}
	return r
}

func tri(t model.TriState) *model.TriState { return &t }

// A certificate that doesn't cover the name is a note: the verdict stands,
// as for TLS 1.0/1.1 and the P-256 notes.
func TestCoverageNoteNeverChangesTheVerdict(t *testing.T) {
	a := Assess(goodPQ(tri(no)))
	if a.Tier != model.TierGood || !strings.HasSuffix(a.Reason, " · certificate doesn't cover this name") {
		t.Errorf("got %s %q; want GOOD with the coverage note", a.Tier, a.Reason)
	}
	for name, covers := range map[string]*model.TriState{"covered": tri(yes), "no SNI": nil} {
		if a := Assess(goodPQ(covers)); strings.Contains(a.Reason, "cover") {
			t.Errorf("%s: reason %q has a coverage note", name, a.Reason)
		}
	}
}

func TestInterceptedIsNotAssessedAndStatesTheEvidence(t *testing.T) {
	cases := []struct {
		name string
		ic   model.Interception
		ip   string
		want string
	}{
		{"shared certificate", model.Interception{Kind: model.InterceptSharedCert, Names: 111}, "208.91.112.55",
			`intercepted: 111 names at this address got one certificate ("Fortiguard SDNS Blocked Page") that covers none of them: either a DNS filter's block page answered for them, or a shared front end (a load balancer, ingress or hosting platform) served a default or misconfigured certificate, so the verdict may not be the name's; if the address is yours, list it in --scope to keep the verdicts`},
		{"shared certificate that is a known block page", model.Interception{Kind: model.InterceptSharedCert, Names: 111, Product: "FortiGuard DNS filter"}, "208.91.112.55",
			`intercepted: 111 names at this address got one certificate ("Fortiguard SDNS Blocked Page") that covers none of them: either a DNS filter's block page answered for them, or a shared front end (a load balancer, ingress or hosting platform) served a default or misconfigured certificate, so the verdict may not be the name's; if the address is yours, list it in --scope to keep the verdicts · the certificate is the FortiGuard DNS filter's block-page certificate`},
		{"address signature", model.Interception{Kind: model.InterceptAddrSignature, Product: "Cisco Umbrella"}, "146.112.61.106",
			`intercepted: the DNS answer, 146.112.61.106, is a Cisco Umbrella block-page address, so it wasn't probed; the answer is a filter's, not the name's`},
		{"resolver answers everything", model.Interception{Kind: model.InterceptAnswersEverything}, "203.0.113.9",
			`intercepted: the resolver also gave this answer, 203.0.113.9, for a made-up name that can't exist, so it wasn't probed; the answer is probably the resolver's, not the name's`},
		{"sinkhole", model.Interception{Kind: model.InterceptSinkhole}, "0.0.0.0",
			`intercepted: the DNS answer, 0.0.0.0, is the unspecified address, which sinkhole filters (Pi-hole, AdGuard, NextDNS and others) give for names they block, so it wasn't probed: a connection there reaches the scanning machine; the answer is probably a filter's, not the name's`},
		{"verify-dns agreed", model.Interception{Kind: model.InterceptSharedCert, Names: 12, VerifyDNS: "192.0.2.53:53 gave the same answer, so a default or misconfigured certificate is likelier than a filter (a filter on the network path can rewrite plain DNS too)"}, "203.0.113.9",
			`intercepted: 12 names at this address got one certificate ("Fortiguard SDNS Blocked Page") that covers none of them: either a DNS filter's block page answered for them, or a shared front end (a load balancer, ingress or hosting platform) served a default or misconfigured certificate, so the verdict may not be the name's; if the address is yours, list it in --scope to keep the verdicts · --verify-dns: 192.0.2.53:53 gave the same answer, so a default or misconfigured certificate is likelier than a filter (a filter on the network path can rewrite plain DNS too)`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := goodPQ(tri(no))
			r.IP, r.Status = c.ip, model.StatusIntercepted
			ic := c.ic
			r.Interception = &ic
			if c.ic.Kind == model.InterceptAddrSignature || c.ic.Kind == model.InterceptAnswersEverything || c.ic.Kind == model.InterceptSinkhole {
				r = model.Result{IP: c.ip, Status: model.StatusIntercepted, Interception: &ic} // never probed
			}
			a := Assess(r)
			if a.Tier != model.TierNotAssessed || a.Classification != nil || a.Cause != "intercepted" || a.Reason != c.want {
				t.Errorf("got %s %v cause %q\n  %q\nwant NOT_ASSESSED, no classification, cause intercepted\n  %q", a.Tier, a.Classification, a.Cause, a.Reason, c.want)
			}
		})
	}
}

// A shared-certificate group at an address inside --scope keeps its
// verdict: the coverage note is all it gets.
func TestGroupInsideScopeKeepsItsVerdict(t *testing.T) {
	r := goodPQ(tri(no))
	r.Interception = &model.Interception{Kind: model.InterceptSharedCert, Names: 40}
	if a := Assess(r); a.Tier != model.TierGood || !strings.HasSuffix(a.Reason, "certificate doesn't cover this name") {
		t.Errorf("got %s %q; want GOOD with the coverage note", a.Tier, a.Reason)
	}
}

func TestFailOnIntercepted(t *testing.T) {
	f, err := ParseFailOn("intercepted")
	if err != nil {
		t.Fatal(err)
	}
	r := model.Result{Status: model.StatusIntercepted}
	r.Assessment = Assess(r)
	if !f.Triggered(r) {
		t.Error("--fail-on intercepted not met by an intercepted endpoint")
	}
	ok := goodPQ(tri(no))
	ok.Assessment = Assess(ok)
	if f.Triggered(ok) {
		t.Error("--fail-on intercepted met by an assessed endpoint")
	}
	// The other conditions are never met by it, as for every NOT_ASSESSED.
	all, _ := ParseFailOn("amber,red,legacy,p256-ca")
	r.Flags.LegacyTLS, r.CertKeys.CA = yes, model.CAKeyIssuing
	if all.Triggered(r) {
		t.Error("an intercepted endpoint met another condition")
	}
	if _, err := ParseFailOn("intercepted,bogus"); err == nil || !strings.Contains(err.Error(), "intercepted") {
		t.Errorf("error %v doesn't list intercepted among the conditions", err)
	}
}

func TestBlockPageSignatures(t *testing.T) {
	for _, c := range []struct {
		ip, product string
	}{
		{"208.91.112.55", "FortiGuard DNS filter"},
		{"146.112.61.104", "Cisco Umbrella"},
		{"146.112.61.110", "Cisco Umbrella"},
		{"::ffff:146.112.61.106", "Cisco Umbrella"},
		{"146.112.61.103", ""},
		{"146.112.61.109", ""}, // not in Cisco's list as far as could be checked
		{"146.112.61.111", ""},
		{"203.0.113.9", ""},
	} {
		if got, ok := BlockPageAddr(netip.MustParseAddr(c.ip)); got != c.product || ok != (c.product != "") {
			t.Errorf("BlockPageAddr(%s) = %q, %v; want %q", c.ip, got, ok, c.product)
		}
	}
	if got, ok := BlockPageCert("Fortiguard SDNS Blocked Page"); !ok || got != "FortiGuard DNS filter" {
		t.Errorf("BlockPageCert = %q, %v", got, ok)
	}
	if _, ok := BlockPageCert("www.example.com"); ok {
		t.Error("an ordinary certificate matched a block-page signature")
	}
}

func TestInterceptionSummary(t *testing.T) {
	var rs []model.Result
	add := func(n int, ip string, port int, fp string, status model.Status, ic model.Interception) {
		for range n {
			icc := ic
			rs = append(rs, model.Result{IP: ip, Port: port, Status: status, Interception: &icc, Cert: &model.Cert{SHA256: fp}})
		}
	}
	add(111, "208.91.112.55", 443, "b10c", model.StatusIntercepted, model.Interception{Kind: model.InterceptSharedCert, Names: 111, Product: "FortiGuard DNS filter"})
	add(40, "192.0.2.10", 8443, "ap", model.StatusOK, model.Interception{Kind: model.InterceptSharedCert, Names: 40})
	add(2, "146.112.61.106", 443, "", model.StatusIntercepted, model.Interception{Kind: model.InterceptAddrSignature, Product: "Cisco Umbrella"})
	add(1, "146.112.61.106", 8443, "", model.StatusIntercepted, model.Interception{Kind: model.InterceptAddrSignature, Product: "Cisco Umbrella"})
	add(2, "203.0.113.9", 443, "", model.StatusIntercepted, model.Interception{Kind: model.InterceptAnswersEverything})
	add(1, "::", 443, "", model.StatusIntercepted, model.Interception{Kind: model.InterceptSinkhole})
	add(1, "::", 8443, "", model.StatusIntercepted, model.Interception{Kind: model.InterceptSinkhole})
	rs = append(rs, model.Result{IP: "203.0.113.1", Port: 443, Status: model.StatusOK})
	want := []string{
		"111 endpoints at 208.91.112.55 share one certificate that covers none of their names (not assessed: possible DNS block page; the certificate is the FortiGuard DNS filter's block-page certificate)",
		"40 endpoints at 192.0.2.10:8443 share one certificate that covers none of their names (verdicts kept: the address is inside --scope)",
		"3 endpoints resolved to 146.112.61.106, a Cisco Umbrella block-page address (not assessed, not probed)",
		"2 endpoints resolved to 203.0.113.9, which the resolver also gives for names that can't exist (not assessed, not probed)",
		"2 endpoints resolved to ::, the unspecified address, which sinkhole filters give for names they block (not assessed, not probed)",
	}
	got := InterceptionSummary(rs)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if InterceptionSummary(rs[len(rs)-1:]) != nil {
		t.Error("lines with no interception")
	}
}

// After --verify-dns: an NXDOMAIN says what the configured resolver
// answered; an address from the second resolver is noted on the verdict.
func TestVerifyDNSWording(t *testing.T) {
	nx := model.Result{Status: model.StatusNXDomain,
		Error: ptrS("the configured resolver answered 208.91.112.55 (probably a block page); --verify-dns 192.0.2.53:53 says no such host"),
		DNS:   &model.DNSInfo{Resolver: "verify-dns 192.0.2.53:53", ConfiguredAnswer: []string{"208.91.112.55"}}}
	if a := Assess(nx); a.Reason != "NXDOMAIN: the configured resolver answered 208.91.112.55 (probably a block page); --verify-dns 192.0.2.53:53 says no such host" || a.Cause != "NXDOMAIN" {
		t.Errorf("nxdomain: %q (cause %q)", a.Reason, a.Cause)
	}
	if a := Assess(model.Result{Status: model.StatusNXDomain, Error: ptrS("lookup x: no such host")}); a.Reason != "NXDOMAIN" {
		t.Errorf("plain nxdomain: %q", a.Reason)
	}
	r := goodPQ(tri(yes))
	r.DNS = &model.DNSInfo{Resolver: "verify-dns 192.0.2.53:53", ConfiguredAnswer: []string{"208.91.112.55"}}
	if a := Assess(r); a.Tier != model.TierGood || !strings.HasSuffix(a.Reason, " · address from 192.0.2.53:53 via --verify-dns (the configured resolver answered 208.91.112.55)") {
		t.Errorf("verified: %s %q", a.Tier, a.Reason)
	}
}

func ptrS(s string) *string { return &s }
