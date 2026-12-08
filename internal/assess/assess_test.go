package assess

import (
	"fmt"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

const (
	yes = model.Yes
	no  = model.No
	inc = model.Inconclusive
)

// spec builds an ok Result. groups lists PQ groups that are not "no".
type spec struct {
	defaultGroup string
	groups       map[string]model.TriState
	classical    model.TriState
	v13, v12     model.TriState
	v11, v10     model.TriState
	intolerance  model.TriState
	legacy       model.TriState
}

var pqNames = []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"}

func build(s spec) model.Result {
	r := model.Result{Status: model.StatusOK}
	if s.defaultGroup != "" {
		g := s.defaultGroup
		r.PQ.DefaultGroup = &g
	}
	r.PQ.Groups = map[string]model.TriState{}
	for _, n := range pqNames {
		r.PQ.Groups[n] = no
	}
	for n, v := range s.groups {
		r.PQ.Groups[n] = v
	}
	r.PQ.ClassicalAccepted = s.classical
	r.TLS.Versions = map[string]model.TriState{"1.3": s.v13, "1.2": s.v12, "1.1": s.v11, "1.0": s.v10}
	for k, v := range r.TLS.Versions {
		if v == "" {
			r.TLS.Versions[k] = no
		}
	}
	for _, k := range []string{"1.3", "1.2", "1.1", "1.0"} {
		if r.TLS.Versions[k] == yes {
			k := k
			r.TLS.MaxVersion = &k
			break
		}
	}
	r.Flags.LargeClientHelloIntolerance = s.intolerance
	if r.Flags.LargeClientHelloIntolerance == "" {
		r.Flags.LargeClientHelloIntolerance = no
	}
	r.Flags.LegacyTLS = s.legacy
	if r.Flags.LegacyTLS == "" {
		r.Flags.LegacyTLS = no
	}
	return r
}

func withMTLS(r model.Result) model.Result {
	r.Flags.MTLSRequired = yes
	return r
}

func TestAssessVerdicts(t *testing.T) {
	cases := []struct {
		name   string
		in     model.Result
		class  model.Classification // "" means nil
		tier   model.Tier
		rank   int
		reason string
	}{
		{"PQ preferred",
			build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes, v12: yes}),
			model.ClassPQPreferred, model.TierGood, 1, "PQ preferred (X25519MLKEM768); classical also accepted"},
		{"PQ preferred, classical unknown",
			build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: inc, v13: yes}),
			model.ClassPQPreferred, model.TierGood, 1, "PQ preferred (X25519MLKEM768); classical acceptance inconclusive"},
		{"PQ only, hybrid",
			build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: no, v13: yes}),
			model.ClassPQOnly, model.TierGood, 1, "PQ only (X25519MLKEM768)"},
		{"PQ only, several groups in registry order",
			build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"MLKEM1024": yes, "X25519MLKEM768": yes}, classical: no, v13: yes}),
			model.ClassPQOnly, model.TierGood, 1, "PQ only (X25519MLKEM768, MLKEM1024)"},
		{"PQ only, pure ML-KEM: browsers can't connect",
			build(spec{groups: map[string]model.TriState{"MLKEM1024": yes}, classical: no, v13: yes}),
			model.ClassPQOnly, model.TierGood, 1, "PQ only (MLKEM1024) · browser-like clients can't connect"},
		{"PQ available, classical default",
			build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"SecP256r1MLKEM768": yes}, classical: yes, v13: yes, v12: yes}),
			model.ClassPQAvailable, model.TierReconfigure, 2, "PQ supported (SecP256r1MLKEM768) but browser-like clients get X25519 — enable or prefer X25519MLKEM768"},
		{"PQ available, browser-like offer rejected",
			build(spec{groups: map[string]model.TriState{"MLKEM1024": yes}, classical: yes, v13: yes}),
			model.ClassPQAvailable, model.TierReconfigure, 2, "PQ supported (MLKEM1024) but browser-like clients can't connect — enable X25519MLKEM768"},
		{"TLS 1.3 without PQ",
			build(spec{defaultGroup: "X25519", classical: yes, v13: yes, v12: yes}),
			model.ClassTLS13NoPQ, model.TierUpgrade, 3, "TLS 1.3 without PQ groups — enable X25519MLKEM768, or upgrade if it isn't supported"},
		{"max TLS 1.2",
			build(spec{defaultGroup: "X25519", classical: yes, v12: yes}),
			model.ClassNoTLS13, model.TierUpgrade, 3, "Max TLS 1.2, so PQ is impossible — upgrade to a TLS 1.3 stack with PQ support"},
		{"max TLS 1.0, legacy",
			build(spec{defaultGroup: "P-256", classical: yes, v10: yes, legacy: yes}),
			model.ClassNoTLS13, model.TierUpgrade, 3, "Max TLS 1.0, so PQ is impossible — upgrade to a TLS 1.3 stack with PQ support · TLS 1.0/1.1 enabled"},
		{"legacy doesn't change a GOOD tier",
			build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes, v12: yes, v10: yes, legacy: yes}),
			model.ClassPQPreferred, model.TierGood, 1, "PQ preferred (X25519MLKEM768); classical also accepted · TLS 1.0/1.1 enabled"},
		{"intolerance overrides to UPGRADE",
			build(spec{groups: map[string]model.TriState{"MLKEM512": yes, "X25519MLKEM768": inc}, classical: yes, v13: yes, intolerance: yes}),
			model.ClassPQAvailable, model.TierUpgrade, 3, "PQ supported (MLKEM512) but browser-like clients can't connect · fails when offered a PQ key share (large ClientHello dropped) — check middleboxes and load balancers on the path"},
		// The override keeps the row's own reason, so "Max TLS 1.2" isn't
		// hidden behind the middlebox advice.
		{"intolerance keeps the row's reason: max TLS 1.2",
			build(spec{classical: yes, v12: yes, intolerance: yes}),
			model.ClassNoTLS13, model.TierUpgrade, 3, "Max TLS 1.2, so PQ is impossible — upgrade to a TLS 1.3 stack with PQ support · fails when offered a PQ key share (large ClientHello dropped) — check middleboxes and load balancers on the path"},
		{"intolerance keeps the row's reason: TLS 1.3 without PQ",
			build(spec{classical: yes, v13: yes, intolerance: yes}),
			model.ClassTLS13NoPQ, model.TierUpgrade, 3, "TLS 1.3 without PQ groups — enable X25519MLKEM768, or upgrade if it isn't supported · fails when offered a PQ key share (large ClientHello dropped) — check middleboxes and load balancers on the path"},
		{"intolerance, TLS 1.3 unclear and no classification: the intolerance reason alone",
			build(spec{classical: yes, v13: inc, v12: yes, intolerance: yes}),
			"", model.TierUpgrade, 3, "Fails when offered a PQ key share (large ClientHello dropped) — check middleboxes and load balancers on the path"},
		// "Can't connect" is said only when the browser-like offer was
		// refused with an alert (intolerance "no"), not after any failure.
		{"PQ available, browser-like handshake inconclusive",
			build(spec{groups: map[string]model.TriState{"MLKEM1024": yes}, classical: yes, v13: yes, intolerance: inc}),
			model.ClassPQAvailable, model.TierReconfigure, 2, "PQ supported (MLKEM1024) but the browser-like handshake was inconclusive — rerun to see what browser-like clients get"},
		{"PQ available, X25519MLKEM768 itself supported but the browser-like offer refused",
			build(spec{groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes}),
			model.ClassPQAvailable, model.TierReconfigure, 2, "PQ supported (X25519MLKEM768) but the browser-like offer was refused — check why a client offering it alongside classical groups is rejected"},
		{"PQ only, browser-like handshake inconclusive",
			build(spec{groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: no, v13: yes, intolerance: inc}),
			model.ClassPQOnly, model.TierGood, 1, "PQ only (X25519MLKEM768) · browser-like handshake inconclusive"},
		{"intolerance, no PQ conclusion",
			build(spec{groups: map[string]model.TriState{"X25519MLKEM768": inc, "SecP256r1MLKEM768": inc}, classical: yes, v13: yes, intolerance: yes}),
			"", model.TierUpgrade, 3, "Fails when offered a PQ key share (large ClientHello dropped) — check middleboxes and load balancers on the path"},
		{"PQ probes didn't complete: never red by default",
			build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"SecP256r1MLKEM768": inc}, classical: yes, v13: yes}),
			"", model.TierNotAssessed, 9, "inconclusive: some PQ probes didn't complete"},
		{"no PQ, TLS 1.3 unclear",
			build(spec{classical: yes, v13: inc, v12: yes}),
			"", model.TierUpgrade, 3, "No PQ groups found (TLS 1.3 support inconclusive) — upgrade to a TLS 1.3 stack with PQ support"},
		// The legacy note appears in every verdict path.
		{"intolerance keeps the legacy note",
			build(spec{groups: map[string]model.TriState{"X25519MLKEM768": inc}, classical: yes, v13: yes, v10: yes, intolerance: yes, legacy: yes}),
			"", model.TierUpgrade, 3, "Fails when offered a PQ key share (large ClientHello dropped) — check middleboxes and load balancers on the path · TLS 1.0/1.1 enabled"},
		{"inconclusive keeps the legacy note",
			build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"SecP256r1MLKEM768": inc}, classical: yes, v13: yes, v10: yes, legacy: yes}),
			"", model.TierNotAssessed, 9, "inconclusive: some PQ probes didn't complete · TLS 1.0/1.1 enabled"},
		// Inconclusive inputs from probes closed without a TLS alert: never
		// read as "no".
		{"follow-ups closed after P1 got PQ: preferred, not PQ only",
			build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes, "SecP256r1MLKEM768": inc, "MLKEM1024": inc},
				classical: inc, v13: yes, v12: inc, v11: inc, v10: inc, legacy: inc}),
			model.ClassPQPreferred, model.TierGood, 1, "PQ preferred (X25519MLKEM768); classical acceptance inconclusive"},
		{"follow-ups closed after P1 got classical: not red",
			build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"X25519MLKEM768": inc, "SecP256r1MLKEM768": inc, "SecP384r1MLKEM1024": inc, "MLKEM512": inc, "MLKEM768": inc, "MLKEM1024": inc},
				classical: yes, v13: yes, v12: inc, v11: inc, v10: inc, legacy: inc}),
			"", model.TierNotAssessed, 9, "inconclusive: some PQ probes didn't complete"},
		{"one PQ group found, the rest closed: amber on what was seen",
			build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"X25519MLKEM768": yes, "MLKEM512": inc, "MLKEM768": inc}, classical: yes, v13: yes, v12: inc, legacy: inc}),
			model.ClassPQAvailable, model.TierReconfigure, 2, "PQ supported (X25519MLKEM768) but browser-like clients get X25519 — enable or prefer X25519MLKEM768"},
		{"P1 refused, pure ML-KEM found, C closed: not PQ only",
			build(spec{groups: map[string]model.TriState{"MLKEM1024": yes}, classical: inc, v13: yes, v12: inc, v11: inc, v10: inc, legacy: inc}),
			model.ClassPQAvailable, model.TierReconfigure, 2, "PQ supported (MLKEM1024) but browser-like clients can't connect — enable X25519MLKEM768"},
		{"legacy inconclusive adds no note",
			build(spec{defaultGroup: "X25519", classical: yes, v13: yes, v12: yes, v11: inc, v10: no, legacy: inc}),
			model.ClassTLS13NoPQ, model.TierUpgrade, 3, "TLS 1.3 without PQ groups — enable X25519MLKEM768, or upgrade if it isn't supported"},
		{"mTLS is noted",
			withMTLS(build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes})),
			model.ClassPQPreferred, model.TierGood, 1, "PQ preferred (X25519MLKEM768); classical also accepted · client certificate required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := Assess(c.in)
			var class model.Classification
			if a.Classification != nil {
				class = *a.Classification
			}
			if class != c.class || a.Tier != c.tier || a.TierRank != c.rank || a.Reason != c.reason {
				t.Errorf("Assess = {%q %q %d %q}\n          want {%q %q %d %q}",
					class, a.Tier, a.TierRank, a.Reason, c.class, c.tier, c.rank, c.reason)
			}
		})
	}
}

func TestAssessNonOKStatusesExplainTheCause(t *testing.T) {
	kind := func(k model.CauseKind) model.Cause { return model.Cause{Kind: k} }
	cases := []struct {
		status model.Status
		err    string
		cause  model.Cause
		want   string
		label  string // the summary's name for the cause
	}{
		{model.StatusTimeout, "dial tcp 192.0.2.1:443: i/o timeout", kind(model.CauseConnectTimeout), "timeout: no TCP connection", "timeout"},
		{model.StatusTimeout, "TLS handshake timed out", model.Cause{}, "timeout: no TLS reply", "timeout"},
		{model.StatusClosed, "dial tcp 192.0.2.1:443: connect: connection refused", model.Cause{}, "closed: connection refused", "closed"},
		{model.StatusClosed, "no open TCP port found by the prescan", kind(model.CausePrescan), "closed: no open port found by the prescan", "closed"},
		{model.StatusNoTLS, "tls: first record does not look like a TLS handshake", model.Cause{}, "no TLS: the port didn't answer with TLS", "no TLS"},
		{model.StatusHandshakeFailed, "received TLS alert: handshake failure (40)", model.Cause{}, "handshake failed: received TLS alert: handshake failure (40)", "handshake failed"},
		{model.StatusSkippedOutOfScope, "", model.Cause{}, "out of scope", "out of scope"},
		{model.StatusSkippedOutOfScope, "loopback address, where an enumerated name is probed only if --scope covers it", model.Cause{},
			"out of scope: loopback address, where an enumerated name is probed only if --scope covers it", "out of scope"},
		{model.StatusNXDomain, "lookup gone.example.com: no such host", model.Cause{}, "NXDOMAIN", "NXDOMAIN"},
		{model.StatusDNSError, "lookup slow.example.com: timed out", model.Cause{Kind: model.CauseLookup, Detail: "timed out"}, "DNS error: timed out", "DNS error"},
		{model.StatusError, "interrupted", kind(model.CauseInterrupted), "interrupted", "interrupted"},
		{model.StatusError, "internal error: boom", model.Cause{}, "error: internal error: boom", "error"},
		{model.StatusError, "", model.Cause{}, "error", "error"},

		// The typed cause decides, never the wording of the error: the same
		// causes with other words, and the old trigger words without the
		// cause.
		{model.StatusTimeout, "connect: no route in time", kind(model.CauseConnectTimeout), "timeout: no TCP connection", "timeout"},
		{model.StatusTimeout, "dial tcp 192.0.2.1:443: i/o timeout", model.Cause{}, "timeout: no TLS reply", "timeout"},
		{model.StatusClosed, "nothing listening, said the port scanner", kind(model.CausePrescan), "closed: no open port found by the prescan", "closed"},
		{model.StatusClosed, "the prescan has nothing to do with this one", model.Cause{}, "closed: connection refused", "closed"},
		{model.StatusDNSError, "lookup slow.example.com: timed out", model.Cause{}, "DNS error: lookup slow.example.com: timed out", "DNS error"},
		{model.StatusError, "interrupted", model.Cause{}, "error: interrupted", "error"},
		{model.StatusError, "stopped", kind(model.CauseInterrupted), "interrupted", "interrupted"},
		{model.StatusHandshakeFailed, "a: b: c", model.Cause{}, "handshake failed: a: b: c", "handshake failed"},
	}
	for _, c := range cases {
		r := model.Result{Status: c.status, Cause: c.cause}
		if c.err != "" {
			e := c.err
			r.Error = &e
		}
		a := Assess(r)
		if a.Classification != nil || a.Tier != model.TierNotAssessed || a.TierRank != 9 || a.Reason != c.want || a.Cause != c.label {
			t.Errorf("%s %q %+v: reason %q (%q), want %q (%q)", c.status, c.err, c.cause, a.Reason, a.Cause, c.want, c.label)
		}
	}
}

// The summary's cause is set for NOT_ASSESSED verdicts only.
func TestAssessmentCauseOnlyForNotAssessed(t *testing.T) {
	unsure := build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"SecP256r1MLKEM768": inc}, classical: yes, v13: yes})
	if a := Assess(unsure); a.Tier != model.TierNotAssessed || a.Cause != "inconclusive" {
		t.Errorf("inconclusive PQ probes: %+v", a)
	}
	unsure.Flags.LargeClientHelloIntolerance = yes // the override makes it UPGRADE
	if a := Assess(unsure); a.Tier != model.TierUpgrade || a.Cause != "" {
		t.Errorf("intolerance over inconclusive: %+v", a)
	}
	good := build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes})
	if a := Assess(good); a.Cause != "" {
		t.Errorf("GOOD has a cause: %+v", a)
	}
}

// An inconclusive input never gives a more favourable tier than the input
// could justify once known: for every combination of inputs, the tier with
// an "inconclusive" is NOT_ASSESSED, or no better than the worse of the two
// tiers that "yes" and "no" in its place would give.
func TestInconclusiveInputsNeverImproveTheTier(t *testing.T) {
	tri := []model.TriState{yes, no, inc}
	// The inputs the table reads: two PQ groups (one the browser-like
	// offer includes), classical acceptance, TLS 1.3 and TLS 1.2.
	type in struct{ hybrid, pure, classical, v13, v12 model.TriState }
	mk := func(i in, def string) model.Result {
		return build(spec{defaultGroup: def, groups: map[string]model.TriState{"X25519MLKEM768": i.hybrid, "MLKEM1024": i.pure},
			classical: i.classical, v13: i.v13, v12: i.v12})
	}
	fields := map[string]func(*in) *model.TriState{
		"X25519MLKEM768": func(i *in) *model.TriState { return &i.hybrid },
		"MLKEM1024":      func(i *in) *model.TriState { return &i.pure },
		"classical":      func(i *in) *model.TriState { return &i.classical },
		"TLS 1.3":        func(i *in) *model.TriState { return &i.v13 },
		"TLS 1.2":        func(i *in) *model.TriState { return &i.v12 },
	}
	checked := 0
	for _, def := range []string{"", "X25519", "X25519MLKEM768"} {
		for _, h := range tri {
			for _, p := range tri {
				for _, c := range tri {
					for _, v13 := range tri {
						for _, v12 := range tri {
							i := in{h, p, c, v13, v12}
							if def == "X25519MLKEM768" && h != yes {
								continue // P1 negotiating it proves it
							}
							got := Assess(mk(i, def))
							if got.Tier == model.TierNotAssessed {
								continue
							}
							for name, field := range fields {
								if *field(&i) != inc {
									continue
								}
								worst := 0
								for _, known := range []model.TriState{yes, no} {
									j := i
									*field(&j) = known
									if def == "X25519MLKEM768" && j.hybrid != yes {
										continue
									}
									if a := Assess(mk(j, def)); a.Tier != model.TierNotAssessed {
										worst = max(worst, a.TierRank)
									}
								}
								checked++
								if got.TierRank < worst {
									t.Errorf("default %q, %+v: %s with %s inconclusive, but knowing it could give tier rank %d",
										def, i, got.Tier, name, worst)
								}
							}
						}
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("nothing was checked")
	}
}

func TestFailOn(t *testing.T) {
	good := model.Result{Assessment: model.Assessment{Tier: model.TierGood}, Flags: model.Flags{LegacyTLS: no}}
	amber := model.Result{Assessment: model.Assessment{Tier: model.TierReconfigure}}
	red := model.Result{Assessment: model.Assessment{Tier: model.TierUpgrade}}
	legacy := model.Result{Assessment: model.Assessment{Tier: model.TierGood}, Flags: model.Flags{LegacyTLS: yes}}
	grey := model.Result{Assessment: model.Assessment{Tier: model.TierNotAssessed}}
	greyLegacy := model.Result{Assessment: model.Assessment{Tier: model.TierNotAssessed}, Flags: model.Flags{LegacyTLS: yes}}

	cases := []struct {
		spec string
		r    model.Result
		want bool
	}{
		{"", red, false},
		{"amber", amber, true},
		{"amber", red, true}, // amber means "amber or worse"
		{"amber", good, false},
		{"red", amber, false},
		{"red", red, true},
		{"legacy", legacy, true},
		{"legacy", red, false},
		{"amber,legacy", legacy, true},
		{" red , legacy ", red, true},
		{"red", grey, false},
		{"legacy", greyLegacy, false}, // never met by an unassessed endpoint
		{"reconfigure", amber, true},  // tier names work too
		{"upgrade", red, true},
		{"upgrade", amber, false},
	}
	for _, c := range cases {
		f, err := ParseFailOn(c.spec)
		if err != nil {
			t.Fatalf("ParseFailOn(%q): %v", c.spec, err)
		}
		if got := f.Triggered(c.r); got != c.want {
			t.Errorf("ParseFailOn(%q).Triggered(%s) = %v, want %v", c.spec, c.r.Assessment.Tier, got, c.want)
		}
	}
	for _, bad := range []string{"green", "amber,", "RED!"} {
		if _, err := ParseFailOn(bad); err == nil {
			t.Errorf("ParseFailOn(%q): expected error", bad)
		}
	}
}

// The ECDSA P-256 findings are notes: they never change the tier, at most
// one CA note is given, and the server-key note follows it.
func TestCertKeyNotes(t *testing.T) {
	const (
		issuing         = " · issuing CA key is ECDSA P-256: Chrome plans to distrust it from 15 Mar 2027 — get a replacement certificate from a CA without a P-256 key"
		issuingInferred = " · issuing CA key looks ECDSA P-256 (inferred): Chrome plans to distrust it from 15 Mar 2027 — get a replacement certificate from a CA without a P-256 key"
		higher          = " · chain has an ECDSA P-256 CA key: Chrome may distrust from 15 Mar 2027"
		rootInferred    = " · root CA key looks ECDSA P-256 (inferred): Chrome may distrust from 15 Mar 2027"
		leaf            = " · server key is ECDSA P-256 (not distrusted; migration advised)"
	)
	good := spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes, v12: yes}
	red := spec{defaultGroup: "P-256", classical: yes, v12: yes, v10: yes, legacy: yes}
	base := func(s spec) string { return Assess(build(s)).Reason }

	cases := []struct {
		name string
		s    spec
		keys model.CertKeys
		want string // appended to the reason without the keys
	}{
		{"none", good, model.CertKeys{}, ""},
		{"issuing", good, model.CertKeys{CA: model.CAKeyIssuing}, issuing},
		{"issuing inferred", good, model.CertKeys{CA: model.CAKeyIssuingInferred}, issuingInferred},
		{"higher", good, model.CertKeys{CA: model.CAKeyHigher}, higher},
		{"root inferred", good, model.CertKeys{CA: model.CAKeyRootInferred}, rootInferred},
		{"server key only", good, model.CertKeys{LeafP256: true}, leaf},
		{"issuing and server key", good, model.CertKeys{CA: model.CAKeyIssuing, LeafP256: true}, issuing + leaf},
		{"after the legacy note", red, model.CertKeys{CA: model.CAKeyHigher, LeafP256: true}, higher + leaf},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := build(c.s)
			want := Assess(r)
			r.CertKeys = c.keys
			got := Assess(r)
			if got.Tier != want.Tier || got.TierRank != want.TierRank || !equalClass(got.Classification, want.Classification) {
				t.Errorf("the keys changed the verdict: %s/%v, want %s/%v", got.Tier, got.Classification, want.Tier, want.Classification)
			}
			if got.Reason != base(c.s)+c.want {
				t.Errorf("reason = %q\nwant     %q", got.Reason, base(c.s)+c.want)
			}
		})
	}
}

func equalClass(a, b *model.Classification) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// An endpoint that wasn't assessed gets no certificate notes, whether it
// was unreachable or its PQ probes were inconclusive: its reason is about
// why it wasn't assessed. The notes, the table's count and --fail-on all
// cover the same endpoints.
func TestCertKeyNotesNotOnUnassessedEndpoints(t *testing.T) {
	keys := model.CertKeys{CA: model.CAKeyIssuing, LeafP256: true}
	unreachable := model.Result{Status: model.StatusTimeout, CertKeys: keys}
	inconclusive := build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"SecP256r1MLKEM768": inc}, classical: yes, v13: yes})
	inconclusive.CertKeys = keys
	for name, r := range map[string]model.Result{"unreachable": unreachable, "inconclusive": inconclusive} {
		a := Assess(r)
		if a.Tier != model.TierNotAssessed {
			t.Fatalf("%s: tier %s, want NOT_ASSESSED", name, a.Tier)
		}
		if strings.Contains(a.Reason, "P-256") {
			t.Errorf("%s: reason = %q; want no certificate note", name, a.Reason)
		}
		r.Assessment = a
		if HasP256CA(r) {
			t.Errorf("%s: HasP256CA = true for an unassessed endpoint", name)
		}
	}
	assessed := build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes})
	assessed.CertKeys = keys
	assessed.Assessment = Assess(assessed)
	if !HasP256CA(assessed) {
		t.Error("HasP256CA = false for an assessed endpoint with a P-256 issuing CA")
	}
	assessed.CertKeys = model.CertKeys{LeafP256: true}
	if HasP256CA(assessed) {
		t.Error("HasP256CA = true for a P-256 server key alone")
	}
}

// assessment.p256_ca and assessment.server_key_p256 say what the notes
// say, for the same endpoints as the table's count and --fail-on p256-ca:
// they are null for an endpoint that wasn't assessed.
func TestAssessmentRecordsTheP256Findings(t *testing.T) {
	withCert := func(r model.Result) model.Result {
		r.Cert = &model.Cert{SHA256: "ab"}
		return r
	}
	good := build(spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes})
	inconclusive := build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"SecP256r1MLKEM768": inc}, classical: yes, v13: yes})
	for _, base := range []struct {
		name string
		r    model.Result
	}{
		{"assessed", withCert(good)},
		{"assessed, no certificate recorded", good},
		{"inconclusive", withCert(inconclusive)},
		{"unreachable", withCert(model.Result{Status: model.StatusTimeout})},
		{"intercepted", withCert(model.Result{Status: model.StatusIntercepted})},
	} {
		for f := model.CAKeyNone; f <= model.CAKeyIssuing; f++ {
			for _, leaf := range []bool{false, true} {
				r := base.r
				if r.Cert == nil && (f != model.CAKeyNone || leaf) {
					continue // the keys are read from the certificate recorded
				}
				r.CertKeys = model.CertKeys{CA: f, LeafP256: leaf}
				r.Assessment = Assess(r)
				a := r.Assessment
				name := fmt.Sprintf("%s, %v, server key P-256 %v", base.name, f, leaf)
				if a.Tier == model.TierNotAssessed {
					if a.P256CA != nil || a.ServerKeyP256 != nil {
						t.Errorf("%s: p256_ca %v, server_key_p256 %v; want null for NOT_ASSESSED", name, a.P256CA, a.ServerKeyP256)
					}
				} else {
					wantKey := model.NotTested
					if r.Cert != nil {
						wantKey = map[bool]model.TriState{false: model.No, true: model.Yes}[leaf]
					}
					if a.P256CA == nil || *a.P256CA != f || a.ServerKeyP256 == nil || *a.ServerKeyP256 != wantKey {
						t.Errorf("%s: p256_ca %v, server_key_p256 %v; want %v, %v", name, a.P256CA, a.ServerKeyP256, f, wantKey)
					}
				}
				hasCA := a.P256CA != nil && *a.P256CA != model.CAKeyNone
				if hasCA != HasP256CA(r) || hasCA != strings.Contains(a.Reason, "CA key") {
					t.Errorf("%s: p256_ca %v, but HasP256CA %v and reason %q", name, a.P256CA, HasP256CA(r), a.Reason)
				}
				hasKey := a.ServerKeyP256 != nil && *a.ServerKeyP256 == model.Yes
				if hasKey != strings.Contains(a.Reason, leafKeyNote) {
					t.Errorf("%s: server_key_p256 %v, but reason %q", name, a.ServerKeyP256, a.Reason)
				}
			}
		}
	}
}

func TestFailOnP256CA(t *testing.T) {
	withCA := func(tier model.Tier, f model.CAKeyFinding) model.Result {
		return model.Result{Status: model.StatusOK, Assessment: model.Assessment{Tier: tier}, CertKeys: model.CertKeys{CA: f}}
	}
	cases := []struct {
		spec string
		r    model.Result
		want bool
	}{
		{"p256-ca", withCA(model.TierGood, model.CAKeyIssuing), true},
		{"p256-ca", withCA(model.TierGood, model.CAKeyIssuingInferred), true},
		{"p256-ca", withCA(model.TierUpgrade, model.CAKeyHigher), true},
		{"p256-ca", withCA(model.TierReconfigure, model.CAKeyRootInferred), true},
		{"p256-ca", withCA(model.TierGood, model.CAKeyNone), false},
		{"p256-ca", model.Result{Status: model.StatusOK, Assessment: model.Assessment{Tier: model.TierGood}, CertKeys: model.CertKeys{LeafP256: true}}, false},
		{"p256-ca", withCA(model.TierNotAssessed, model.CAKeyIssuing), false}, // never met by an unassessed endpoint
		{"red", withCA(model.TierGood, model.CAKeyIssuing), false},
		{"red,p256-ca", withCA(model.TierGood, model.CAKeyIssuing), true},
	}
	for _, c := range cases {
		f, err := ParseFailOn(c.spec)
		if err != nil {
			t.Fatalf("ParseFailOn(%q): %v", c.spec, err)
		}
		if got := f.Triggered(c.r); got != c.want {
			t.Errorf("ParseFailOn(%q).Triggered(%s, %v) = %v, want %v", c.spec, c.r.Assessment.Tier, c.r.CertKeys.CA, got, c.want)
		}
	}
	if _, err := ParseFailOn("p256"); err == nil {
		t.Error(`ParseFailOn("p256"): expected error`)
	}
	_, err := ParseFailOn("nonsense")
	if err == nil || !strings.Contains(err.Error(), "p256-ca") {
		t.Errorf("ParseFailOn error %v; want it to list p256-ca", err)
	}
}

// An endpoint whose PQ probes didn't complete is NOT_ASSESSED even though
// its status is ok, so it doesn't meet --fail-on legacy, whatever its TLS
// versions.
func TestFailOnLegacyIgnoresAnInconclusiveEndpoint(t *testing.T) {
	r := build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"SecP256r1MLKEM768": inc}, classical: yes, v13: yes, v10: yes, legacy: yes})
	r.Assessment = Assess(r)
	if r.Assessment.Tier != model.TierNotAssessed || r.Flags.LegacyTLS != yes {
		t.Fatalf("tier %s, legacy_tls %s; want NOT_ASSESSED with TLS 1.0 enabled", r.Assessment.Tier, r.Flags.LegacyTLS)
	}
	f, _ := ParseFailOn("legacy")
	if f.Triggered(r) {
		t.Errorf("--fail-on legacy is met by a NOT_ASSESSED endpoint (%q)", r.Assessment.Reason)
	}
}

func TestP256CASummary(t *testing.T) {
	for n, want := range map[int]string{
		0: "",
		1: "1 endpoint has an ECDSA P-256 CA key in its certificate chain (Chrome distrust planned 15 Mar 2027)",
		3: "3 endpoints have an ECDSA P-256 CA key in their certificate chain (Chrome distrust planned 15 Mar 2027)",
	} {
		if got := P256CASummary(n); got != want {
			t.Errorf("P256CASummary(%d) = %q, want %q", n, got, want)
		}
	}
}

// The README tells people to find the CA notes in JSON Lines by the words
// "CA key": every CA note has them, and the server-key note doesn't.
func TestCANotesAndOnlyThemSayCAKey(t *testing.T) {
	for f, n := range caKeyNote {
		if !strings.Contains(n, "CA key") {
			t.Errorf("%v note %q lacks \"CA key\"", f, n)
		}
	}
	if len(caKeyNote) != 4 {
		t.Errorf("%d CA notes, want 4", len(caKeyNote))
	}
	if strings.Contains(leafKeyNote, "CA key") {
		t.Errorf("server-key note %q says \"CA key\"", leafKeyNote)
	}
}
