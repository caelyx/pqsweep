package assess

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

// The group a reason tells someone to enable is the PQ member of the
// browser-like offer, taken from the offer and the registry: changing the
// offer changes the advice.
func TestReasonsNameTheBrowserLikeOffersPQGroups(t *testing.T) {
	if got := BrowserLikePQ(); got != "X25519MLKEM768" {
		t.Fatalf("BrowserLikePQ() = %q", got)
	}
	old := probe.BrowserLikeOffer
	t.Cleanup(func() { probe.BrowserLikeOffer = old })
	probe.BrowserLikeOffer = []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519MLKEM768, tls.X25519}

	const both = "SecP256r1MLKEM768 or X25519MLKEM768"
	if got := BrowserLikePQ(); got != both {
		t.Fatalf("BrowserLikePQ() = %q, want %q", got, both)
	}
	for name, c := range map[string]struct {
		in   model.Result
		want string
	}{
		"available, classical negotiated": {build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"MLKEM1024": yes}, classical: yes, v13: yes}),
			"PQ supported (MLKEM1024) but browser-like clients get X25519 — enable or prefer " + both},
		"available, offer refused": {build(spec{groups: map[string]model.TriState{"MLKEM1024": yes}, classical: yes, v13: yes}),
			"PQ supported (MLKEM1024) but browser-like clients can't connect — enable " + both},
		"TLS 1.3 without PQ": {build(spec{defaultGroup: "X25519", classical: yes, v13: yes}),
			"TLS 1.3 without PQ groups — enable " + both + ", or upgrade if it isn't supported"},
		// A group of the offer is itself supported, so enabling it can't be
		// the fix; before, only X25519MLKEM768 counted.
		"available, an offered group supported yet refused": {build(spec{groups: map[string]model.TriState{"SecP256r1MLKEM768": yes}, classical: yes, v13: yes}),
			"PQ supported (SecP256r1MLKEM768) but the browser-like offer was refused — check why a client offering it alongside classical groups is rejected"},
	} {
		if got := Assess(c.in).Reason; got != c.want {
			t.Errorf("%s: reason %q, want %q", name, got, c.want)
		}
	}
	for _, e := range Legend() {
		if strings.Contains(e.Meaning, "MLKEM") && !strings.Contains(e.Meaning, both) {
			t.Errorf("legend for %s names a group that isn't from the offer: %q", e.Tier, e.Meaning)
		}
	}
}

// The legend says what each verdict established and no more: GOOD is about key
// exchange with a browser-like client, and NOT_ASSESSED is not a pass.
func TestLegendClaimsOnlyWhatWasEstablished(t *testing.T) {
	legend := map[model.Tier]string{}
	for _, e := range Legend() {
		legend[e.Tier] = e.Meaning
	}
	if len(legend) != len(model.Tiers) {
		t.Fatalf("legend covers %d tiers, want %d", len(legend), len(model.Tiers))
	}
	good := legend[model.TierGood]
	if !strings.Contains(good, "browser-like client") || !strings.Contains(good, "key-exchange group") || !strings.Contains(good, "X25519MLKEM768") {
		t.Errorf("GOOD = %q; want it to say a browser-like client negotiates a PQ key-exchange group", good)
	}
	for _, overclaim := range []string{"nothing", "Nothing", "safe", "secure", "ready", "protected"} {
		if strings.Contains(good, overclaim) {
			t.Errorf("GOOD = %q; it shouldn't say %q", good, overclaim)
		}
	}
	if na := legend[model.TierNotAssessed]; !strings.Contains(na, "not established") {
		t.Errorf("NOT_ASSESSED = %q; want it to say the result was not established", na)
	}
	if na := legend[model.TierNotAssessed]; !strings.Contains(na, "(intercepted)") {
		t.Errorf("NOT_ASSESSED = %q; want it to name intercepted DNS answers", na)
	}
	if up := legend[model.TierUpgrade]; !strings.Contains(up, "enable") || !strings.Contains(up, "upgrade") {
		t.Errorf("UPGRADE = %q; want both the configuration change and the upgrade", up)
	}
	for _, want := range []string{"key exchange only", "ertificates are checked only for ECDSA P-256 keys", "signatures", "data at rest", "other protocols", "not assessed"} {
		if !strings.Contains(Caveat, want) {
			t.Errorf("Caveat = %q; want it to mention %q", Caveat, want)
		}
	}
	if strings.Contains(Caveat, "\n") {
		t.Errorf("Caveat must be one line: %q", Caveat)
	}
}
