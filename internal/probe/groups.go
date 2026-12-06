package probe

import "crypto/tls"

// Engine names the TLS implementation that performs a probe. It is also the
// value recorded in the output's confirmed_by fields.
type Engine string

const (
	EngineStd     Engine = "crypto/tls"
	EngineZcrypto Engine = "zcrypto"
)

// Group is one key-exchange group in the registry.
type Group struct {
	ID     tls.CurveID
	Name   string // the name used in output (JSON keys, CSV columns, reasons)
	PQ     bool   // post-quantum (hybrid or pure ML-KEM)
	Probe  bool   // probed individually by a P-group probe (every PQ group today)
	Engine Engine // implementation used for that probe
	// KeyShare is the size in bytes of the client key share a probe for
	// this group sends (FIPS 203 encapsulation keys, plus the classical
	// share for hybrids). It decides whether the probe's ClientHello is
	// larger than the browser-like one (largerThanBrowserLike).
	KeyShare int
}

// browserLikeExtra is what the browser-like ClientHello carries beyond its
// X25519MLKEM768 key share that a single-group probe doesn't: the X25519
// share entry (36 bytes) and three more group IDs (6 bytes).
// TestRegistryKnowsWhichProbesAreLargerThanTheBrowserLikeOffer checks the
// result against the sizes on the wire.
const browserLikeExtra = 42

// largerThanBrowserLike reports whether a probe for g alone sends a larger
// ClientHello than the browser-like offer (P1). An answer to such a probe
// shows the path passes ClientHellos of P1's size.
func (g Group) largerThanBrowserLike() bool {
	hybrid, _ := GroupByID(tls.X25519MLKEM768)
	return g.KeyShare > hybrid.KeyShare+browserLikeExtra
}

// Pure ML-KEM code points that crypto/tls doesn't define (draft-ietf-tls-mlkem).
const (
	groupMLKEM512 = tls.CurveID(0x0200)
	groupMLKEM768 = tls.CurveID(0x0201)
)

// Groups is the single source of truth for key-exchange groups.
// Probes, JSON keys and CSV columns all iterate over it, in this order.
// Moving MLKEM512/MLKEM768 to EngineStd once Go implements them is a
// one-line change each.
var Groups = []Group{
	{ID: tls.X25519MLKEM768, Name: "X25519MLKEM768", PQ: true, Probe: true, Engine: EngineStd, KeyShare: 1216},
	{ID: tls.SecP256r1MLKEM768, Name: "SecP256r1MLKEM768", PQ: true, Probe: true, Engine: EngineStd, KeyShare: 1249},
	{ID: tls.SecP384r1MLKEM1024, Name: "SecP384r1MLKEM1024", PQ: true, Probe: true, Engine: EngineStd, KeyShare: 1665},
	{ID: groupMLKEM512, Name: "MLKEM512", PQ: true, Probe: true, Engine: EngineZcrypto, KeyShare: 800},
	{ID: groupMLKEM768, Name: "MLKEM768", PQ: true, Probe: true, Engine: EngineZcrypto, KeyShare: 1184},
	{ID: tls.MLKEM1024, Name: "MLKEM1024", PQ: true, Probe: true, Engine: EngineStd, KeyShare: 1568},
	{ID: tls.X25519, Name: "X25519", PQ: false, Probe: false, Engine: EngineStd},
	{ID: tls.CurveP256, Name: "P-256", PQ: false, Probe: false, Engine: EngineStd},
	{ID: tls.CurveP384, Name: "P-384", PQ: false, Probe: false, Engine: EngineStd},
	{ID: tls.CurveP521, Name: "P-521", PQ: false, Probe: false, Engine: EngineStd},
}

// BrowserLikeOffer is the P1 offer. Go ignores the order of
// CurvePreferences and applies its own, which matches this one.
var BrowserLikeOffer = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}

// FallbackOffer is the P1b offer: classical only, a small ClientHello.
var FallbackOffer = []tls.CurveID{tls.X25519, tls.CurveP256}

// ClassicalOffer is the C probe's offer: every classical group.
var ClassicalOffer = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

// PQGroups returns the post-quantum groups in registry order.
func PQGroups() []Group {
	var out []Group
	for _, g := range Groups {
		if g.PQ {
			out = append(out, g)
		}
	}
	return out
}

// GroupByName looks a group up by its output name.
func GroupByName(name string) (Group, bool) {
	for _, g := range Groups {
		if g.Name == name {
			return g, true
		}
	}
	return Group{}, false
}

// GroupByID looks a group up by code point.
func GroupByID(id tls.CurveID) (Group, bool) {
	for _, g := range Groups {
		if g.ID == id {
			return g, true
		}
	}
	return Group{}, false
}
