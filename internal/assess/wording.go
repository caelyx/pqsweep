package assess

import (
	"fmt"
	"strings"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

// Texts about verdicts that aren't a reason for one endpoint: the caveat
// printed with every table and in --help, and the legend of the tiers.
// They live here with the reasons, so every statement of what a verdict
// means has one home.

// Caveat says, in one line, what no verdict covers. A table pasted into a
// report carries it, so GOOD isn't read as more than it is.
const Caveat = "pqsweep assesses TLS key exchange only. Certificates are checked only for ECDSA P-256 keys (Chrome's planned 2027 CA distrust); signatures, data at rest and other protocols are not assessed."

// browserLikePQ returns the names of the PQ groups in the browser-like
// offer, from the offer constant and the registry.
func browserLikePQ() []string {
	var names []string
	for _, id := range probe.BrowserLikeOffer {
		if g, ok := probe.GroupByID(id); ok && g.PQ {
			names = append(names, g.Name)
		}
	}
	return names
}

// BrowserLikePQ names the PQ key-exchange group a browser-like client
// offers ("X25519MLKEM768"): what the reasons and the help tell someone to
// enable. If the offer ever has several, they are joined with "or".
func BrowserLikePQ() string { return strings.Join(browserLikePQ(), " or ") }

// LegendEntry says what one tier means.
type LegendEntry struct {
	Tier    model.Tier
	Meaning string
}

// Legend says, for each tier in order, what a result in it established and
// what to do next. It claims no more than the probes show: GOOD is about
// the key exchange a browser-like client negotiates, nothing else.
func Legend() []LegendEntry {
	pq := BrowserLikePQ()
	return []LegendEntry{
		{model.TierGood, "a browser-like client negotiates a PQ key-exchange group (" + pq + "), or the endpoint accepts only PQ key exchange"},
		{model.TierReconfigure, "PQ key exchange is supported, but a browser-like client doesn't get it: enable or prefer " + pq},
		{model.TierUpgrade, "no PQ key exchange found: enable " + pq + " if the TLS software has it, otherwise upgrade it (or fix a middlebox that drops the larger handshake)"},
		{model.TierNotAssessed, "not established: unreachable, not TLS, out of scope or inconclusive. The reason says why; it is not a pass"},
	}
}

// ChromeP256Distrust is the date from which Chrome intends to stop
// trusting ECDSA P-256 CA keys, as announced on 3 December 2026
// ("Keeping HTTPS Connections Safe in Chrome", blog.google).
const ChromeP256Distrust = "15 Mar 2027"

// caKeyNote is the note for each finding about ECDSA P-256 CA keys. A
// finding about the issuing CA is definite, because every path Chrome
// could build goes through that key; one higher up is a "may", because
// Chrome might build a path that avoids it.
var caKeyNote = map[model.CAKeyFinding]string{
	model.CAKeyIssuing:         "issuing CA key is ECDSA P-256: Chrome plans to distrust it from " + ChromeP256Distrust + " — get a replacement certificate",
	model.CAKeyIssuingInferred: "issuing CA key looks ECDSA P-256 (inferred): Chrome plans to distrust it from " + ChromeP256Distrust + " — get a replacement certificate",
	model.CAKeyHigher:          "chain has an ECDSA P-256 CA key: Chrome may distrust from " + ChromeP256Distrust,
	model.CAKeyRootInferred:    "root CA key looks ECDSA P-256 (inferred): Chrome may distrust from " + ChromeP256Distrust,
}

// leafKeyNote is the note for a server certificate with its own ECDSA
// P-256 key, which Chrome advises migrating but doesn't distrust.
const leafKeyNote = "server key is ECDSA P-256 (not distrusted; migration advised)"

// certKeyNotes returns the notes for what the served chain shows: the
// strongest CA finding, then the server key. They never change the tier.
func certKeyNotes(k model.CertKeys) string {
	var s string
	if n, ok := caKeyNote[k.CA]; ok {
		s += " · " + n
	}
	if k.LeafP256 {
		s += " · " + leafKeyNote
	}
	return s
}

// P256CASummary is the table's note on how many assessed endpoints have
// an ECDSA P-256 CA key in their chain (HasP256CA); empty when none do.
func P256CASummary(n int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return "1 endpoint has an ECDSA P-256 CA key in its certificate chain (Chrome distrust planned " + ChromeP256Distrust + ")"
	}
	return fmt.Sprintf("%d endpoints have an ECDSA P-256 CA key in their certificate chain (Chrome distrust planned %s)", n, ChromeP256Distrust)
}
