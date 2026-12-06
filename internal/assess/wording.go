package assess

import (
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
const Caveat = "pqsweep assesses TLS key exchange only; certificates and signatures, data at rest and other protocols are not assessed."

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
