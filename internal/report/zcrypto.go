package report

import (
	"fmt"
	"strings"

	"github.com/caelyx/pqsweep/internal/model"
)

// A server can make a zcrypto handshake overrun the timeout. The handshake
// is then abandoned, and while too many abandoned ones are still running,
// zcrypto probes of every endpoint are declined (see internal/probe and
// model.ZcryptoCutShort). A declined probe is inconclusive, so an endpoint
// that would have had a verdict may be NOT_ASSESSED, which the table hides
// for enumerated names and --fail-on doesn't count. ZcryptoTally says so.

// ZcryptoTally counts the endpoints whose zcrypto probes were cut short.
type ZcryptoTally struct {
	overran  int      // endpoints whose handshake was abandoned
	named    []string // the first maxNamed of them, as the table names them
	declined int      // other endpoints with zcrypto probes declined
}

// maxNamed is how many endpoints the warning names.
const maxNamed = 5

// ZcryptoDeclinedNow is the warning given when the first endpoint with
// declined zcrypto probes is recorded, so that a long run's operator
// knows before it ends.
const ZcryptoDeclinedNow = "zcrypto probes are being declined, as too many abandoned zcrypto handshakes are running; " +
	"the endpoints affected may show NOT_ASSESSED instead of a verdict, and are counted at the end of the run"

// Add counts r. It reports whether r is the first endpoint counted that
// had zcrypto probes declined (and no handshake of its own abandoned).
func (z *ZcryptoTally) Add(r model.Result) (firstDeclined bool) {
	switch {
	case r.Zcrypto.Abandoned:
		z.overran++
		if len(z.named) < maxNamed {
			z.named = append(z.named, HostCell(r, true))
		}
	case r.Zcrypto.Declined:
		z.declined++
		return z.declined == 1
	}
	return false
}

// counts is the statement both Summary and Warning make: how many
// handshakes were abandoned (and, after a colon, which, when names is
// non-empty), then how many other endpoints had zcrypto probes declined.
func (z *ZcryptoTally) counts(names string) string {
	var parts []string
	if z.overran > 0 {
		s := "1 endpoint's handshake made zcrypto overrun the timeout (possibly hostile) and was abandoned"
		if z.overran > 1 {
			s = fmt.Sprintf("%d endpoints' handshakes made zcrypto overrun the timeout (possibly hostile) and were abandoned", z.overran)
		}
		if names != "" {
			s += ": " + names
		}
		parts = append(parts, s)
	}
	if z.declined > 0 {
		had := plural(z.declined, "endpoint") + " had"
		why := ", as too many abandoned zcrypto handshakes were running,"
		if z.overran > 0 {
			had = plural(z.declined, "other endpoint") + " had"
			why = " while they ran,"
			if z.overran == 1 {
				why = " while it ran,"
			}
		}
		parts = append(parts, had+" zcrypto probes declined"+why+" and may show NOT_ASSESSED instead of a verdict")
	}
	return strings.Join(parts, "; ")
}

// Summary is the table's note, or "" if no zcrypto probe was cut short.
func (z *ZcryptoTally) Summary() string {
	if z.overran == 0 && z.declined == 0 {
		return ""
	}
	return z.counts("") + " (details: error in JSON Lines and the CSV)"
}

// Warning is the warning at the end of a run, or "" if no zcrypto probe
// was cut short. It names the endpoints whose handshakes were abandoned
// (the first maxNamed), and says how to assess the others.
func (z *ZcryptoTally) Warning() string {
	if z.overran == 0 && z.declined == 0 {
		return ""
	}
	names := strings.Join(z.named, ", ")
	if more := z.overran - len(z.named); more > 0 {
		names += fmt.Sprintf(" and %d more", more)
	}
	s := z.counts(names)
	if z.declined == 0 {
		return s
	}
	them, their := "them", "their"
	if z.declined == 1 {
		them, their = "it", "its"
	}
	without := ""
	switch {
	case z.overran == 1:
		without = " without the endpoint named"
	case z.overran > 1:
		without = " without the endpoints named"
	}
	return s + " (" + their + ` error says "too many abandoned zcrypto handshakes"): scan ` + them + " again" + without +
		" to assess " + them + ", or use --show-unassessed to see " + them + " in the table"
}
