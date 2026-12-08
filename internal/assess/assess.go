// Package assess turns an observed model.Result into a verdict. It is pure and
// driven by one ordered rule table; the report writers use its output and
// never re-derive anything.
package assess

import (
	"fmt"
	"slices"
	"strings"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

// facts are the inputs every rule reads, derived once from a Result.
type facts struct {
	r            model.Result
	pqYes        []string // PQ groups supported, in registry order
	pqUnknown    bool     // some PQ group probe didn't complete
	defaultGroup string   // what the browser-like probe got; "" if nothing
	defaultIsPQ  bool
	classical    model.TriState
	tls13        model.TriState
	maxVersion   string
	intolerance  model.TriState // large_clienthello_intolerance
}

// How the browser-like handshake (P1) ended when it negotiated nothing
// (defaultGroup == ""). The probe sets intolerance "no" when the server
// answered the browser-like offer, so with no default group that answer
// was a TLS alert: browser-like clients can't connect. "yes" means the
// offer was dropped twice on a path that passes a small ClientHello.
// Anything else means the browser-like result isn't known.
func (f facts) browserLikeRefused() bool { return f.defaultGroup == "" && f.intolerance == model.No }
func (f facts) browserLikeDropped() bool { return f.defaultGroup == "" && f.intolerance == model.Yes }

func gather(r model.Result) facts {
	f := facts{r: r, classical: r.PQ.ClassicalAccepted, tls13: r.TLS.Versions["1.3"], intolerance: r.Flags.LargeClientHelloIntolerance}
	for _, g := range probe.PQGroups() {
		switch r.PQ.Groups[g.Name] {
		case model.Yes:
			f.pqYes = append(f.pqYes, g.Name)
		case model.Inconclusive, model.NotTested, "":
			f.pqUnknown = true
		}
	}
	if r.PQ.DefaultGroup != nil {
		f.defaultGroup = *r.PQ.DefaultGroup
		g, ok := probe.GroupByName(f.defaultGroup)
		f.defaultIsPQ = ok && g.PQ
	}
	if r.TLS.MaxVersion != nil {
		f.maxVersion = *r.TLS.MaxVersion
	}
	return f
}

// rule is one row of the assessment table. An empty class means the facts
// don't support a classification.
type rule struct {
	class  model.Classification
	tier   model.Tier
	when   func(f facts) bool
	reason func(f facts) string
}

// table is the assessment rules, stated once and evaluated top to bottom
// for status "ok".
var table = []rule{
	{model.ClassPQOnly, model.TierGood,
		func(f facts) bool { return len(f.pqYes) > 0 && f.classical == model.No },
		func(f facts) string {
			s := "PQ only (" + strings.Join(f.pqYes, ", ") + ")"
			switch {
			case f.defaultGroup != "":
			case f.browserLikeRefused():
				s += " · browser-like clients can't connect"
			default:
				s += " · browser-like handshake inconclusive"
			}
			return s
		}},
	{model.ClassPQPreferred, model.TierGood,
		func(f facts) bool { return f.defaultIsPQ },
		func(f facts) string {
			if f.classical == model.Yes {
				return "PQ preferred (" + f.defaultGroup + "); classical also accepted"
			}
			return "PQ preferred (" + f.defaultGroup + "); classical acceptance inconclusive"
		}},
	{model.ClassPQAvailable, model.TierReconfigure,
		func(f facts) bool { return len(f.pqYes) > 0 },
		func(f facts) string {
			s := "PQ supported (" + strings.Join(f.pqYes, ", ") + ") but "
			switch {
			case f.defaultGroup != "":
				return s + "browser-like clients get " + f.defaultGroup + " — enable or prefer " + BrowserLikePQ()
			case f.browserLikeDropped():
				return s + "browser-like clients can't connect" // the intolerance note says why
			case !f.browserLikeRefused():
				return s + "the browser-like handshake was inconclusive — rerun to see what browser-like clients get"
			case slices.ContainsFunc(browserLikePQ(), func(g string) bool { return slices.Contains(f.pqYes, g) }):
				return s + "the browser-like offer was refused — check why a client offering it alongside classical groups is rejected"
			}
			return s + "browser-like clients can't connect — enable " + BrowserLikePQ()
		}},
	// Below here no PQ group is supported. If a PQ probe didn't complete,
	// say so rather than send someone off to upgrade.
	{"", model.TierNotAssessed,
		func(f facts) bool { return f.pqUnknown },
		func(facts) string { return causeInconclusive + ": some PQ probes didn't complete" }},
	{model.ClassTLS13NoPQ, model.TierUpgrade,
		func(f facts) bool { return f.tls13 == model.Yes },
		func(facts) string {
			return "TLS 1.3 without PQ groups — enable " + BrowserLikePQ() + ", or upgrade if it isn't supported"
		}},
	{model.ClassNoTLS13, model.TierUpgrade,
		func(f facts) bool { return f.tls13 == model.No && f.maxVersion != "" },
		func(f facts) string { return "Max TLS " + f.maxVersion + ", so PQ is impossible — " + upgradeAction }},
	{"", model.TierUpgrade,
		func(facts) bool { return true },
		func(facts) string { return "No PQ groups found (TLS 1.3 support inconclusive) — " + upgradeAction }},
}

var tierRank = map[model.Tier]int{
	model.TierGood:        1,
	model.TierReconfigure: 2,
	model.TierUpgrade:     3,
	model.TierNotAssessed: 9,
}

const upgradeAction = "upgrade to a TLS 1.3 stack with PQ support"

// intoleranceNote follows a classified row's own reason when the path drops
// large ClientHellos; intoleranceReason stands alone when the facts support
// no classification.
const (
	intoleranceNote   = "fails when offered a PQ key share (large ClientHello dropped) — check middleboxes and load balancers on the path"
	intoleranceReason = "Fails when offered a PQ key share (large ClientHello dropped) — check middleboxes and load balancers on the path"
)

// The causes a NOT_ASSESSED verdict can have. Each begins its reason, and
// is what the table summary groups on (model.Assessment.Cause), so the
// wording lives here only.
const (
	causeTimeout         = "timeout"
	causeClosed          = "closed"
	causeNoTLS           = "no TLS"
	causeHandshakeFailed = "handshake failed"
	causeOutOfScope      = "out of scope"
	causeNXDomain        = "NXDOMAIN"
	causeDNSError        = "DNS error"
	causeInterrupted     = "interrupted"
	causeError           = "error"
	causeInconclusive    = "inconclusive"
	causeIntercepted     = "intercepted"
)

// statusCause explains a non-ok status: the cause in a word or two, and
// the detail a sysadmin can act on, if there is any.
// What kind of failure it was comes from the status and the record's typed
// cause, never from the wording of the error; the error text
// is only ever quoted.
func statusCause(r model.Result) (cause, detail string) {
	errText := ""
	if r.Error != nil {
		errText = *r.Error
	}
	switch r.Status {
	case model.StatusTimeout:
		if r.Cause.Kind == model.CauseConnectTimeout {
			return causeTimeout, "no TCP connection"
		}
		return causeTimeout, "no TLS reply"
	case model.StatusClosed:
		if r.Cause.Kind == model.CausePrescan {
			return causeClosed, "no open port found by the prescan"
		}
		return causeClosed, "connection refused"
	case model.StatusNoTLS:
		return causeNoTLS, "the port didn't answer with TLS"
	case model.StatusHandshakeFailed:
		return causeHandshakeFailed, errText
	case model.StatusSkippedOutOfScope:
		return causeOutOfScope, errText
	case model.StatusNXDomain:
		if r.DNS != nil && r.DNS.ConfiguredAnswer != nil {
			return causeNXDomain, errText // what each resolver said
		}
		return causeNXDomain, ""
	case model.StatusDNSError:
		if r.Cause.Kind == model.CauseLookup && r.Cause.Detail != "" {
			return causeDNSError, r.Cause.Detail // the row already names the host
		}
		return causeDNSError, errText
	case model.StatusIntercepted:
		return causeIntercepted, interceptionDetail(r)
	case model.StatusError:
		if r.Cause.Kind == model.CauseInterrupted {
			return causeInterrupted, ""
		}
		return causeError, errText
	}
	return string(r.Status), errText
}

func withCause(what, cause string) string {
	if cause == "" {
		return what
	}
	return what + ": " + cause
}

// Assess returns the classification, tier and reason for r.
func Assess(r model.Result) model.Assessment {
	if r.Status != model.StatusOK {
		cause, detail := statusCause(r)
		a := verdict("", model.TierNotAssessed, withCause(cause, detail))
		a.Cause = cause
		return a
	}
	f := gather(r)
	for _, row := range table {
		if !row.when(f) {
			continue
		}
		tier, reason := row.tier, row.reason(f)
		// A path that drops large ClientHellos is red whatever else is true,
		// including when PQ probes didn't complete (they fail on that path).
		// A classified row keeps its own reason: "Max TLS 1.2" still
		// matters to someone about to go and look at the middlebox.
		if f.intolerance == model.Yes {
			tier = model.TierUpgrade
			if row.class != "" {
				reason += " · " + intoleranceNote
			} else {
				reason = intoleranceReason
			}
		}
		// Informational notes; they never change the tier.
		if r.Flags.LegacyTLS == model.Yes {
			reason += " · TLS 1.0/1.1 enabled"
		}
		if r.Flags.MTLSRequired == model.Yes {
			reason += " · client certificate required"
		}
		if tier != model.TierNotAssessed && r.Cert != nil && r.Cert.CoversName != nil && *r.Cert.CoversName == model.No {
			reason += " · " + coverageNote
		}
		if tier != model.TierNotAssessed && r.DNS != nil && r.DNS.ConfiguredAnswer != nil {
			reason += " · " + verifiedNote(r.DNS)
		}
		if tier != model.TierNotAssessed { // as for the count and --fail-on (HasP256CA)
			reason += certKeyNotes(r.CertKeys) + crossCheckNote(r.OpenSSLChain)
		}
		a := verdict(row.class, tier, reason)
		if tier == model.TierNotAssessed {
			a.Cause = causeInconclusive // the only unassessed row of the table
		} else {
			a.P256CA, a.ServerKeyP256 = certKeyFindings(r)
		}
		return a
	}
	panic("assess: the table's last row must match everything")
}

// certKeyFindings are the ECDSA P-256 findings an assessed endpoint's
// notes give, for assessment.p256_ca and assessment.server_key_p256. The
// server key is not_tested if no certificate was recorded, as in the
// --openssl cross-check.
func certKeyFindings(r model.Result) (*model.CAKeyFinding, *model.TriState) {
	ca, key := r.CertKeys.CA, model.NotTested
	if r.CertFingerprint() != "" {
		key = model.No
		if r.CertKeys.LeafP256 {
			key = model.Yes
		}
	}
	return &ca, &key
}

func verdict(c model.Classification, t model.Tier, reason string) model.Assessment {
	a := model.Assessment{Tier: t, TierRank: tierRank[t], Reason: reason}
	if c != "" {
		a.Classification = &c
	}
	return a
}

// FailOn is the --fail-on condition set.
type FailOn struct{ amber, red, legacy, p256CA, intercepted bool }

// ParseFailOn parses a comma-separated list of amber, red, legacy,
// p256-ca and intercepted.
func ParseFailOn(s string) (FailOn, error) {
	var f FailOn
	if strings.TrimSpace(s) == "" {
		return f, nil
	}
	for part := range strings.SplitSeq(s, ",") {
		switch strings.TrimSpace(part) {
		case "amber", "reconfigure": // amber means RECONFIGURE or worse
			f.amber = true
		case "red", "upgrade":
			f.red = true
		case "legacy":
			f.legacy = true
		case "p256-ca":
			f.p256CA = true
		case "intercepted":
			f.intercepted = true
		default:
			return FailOn{}, fmt.Errorf("--fail-on: unknown condition %q (want amber, red, legacy, p256-ca, intercepted, reconfigure or upgrade)", strings.TrimSpace(part))
		}
	}
	return f, nil
}

// Legacy reports whether the legacy condition is set, which needs the
// TLS 1.0/1.1 checks even under --quick.
func (f FailOn) Legacy() bool { return f.legacy }

// Triggered reports whether r meets any of the conditions. Apart from
// intercepted, none is met by an endpoint that wasn't assessed.
func (f FailOn) Triggered(r model.Result) bool {
	t := r.Assessment.Tier
	return (f.amber && (t == model.TierReconfigure || t == model.TierUpgrade)) ||
		(f.red && t == model.TierUpgrade) ||
		// An intercepted endpoint's TLS versions are the block page's, not
		// the name's; an inconclusive one's are true, but it has no verdict.
		(f.legacy && r.Flags.LegacyTLS == model.Yes && t != model.TierNotAssessed) ||
		(f.p256CA && HasP256CA(r)) ||
		(f.intercepted && r.Status == model.StatusIntercepted)
}

// HasP256CA reports whether r is an assessed endpoint whose served chain
// shows an ECDSA P-256 CA key: one with a CA note in its reason, and an
// assessment.p256_ca other than none. The table's count and --fail-on
// p256-ca use it, so they cover the same endpoints as the notes. Like every condition, it is never met by an
// endpoint that wasn't assessed.
func HasP256CA(r model.Result) bool {
	return r.Status == model.StatusOK && r.Assessment.Tier != model.TierNotAssessed && r.CertKeys.CA != model.CAKeyNone
}
