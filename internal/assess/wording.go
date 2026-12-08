package assess

import (
	"fmt"
	"net"
	"slices"
	"strconv"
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
		{model.TierNotAssessed, "not established: unreachable, not TLS, out of scope, inconclusive, or the DNS answer looks like a filter's (intercepted). The reason says why; it is not a pass"},
	}
}

// ChromeP256Distrust is the date from which Chrome intends to stop
// trusting ECDSA P-256 CA keys, as announced on 3 December 2026
// ("Keeping HTTPS Connections Safe in Chrome", blog.google).
const ChromeP256Distrust = "15 Mar 2027"

// caKeyNote is the note for each finding about ECDSA P-256 CA keys. A
// finding about the issuing CA is definite, because every path Chrome
// could build goes through that key; one higher up is a "may", because
// Chrome might build a path that avoids it. The replacement must come
// from a CA without a P-256 key: Chrome's announcement says one "that
// does not use an ECDSA P-256 key". Every note here says "CA key", and
// no other note does, so a filter on the reason text still finds them
// (the structured finding is assessment.p256_ca).
var caKeyNote = map[model.CAKeyFinding]string{
	model.CAKeyIssuing:         "issuing CA key is ECDSA P-256: Chrome plans to distrust it from " + ChromeP256Distrust + " — get a replacement certificate from a CA without a P-256 key",
	model.CAKeyIssuingInferred: "issuing CA key looks ECDSA P-256 (inferred): Chrome plans to distrust it from " + ChromeP256Distrust + " — get a replacement certificate from a CA without a P-256 key",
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

// opensslFinding says what openssl's copy of the chain shows about CA
// keys. It never says "CA key", which only the P-256 CA notes say, so a
// filter on the reason text that finds them finds nothing else.
var opensslFinding = map[model.CAKeyFinding]string{
	model.CAKeyNone:            "no CA's key is ECDSA P-256",
	model.CAKeyIssuing:         "the issuing CA's key is ECDSA P-256",
	model.CAKeyIssuingInferred: "the issuing CA's key looks ECDSA P-256 (inferred)",
	model.CAKeyHigher:          "a higher CA's key is ECDSA P-256",
	model.CAKeyRootInferred:    "the root's key looks ECDSA P-256 (inferred)",
}

// crossCheckNote is the note for the --openssl cross-check: only when
// openssl's copy of the chain disagrees with pqsweep's, or it was sent
// another server certificate. Agreement and failure get no note; the
// table's summary counts them.
func crossCheckNote(oc *model.OpenSSLChain) string {
	if oc == nil || oc.P256CA == nil || oc.ServerKeyP256 == nil || len(oc.Certs) == 0 {
		return ""
	}
	switch oc.Result {
	case model.OpenSSLDisagrees:
		var parts []string
		if oc.P256CA.PQSweep != oc.P256CA.OpenSSL {
			parts = append(parts, opensslFinding[oc.P256CA.OpenSSL])
		}
		if oc.ServerKeyP256.PQSweep != oc.ServerKeyP256.OpenSSL {
			if oc.ServerKeyP256.OpenSSL == model.Yes {
				parts = append(parts, "the server key is ECDSA P-256")
			} else {
				parts = append(parts, "the server key isn't ECDSA P-256")
			}
		}
		return " · openssl cross-check disagrees: in the chain openssl was sent, " + strings.Join(parts, ", and ")
	case model.OpenSSLDifferentCert:
		if oc.ServerKeyP256.PQSweep == model.NotTested {
			return " · openssl cross-check: pqsweep recorded no server certificate to compare with openssl's (" + oc.Certs[0].PublicKeyAlg + ")"
		}
		return " · openssl cross-check: openssl was sent a different server certificate (" + oc.Certs[0].PublicKeyAlg + "), so it can't confirm this chain"
	}
	return ""
}

// CrossCheckSummary is the table's note on the --openssl cross-check of
// the assessed endpoints (the endpoints that can have a P-256 note):
// how many agreed, disagreed, were sent another certificate or failed.
// tool is the openssl version that ran.
func CrossCheckSummary(tool string, rs []model.Result) string {
	counts := map[model.OpenSSLResult]int{}
	for _, r := range rs {
		if r.OpenSSLChain != nil && r.Status == model.StatusOK && r.Assessment.Tier != model.TierNotAssessed {
			counts[r.OpenSSLChain.Result]++
		}
	}
	verb := func(n int, one, many string) string {
		if n == 1 {
			return fmt.Sprintf("%d %s", n, one)
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	return "openssl cross-check of the served chains, using " + tool + ": " + strings.Join([]string{
		verb(counts[model.OpenSSLAgrees], "agrees", "agree"),
		verb(counts[model.OpenSSLDisagrees], "disagrees", "disagree"),
		verb(counts[model.OpenSSLDifferentCert], "was sent a different server certificate", "were sent a different server certificate"),
		verb(counts[model.OpenSSLFailed], "failed", "failed"),
	}, " · ") + " (details: openssl_chain in JSON Lines; openssl_result and openssl_detail in the CSV)"
}

// coverageNote is the note for an assessed endpoint whose certificate
// doesn't cover the name sent. It never changes the tier: third-party SaaS
// and CDN content certificates often don't.
const coverageNote = "certificate doesn't cover this name"

// interceptionDetail states the evidence behind status intercepted: what
// was observed first, then what it probably means.
func interceptionDetail(r model.Result) string {
	ic := r.Interception
	if ic == nil {
		return ""
	}
	cert := ""
	if r.Cert != nil && r.Cert.SubjectCN != "" {
		cert = " (" + strconvQuote(r.Cert.SubjectCN) + ")"
	}
	var s string
	switch ic.Kind {
	case model.InterceptSharedCert:
		// Either explanation is common; which one it is isn't known, so
		// the verdict isn't given, and the way to keep it is named.
		s = fmt.Sprintf("%d names at this address got one certificate%s that covers none of them: either a DNS filter's block page answered for them, or a shared front end (a load balancer, ingress or hosting platform) served a default or misconfigured certificate, so the verdict may not be the name's; if the address is yours, list it in --scope to keep the verdicts", ic.Names, cert)
		if ic.Product != "" {
			s += " · the certificate is the " + ic.Product + "'s block-page certificate"
		}
	case model.InterceptAddrSignature:
		s = "the DNS answer, " + r.IP + ", is " + Article(ic.Product) + " " + ic.Product + " block-page address, so it wasn't probed; the answer is a filter's, not the name's"
	case model.InterceptAnswersEverything:
		s = "the resolver also gave this answer, " + r.IP + ", for a made-up name that can't exist, so it wasn't probed; the answer is probably the resolver's, not the name's"
	case model.InterceptSinkhole:
		s = "the DNS answer, " + r.IP + ", is the unspecified address, which sinkhole filters (Pi-hole, AdGuard, NextDNS and others) give for names they block, so it wasn't probed: a connection there reaches the scanning machine; the answer is probably a filter's, not the name's"
	}
	if ic.VerifyDNS != "" {
		s += " · --verify-dns: " + ic.VerifyDNS
	}
	return s
}

// strconvQuote quotes s with plain double quotes. s has already passed
// through model.SafeText, so it holds nothing that needs escaping for a
// terminal.
func strconvQuote(s string) string { return `"` + s + `"` }

// Article is "a" or "an" for word, which is a product name.
func Article(word string) string {
	if word != "" && strings.ContainsRune("AEIOU", rune(word[0])) {
		return "an"
	}
	return "a"
}

// InterceptionSummary is the table's lines on endpoints whose DNS answer
// looks like a substitute: one line for each address and certificate, most
// endpoints first. Each says what was observed, then what it means for
// the verdicts.
func InterceptionSummary(rs []model.Result) []string {
	type key struct {
		kind    model.InterceptKind
		ip      string
		port    int
		fp      string
		product string
		kept    bool // a group inside --scope: verdicts stand
	}
	counts := map[key]int{}
	var order []key
	for _, r := range rs {
		ic := r.Interception
		if ic == nil {
			continue
		}
		k := key{ic.Kind, r.IP, r.Port, r.CertFingerprint(), ic.Product, r.Status != model.StatusIntercepted}
		if ic.Kind == model.InterceptAddrSignature || ic.Kind == model.InterceptAnswersEverything || ic.Kind == model.InterceptSinkhole {
			k.port = 0 // the DNS answer, whatever the port: their lines name no port
		}
		if counts[k] == 0 {
			order = append(order, k)
		}
		counts[k]++
	}
	slices.SortStableFunc(order, func(a, b key) int { return counts[b] - counts[a] })
	var lines []string
	for _, k := range order {
		n := counts[k]
		endpoints := fmt.Sprintf("%d endpoints", n)
		if n == 1 {
			endpoints = "1 endpoint"
		}
		at := k.ip
		if k.port != 443 {
			at = net.JoinHostPort(k.ip, strconv.Itoa(k.port))
		}
		var s string
		switch k.kind {
		case model.InterceptSharedCert:
			share := "share"
			if n == 1 {
				share = "shares"
			}
			s = fmt.Sprintf("%s at %s %s one certificate that covers none of their names", endpoints, at, share)
			switch {
			case k.kept:
				s += " (verdicts kept: the address is inside --scope)"
			case k.product != "":
				s += " (not assessed: possible DNS block page; the certificate is the " + k.product + "'s block-page certificate)"
			default:
				s += " (not assessed: possible DNS block page)"
			}
		case model.InterceptAddrSignature:
			s = fmt.Sprintf("%s resolved to %s, %s %s block-page address (not assessed, not probed)", endpoints, k.ip, Article(k.product), k.product)
		case model.InterceptAnswersEverything:
			s = fmt.Sprintf("%s resolved to %s, which the resolver also gives for names that can't exist (not assessed, not probed)", endpoints, k.ip)
		case model.InterceptSinkhole:
			s = fmt.Sprintf("%s resolved to %s, the unspecified address, which sinkhole filters give for names they block (not assessed, not probed)", endpoints, k.ip)
		}
		lines = append(lines, s)
	}
	return lines
}

// verifiedNote says that the address probed came from --verify-dns, and
// what the configured resolver had answered.
func verifiedNote(d *model.DNSInfo) string {
	return "address from " + strings.TrimPrefix(d.Resolver, "verify-dns ") + " via --verify-dns (the configured resolver answered " + strings.Join(d.ConfiguredAnswer, ", ") + ")"
}
