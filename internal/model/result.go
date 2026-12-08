// Package model defines pqsweep's data types. The struct tags in this file
// are the JSON Lines output schema, locked by golden files.
package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// SchemaVersion identifies the JSON Lines record format. Any change to the
// struct tags in this file must bump it.
const SchemaVersion = "pqsweep/2"

// Status says whether an endpoint was probed successfully.
type Status string

const (
	StatusOK                Status = "ok"
	StatusNoTLS             Status = "no_tls"
	StatusClosed            Status = "closed"
	StatusTimeout           Status = "timeout"
	StatusNXDomain          Status = "nxdomain"
	StatusDNSError          Status = "dns_error"
	StatusSkippedOutOfScope Status = "skipped_out_of_scope"
	StatusHandshakeFailed   Status = "handshake_failed"
	StatusError             Status = "error"
	// StatusIntercepted: evidence says the DNS answer for the name was a
	// filter's or a resolver's substitute, not the name's own, so what
	// was probed (if anything) says nothing about the name.
	StatusIntercepted Status = "intercepted"
)

// Source says how an endpoint's name or address was found.
type Source string

const (
	SourceInput     Source = "input"     // typed by the user
	SourceSubfinder Source = "subfinder" // passive enumeration
	SourceDNSX      Source = "dnsx"      // --active brute-forcing
)

// Enumerated reports whether the endpoint's name was found by enumeration
// rather than given by the user.
func (s Source) Enumerated() bool { return s == SourceSubfinder || s == SourceDNSX }

// Scope says why an endpoint was (or wasn't) probed.
type Scope string

const (
	ScopeIn       Scope = "in"
	ScopeAsserted Scope = "asserted"
	ScopeOut      Scope = "out"
	ScopeUnknown  Scope = "unknown" // a derived name that did not resolve
)

// Classification is the factual PQ classification.
type Classification string

const (
	ClassPQOnly      Classification = "PQ_ONLY"
	ClassPQPreferred Classification = "PQ_PREFERRED"
	ClassPQAvailable Classification = "PQ_AVAILABLE"
	ClassTLS13NoPQ   Classification = "TLS13_NO_PQ"
	ClassNoTLS13     Classification = "NO_TLS13"
)

// Tier is the action-oriented verdict.
type Tier string

const (
	TierGood        Tier = "GOOD"
	TierReconfigure Tier = "RECONFIGURE"
	TierUpgrade     Tier = "UPGRADE"
	TierNotAssessed Tier = "NOT_ASSESSED"
)

// Tiers lists the tiers best first; outputs iterate over it.
var Tiers = []Tier{TierGood, TierReconfigure, TierUpgrade, TierNotAssessed}

// Result is one JSON Lines record: one endpoint (ip, port, sni). The struct
// tags are the output schema. Absent values are null, never omitted, so every
// record has the same keys.
type Result struct {
	Inputs     []string   `json:"inputs"`
	Source     Source     `json:"source"`
	FQDN       *string    `json:"fqdn"`
	SNI        *string    `json:"sni"`
	IP         string     `json:"ip"`
	Port       int        `json:"port"`
	CNAMEChain []string   `json:"cname_chain"`
	DNS        *DNSInfo   `json:"dns"`
	Scope      Scope      `json:"scope"`
	Status     Status     `json:"status"`
	Error      *string    `json:"error"`
	TLS        TLSInfo    `json:"tls"`
	PQ         PQInfo     `json:"pq"`
	Flags      Flags      `json:"flags"`
	Cert       *Cert      `json:"cert"`
	Assessment Assessment `json:"assessment"`
	// OpenSSLChain is the --openssl cross-check of the served chain; nil
	// (null) when it didn't run.
	OpenSSLChain *OpenSSLChain `json:"openssl_chain"`
	Probes       int           `json:"probes"`
	DurationMS   int64         `json:"duration_ms"`
	ScannedAt    time.Time     `json:"scanned_at"`
	Tool         Tool          `json:"tool"`

	// Cause is what the producer of the record knows about its status
	// beyond the status itself, for internal/assess. It isn't part of the
	// output.
	Cause Cause `json:"-"`

	// CertKeys is what the served certificate chain shows about ECDSA
	// P-256 keys, for internal/assess. It isn't part of the output: an
	// assessed endpoint's assessment carries it.
	CertKeys CertKeys `json:"-"`

	// Interception is the evidence that the DNS answer for the name
	// wasn't the name's own, for internal/assess and the table summary;
	// nil when there is none. With status intercepted the verdict was
	// never established. With status ok it is a shared-certificate group
	// at an address inside --scope: the results stand, and the summary
	// names the group. It isn't part of the output: the reason carries it.
	Interception *Interception `json:"-"`

	// Zcrypto says whether zcrypto probes of the endpoint were cut short,
	// for the warning at the end of a run and the table summary. It isn't
	// part of the output: the record's error gives the same causes.
	Zcrypto ZcryptoCutShort `json:"-"`
}

// ZcryptoCutShort says how zcrypto probes of an endpoint were cut short.
// zcrypto does CPU work that no deadline interrupts, so a handshake that
// overruns the timeout is abandoned and left to finish, and while too many
// abandoned handshakes are still running, new zcrypto probes of every
// endpoint are declined. Either leaves those probes inconclusive.
type ZcryptoCutShort struct {
	// Abandoned: the endpoint's handshake made zcrypto overrun the
	// timeout (possibly on purpose), and was abandoned. No more zcrypto
	// probes of it were attempted.
	Abandoned bool
	// Declined: zcrypto probes of the endpoint weren't attempted, as too
	// many abandoned handshakes were still running.
	Declined bool
}

// CertFingerprint is the SHA-256 fingerprint of the server certificate
// recorded in Cert, or "" if none was.
func (r Result) CertFingerprint() string {
	if r.Cert == nil {
		return ""
	}
	return r.Cert.SHA256
}

// DNSInfo is how a name's address was found.
type DNSInfo struct {
	// Resolver answered the name: "system" (the system's configuration),
	// a --resolvers entry as "ip:port", or "verify-dns ip:port".
	Resolver string `json:"resolver"`
	// ConfiguredAnswer is what the configured resolver answered, when
	// --verify-dns replaced it; nil (null) otherwise.
	ConfiguredAnswer []string `json:"configured_answer"`
}

// InterceptKind is the kind of evidence that a DNS answer was a
// substitute.
type InterceptKind int

const (
	// InterceptSharedCert: at least SuspectGroupMin names at one address
	// and port were served one certificate that covers none of them.
	InterceptSharedCert InterceptKind = iota + 1
	// InterceptAddrSignature: the DNS answer is a known block-page
	// address. Nothing was probed.
	InterceptAddrSignature
	// InterceptAnswersEverything: the resolver gave the same answer for a
	// name that can't exist. Nothing was probed.
	InterceptAnswersEverything
	// InterceptSinkhole: the DNS answer is the unspecified address
	// (0.0.0.0 or ::), which sinkhole filters give for names they block.
	// Nothing was probed: a connection there reaches the scanning machine.
	InterceptSinkhole
)

// Interception is the evidence behind status intercepted.
type Interception struct {
	Kind InterceptKind
	// Names, with InterceptSharedCert, is how many distinct names at the
	// address and port were served the certificate.
	Names int
	// Product names the filter a signature identifies ("FortiGuard DNS
	// filter"); empty when none matched.
	Product string
	// VerifyDNS, after --verify-dns, says what the second resolver
	// answered for a name left intercepted ("the same answer", "no
	// answer").
	VerifyDNS string
}

// CAKeyFinding says what a served certificate chain shows about ECDSA P-256
// CA keys, which Chrome plans to stop trusting. The values are ordered
// from weakest to strongest, so the strongest of several findings is
// their maximum.
type CAKeyFinding int

const (
	// CAKeyNone: no P-256 CA key was found (or there was no chain to look at).
	CAKeyNone CAKeyFinding = iota
	// CAKeyRootInferred: the key that signed the topmost served CA
	// certificate, usually the root's, looks P-256 from that signature.
	CAKeyRootInferred
	// CAKeyHigher: a served CA certificate above the issuing CA has a
	// P-256 key. Chrome may build a path that avoids it.
	CAKeyHigher
	// CAKeyIssuingInferred: the issuing CA's certificate wasn't served,
	// and the server certificate's signature says its key is P-256.
	CAKeyIssuingInferred
	// CAKeyIssuing: the issuing CA's served certificate has a P-256 key.
	// Every path Chrome could build goes through it.
	CAKeyIssuing
)

func (f CAKeyFinding) String() string {
	switch f {
	case CAKeyNone:
		return "none"
	case CAKeyRootInferred:
		return "root inferred"
	case CAKeyHigher:
		return "higher"
	case CAKeyIssuingInferred:
		return "issuing inferred"
	case CAKeyIssuing:
		return "issuing"
	}
	return "unknown"
}

// MarshalText writes a finding as the output reports it
// ("issuing_inferred").
func (f CAKeyFinding) MarshalText() ([]byte, error) {
	switch f {
	case CAKeyNone, CAKeyRootInferred, CAKeyHigher, CAKeyIssuingInferred, CAKeyIssuing:
		return bytes.ReplaceAll([]byte(f.String()), []byte(" "), []byte("_")), nil
	}
	return nil, fmt.Errorf("invalid CA key finding %d", int(f))
}

// UnmarshalText reads a finding as MarshalText writes it.
func (f *CAKeyFinding) UnmarshalText(b []byte) error {
	for v := CAKeyNone; v <= CAKeyIssuing; v++ {
		if t, _ := v.MarshalText(); bytes.Equal(t, b) {
			*f = v
			return nil
		}
	}
	return fmt.Errorf("invalid CA key finding %q", string(b))
}

// CertKeys is what one handshake's served chain shows about ECDSA P-256
// keys.
type CertKeys struct {
	CA       CAKeyFinding // the strongest finding about CA keys
	LeafP256 bool         // the server certificate's own key is ECDSA P-256
}

// Cause refines a Status, so the assessment never has to read meaning
// out of an error's wording. The zero value says nothing
// more than the status does.
type Cause struct {
	Kind CauseKind
	// Detail, with CauseLookup, is the resolver's failure without the
	// name ("timed out"); the record's error has both.
	Detail string
}

// CauseKind is the kind of a Cause.
type CauseKind int

const (
	CauseNone           CauseKind = iota
	CauseConnectTimeout           // status timeout: the TCP connection timed out (otherwise the TLS handshake did)
	CausePrescan                  // status closed: the prescan found no open port, and nothing was connected to
	CauseLookup                   // status dns_error: Detail says how the lookup failed
	CauseInterrupted              // status error: the run was interrupted before the probe finished
)

// TLSInfo is the TLS version support of an endpoint.
type TLSInfo struct {
	MaxVersion  *string             `json:"max_version"`
	Versions    map[string]TriState `json:"versions"`
	ConfirmedBy map[string]string   `json:"confirmed_by"`
}

// PQInfo is the key-exchange group support of an endpoint.
type PQInfo struct {
	DefaultGroup      *string             `json:"default_group"`
	Groups            map[string]TriState `json:"groups"`
	ConfirmedBy       map[string]string   `json:"confirmed_by"`
	ClassicalAccepted TriState            `json:"classical_accepted"`
}

// Flags are the yes/no observations that qualify a verdict.
type Flags struct {
	LargeClientHelloIntolerance TriState `json:"large_clienthello_intolerance"`
	MTLSRequired                TriState `json:"mtls_required"`
	LegacyTLS                   TriState `json:"legacy_tls"`
}

// Cert is the leaf certificate's metadata (recorded, not assessed).
type Cert struct {
	SubjectCN    string    `json:"subject_cn"`
	SANs         []string  `json:"sans"`
	NotAfter     time.Time `json:"not_after"`
	PublicKeyAlg string    `json:"public_key_alg"`
	SignatureAlg string    `json:"signature_alg"`
	IssuerCN     string    `json:"issuer_cn"`
	// SHA256 is the certificate's fingerprint, in lower-case hex.
	SHA256 string `json:"sha256"`
	// CoversName says whether the certificate covers the name sent as
	// SNI; nil (null) when none was sent.
	CoversName *TriState `json:"covers_name"`
}

// Assessment is the verdict from internal/assess.
type Assessment struct {
	Classification *Classification `json:"classification"`
	Tier           Tier            `json:"tier"`
	TierRank       int             `json:"tier_rank"`
	Reason         string          `json:"reason"`
	// P256CA is the strongest finding about ECDSA P-256 CA keys in the
	// served chain, the one the reason's CA note gives (CAKeyNone if
	// none). ServerKeyP256 says whether the server certificate's own key
	// is ECDSA P-256; NotTested if none was recorded. Both are nil (null)
	// for an endpoint that wasn't assessed, which gets no notes.
	P256CA        *CAKeyFinding `json:"p256_ca"`
	ServerKeyP256 *TriState     `json:"server_key_p256"`

	// Cause names why a NOT_ASSESSED endpoint wasn't assessed, in a word
	// or two ("timeout", "closed"), for the table summary to group on.
	// Empty for every other tier. It isn't part of the output: Reason
	// carries it.
	Cause string `json:"-"`
}

// OpenSSLResult is the outcome of the --openssl cross-check.
type OpenSSLResult string

const (
	// OpenSSLAgrees: OpenSSL was served the same server certificate, and
	// its copy of the chain gives the same ECDSA P-256 findings.
	OpenSSLAgrees OpenSSLResult = "agrees"
	// OpenSSLDisagrees: the same server certificate, but different
	// findings. Both copies are parsed by the same code, so in practice
	// this means openssl was sent different CA certificates.
	OpenSSLDisagrees OpenSSLResult = "disagrees"
	// OpenSSLDifferentCert: OpenSSL was served a different server
	// certificate (or pqsweep recorded none), so its chain can neither
	// confirm nor contradict pqsweep's.
	OpenSSLDifferentCert OpenSSLResult = "different_cert"
	// OpenSSLFailed: OpenSSL didn't produce a chain; Error says why.
	OpenSSLFailed OpenSSLResult = "failed"
)

// ServerCertMatch says whether OpenSSL was served the server certificate
// pqsweep recorded.
type ServerCertMatch string

const (
	ServerCertSame      ServerCertMatch = "same"
	ServerCertDifferent ServerCertMatch = "different"
)

// OpenSSLChain is what `openssl s_client -showcerts` was served by the
// endpoint, and how it compares with what pqsweep's own handshake was
// served. It confirms what was served, nothing more: neither tool fetches
// missing certificates, consults a root store or builds Chrome's path.
type OpenSSLChain struct {
	Result OpenSSLResult `json:"result"`
	Error  *string       `json:"error"`
	// Tool is what `openssl version` printed; ToolPath the binary run.
	Tool     string `json:"tool"`
	ToolPath string `json:"tool_path"`
	// The comparison; null when the cross-check failed.
	ServerCert    *ServerCertMatch `json:"server_cert"`
	P256CA        *FindingPair     `json:"p256_ca"`
	ServerKeyP256 *KeyPair         `json:"server_key_p256"`
	// Certs is the chain in the order the server sent it (at most the
	// first 16).
	Certs []ChainCert `json:"certs"`
}

// FindingPair is the strongest ECDSA P-256 CA-key finding from each
// tool's copy of the served chain.
type FindingPair struct {
	PQSweep CAKeyFinding `json:"pqsweep"`
	OpenSSL CAKeyFinding `json:"openssl"`
}

// KeyPair is whether each tool's server certificate has an ECDSA P-256
// key. pqsweep's is not_tested if it recorded no certificate.
type KeyPair struct {
	PQSweep TriState `json:"pqsweep"`
	OpenSSL TriState `json:"openssl"`
}

// ChainCert is one certificate of the chain OpenSSL was served. Subject
// and Issuer are server-supplied text.
type ChainCert struct {
	Subject      string `json:"subject"`
	Issuer       string `json:"issuer"`
	PublicKeyAlg string `json:"public_key_alg"`
	SignatureAlg string `json:"signature_alg"`
	SHA256       string `json:"sha256"`
}

// Tool identifies the pqsweep build that wrote a record.
type Tool struct {
	Version string `json:"version"`
	Go      string `json:"go"`
}

// MarshalJSON adds the schema identifier and writes empty collections as
// [] or {} rather than null.
func (r Result) MarshalJSON() ([]byte, error) {
	type plain Result // drops this method, avoiding recursion
	r.Inputs = nonNil(r.Inputs)
	r.CNAMEChain = nonNil(r.CNAMEChain)
	r.TLS.Versions = nonNilMap(r.TLS.Versions)
	r.TLS.ConfirmedBy = nonNilMap(r.TLS.ConfirmedBy)
	r.PQ.Groups = nonNilMap(r.PQ.Groups)
	r.PQ.ConfirmedBy = nonNilMap(r.PQ.ConfirmedBy)
	if r.Cert != nil {
		c := *r.Cert
		c.SANs = nonNil(c.SANs)
		r.Cert = &c
	}
	if r.OpenSSLChain != nil {
		c := *r.OpenSSLChain
		c.Certs = nonNil(c.Certs)
		r.OpenSSLChain = &c
	}
	// Encode without HTML escaping: reasons such as "a < b" stay readable.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		Schema string `json:"schema"`
		plain
	}{SchemaVersion, plain(r)}); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func nonNilMap[K comparable, V any](m map[K]V) map[K]V {
	if m == nil {
		return map[K]V{}
	}
	return m
}
