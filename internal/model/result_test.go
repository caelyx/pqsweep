// The golden files in testdata lock the JSON Lines schema. The
// records are assessed by internal/assess, so the files show only verdicts
// and reasons the tool really produces.
//
// After an intended change to the schema or to the assessment's wording,
// regenerate them and review the diff:
//
//	go test ./internal/model -update
package model_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/assess"
	. "github.com/caelyx/pqsweep/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata from the current output")

func ptr[T any](v T) *T { return &v }

var aedt = time.FixedZone("AEDT", 11*60*60)

// okResult is a complete record for an assessed endpoint.
func okResult() Result {
	return Result{
		Inputs:     []string{"example.com"},
		Source:     "subfinder",
		FQDN:       ptr("www.example.com"),
		SNI:        ptr("www.example.com"),
		IP:         "203.0.113.10",
		Port:       443,
		CNAMEChain: []string{"www.example.com.cdn.example.net"},
		Scope:      ScopeIn,
		Status:     StatusOK,
		TLS: TLSInfo{
			MaxVersion:  ptr("1.3"),
			Versions:    map[string]TriState{"1.3": Yes, "1.2": Yes, "1.1": No, "1.0": No, "ssl3": NotTested},
			ConfirmedBy: map[string]string{"1.3": "crypto/tls", "1.2": "crypto/tls"},
		},
		PQ: PQInfo{
			DefaultGroup: ptr("X25519MLKEM768"),
			Groups: map[string]TriState{
				"X25519MLKEM768": Yes, "SecP256r1MLKEM768": No, "SecP384r1MLKEM1024": No,
				"MLKEM512": No, "MLKEM768": No, "MLKEM1024": No,
			},
			ConfirmedBy: map[string]string{
				"X25519MLKEM768": "crypto/tls", "SecP256r1MLKEM768": "crypto/tls", "SecP384r1MLKEM1024": "crypto/tls",
				"MLKEM512": "zcrypto", "MLKEM768": "zcrypto", "MLKEM1024": "crypto/tls",
			},
			ClassicalAccepted: Yes,
		},
		Flags: Flags{LargeClientHelloIntolerance: No, MTLSRequired: No, LegacyTLS: No},
		Cert: &Cert{
			SubjectCN:    "www.example.com",
			SANs:         []string{"www.example.com"},
			NotAfter:     time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
			PublicKeyAlg: "ECDSA-P256",
			SignatureAlg: "ECDSA-SHA256",
		},
		Probes:     9,
		DurationMS: 812,
		ScannedAt:  time.Date(2026, 12, 4, 9, 12, 0, 0, aedt),
		Tool:       Tool{Version: "0.1.0", Go: "go1.27.4"},
	}
}

// timeoutResult is an unreachable IP target: unset tri-states, nil maps and
// slices, and absent pointers must all serialise to the documented values.
func timeoutResult() Result {
	return Result{
		Inputs: []string{"203.0.113.0/24"},
		Source: "input",
		IP:     "203.0.113.25",
		Port:   8443,
		Scope:  ScopeIn,
		Status: StatusTimeout,
		Cause:  Cause{Kind: CauseConnectTimeout},
		Error:  ptr("dial tcp 203.0.113.25:8443: i/o timeout"),
		TLS: TLSInfo{
			Versions: map[string]TriState{"1.3": "", "1.2": "", "1.1": "", "1.0": "", "ssl3": ""},
		},
		PQ: PQInfo{
			Groups: map[string]TriState{
				"X25519MLKEM768": "", "SecP256r1MLKEM768": "", "SecP384r1MLKEM1024": "",
				"MLKEM512": "", "MLKEM768": "", "MLKEM1024": "",
			},
		},
		DurationMS: 2001,
		ScannedAt:  time.Date(2026, 12, 4, 9, 12, 3, 0, aedt),
		Tool:       Tool{Version: "0.1.0", Go: "go1.27.4"},
	}
}

// opensslResult is okResult with the --openssl cross-check: OpenSSL saw
// the same server certificate but, on its copy of the chain, a different
// ECDSA P-256 finding.
func opensslResult() Result {
	r := okResult()
	r.Probes = 10
	r.CertSHA256 = "3f9a"
	r.CertKeys = CertKeys{CA: CAKeyIssuing, LeafP256: true}
	r.OpenSSLChain = &OpenSSLChain{
		Result:        OpenSSLDisagrees,
		Tool:          "OpenSSL 3.0.13 30 Jan 2024",
		ToolPath:      "/usr/bin/openssl",
		ServerCert:    ptr(ServerCertSame),
		P256CA:        &FindingPair{PQSweep: CAKeyIssuing, OpenSSL: CAKeyNone},
		ServerKeyP256: &KeyPair{PQSweep: Yes, OpenSSL: Yes},
		Certs: []ChainCert{
			{Subject: "CN=www.example.com", Issuer: "CN=Example CA P256,O=Example", PublicKeyAlg: "ECDSA-P256", SignatureAlg: "ECDSA-SHA256", SHA256: "3f9a"},
			{Subject: "CN=Example CA P256,O=Example", Issuer: "CN=Example Root,O=Example", PublicKeyAlg: "ECDSA-P384", SignatureAlg: "ECDSA-SHA384", SHA256: "77c1"},
		},
	}
	return r
}

func TestResultJSONMatchesGolden(t *testing.T) {
	cases := map[string]Result{
		"result_ok.golden.json":      okResult(),
		"result_timeout.golden.json": timeoutResult(),
		"result_openssl.golden.json": opensslResult(),
	}
	for file, r := range cases {
		t.Run(file, func(t *testing.T) {
			r.Assessment = assess.Assess(r) // the verdict the tool gives this record
			got, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", file)
			if *update {
				var pretty bytes.Buffer
				if err := json.Indent(&pretty, got, "", "  "); err != nil {
					t.Fatal(err)
				}
				pretty.WriteByte('\n')
				if err := os.WriteFile(path, pretty.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var want bytes.Buffer
			if err := json.Compact(&want, raw); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want.Bytes()) {
				t.Errorf("JSON mismatch (if the change is intended: go test ./internal/model -update)\n got: %s\nwant: %s", got, want.Bytes())
			}
		})
	}
}

func TestResultSchemaVersionIsAlwaysSet(t *testing.T) {
	var r Result // even a zero Result must carry the schema identifier
	got, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatal(err)
	}
	if m["schema"] != SchemaVersion {
		t.Errorf("schema = %v, want %q", m["schema"], SchemaVersion)
	}
}

// Without --openssl every record still has the key, as null; a failed
// cross-check has an empty list of certificates, not null.
func TestOpenSSLChainIsNullWhenAbsentAndCertsNeverNull(t *testing.T) {
	var m map[string]json.RawMessage
	got, _ := json.Marshal(okResult())
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatal(err)
	}
	if v, ok := m["openssl_chain"]; !ok || string(v) != "null" {
		t.Errorf("openssl_chain = %s (present %v); want null", v, ok)
	}
	r := okResult()
	r.OpenSSLChain = &OpenSSLChain{Result: OpenSSLFailed, Error: ptr("openssl didn't finish within 8s")}
	got, _ = json.Marshal(r)
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatal(err)
	}
	var c map[string]json.RawMessage
	if err := json.Unmarshal(m["openssl_chain"], &c); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"certs": "[]", "server_cert": "null", "p256_ca": "null", "server_key_p256": "null", "result": `"failed"`} {
		if string(c[key]) != want {
			t.Errorf("openssl_chain.%s = %s; want %s", key, c[key], want)
		}
	}
	if r.OpenSSLChain.Certs != nil {
		t.Error("marshalling changed the record")
	}
}

func TestCAKeyFindingMarshalsAsSnakeCase(t *testing.T) {
	for f, want := range map[CAKeyFinding]string{
		CAKeyNone: "none", CAKeyRootInferred: "root_inferred", CAKeyHigher: "higher",
		CAKeyIssuingInferred: "issuing_inferred", CAKeyIssuing: "issuing",
	} {
		if got, err := f.MarshalText(); err != nil || string(got) != want {
			t.Errorf("%v marshals as %q (%v); want %q", f, got, err, want)
		}
	}
	if _, err := CAKeyFinding(99).MarshalText(); err == nil {
		t.Error("an unknown finding marshalled without an error")
	}
}

// A record pqsweep wrote reads back into a Result, cross-check included.
func TestResultRoundTripsWithACrossCheck(t *testing.T) {
	in := opensslResult()
	in.Assessment = assess.Assess(in)
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Result
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if *out.OpenSSLChain.P256CA != *in.OpenSSLChain.P256CA || out.OpenSSLChain.Certs[1] != in.OpenSSLChain.Certs[1] {
		t.Errorf("read back %+v", out.OpenSSLChain)
	}
	var f CAKeyFinding
	if err := f.UnmarshalText([]byte("higher up")); err == nil {
		t.Error("an unknown finding was accepted")
	}
}
