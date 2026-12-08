package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/opensslchain"
)

// fakeOpenSSL makes --openssl find a fake openssl, which logs each run to
// runs and answers s_client with a self-signed certificate that isn't the
// test server's. It returns the runs file.
func fakeOpenSSL(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runs := filepath.Join(dir, "runs")
	pemFile := filepath.Join(dir, "cert.pem")
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	otherCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(pemFile, otherCert, 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = version ]; then echo 'OpenSSL 9.9.9 (fake)'; exit 0; fi\n" +
		"echo \"$*\" >> '" + runs + "'\n" +
		"printf 'CONNECTED(00000003)\\n---\\nCertificate chain\\n'; cat '" + pemFile + "'; echo ---\n"
	bin := filepath.Join(dir, "openssl")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	withCandidates(t, []string{bin})
	return runs
}

func withCandidates(t *testing.T, c []string) {
	t.Helper()
	old := opensslCandidates
	opensslCandidates = c
	t.Cleanup(func() { opensslCandidates = old })
}

func runCount(t *testing.T, runs string) int {
	t.Helper()
	b, err := os.ReadFile(runs)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

// Without --openssl, openssl is never looked up or run, and the outputs
// have no cross-check.
func TestWithoutOpenSSLFlagOpenSSLIsNeverRun(t *testing.T) {
	runs := fakeOpenSSL(t)
	addr := tlsServer(t, &tls.Config{})
	csvPath := filepath.Join(t.TempDir(), "out.csv")
	o := invoke(t, invocation{args: []string{"--format", "jsonl", "--csv", csvPath, addr}})
	if o.code != 0 {
		t.Fatalf("exit %d: %s", o.code, o.stderr)
	}
	if n := runCount(t, runs); n != 0 {
		t.Errorf("openssl ran %d times without --openssl", n)
	}
	if !strings.Contains(o.stdout, `"openssl_chain":null`) {
		t.Errorf("JSON Lines lacks a null openssl_chain:\n%s", o.stdout)
	}
	if b, _ := os.ReadFile(csvPath); strings.Contains(string(b), "openssl") {
		t.Errorf("CSV has openssl columns without --openssl")
	}
	if strings.Contains(o.stderr, "openssl") {
		t.Errorf("stderr mentions openssl: %s", o.stderr)
	}
}

func TestOpenSSLMissingIsAUsageError(t *testing.T) {
	withCandidates(t, []string{filepath.Join(t.TempDir(), "openssl"), "no-such-openssl-binary"})
	addr := tlsServer(t, &tls.Config{})
	o := invoke(t, invocation{args: []string{"--openssl", addr}})
	if o.code != exitUsage || !strings.Contains(o.stderr, "openssl isn't installed") || o.stdout != "" {
		t.Errorf("exit %d, stdout %q, stderr %q; want exit 1 before probing", o.code, o.stdout, o.stderr)
	}
}

// With --openssl, each completed endpoint is cross-checked once, through
// every output, and the extra connection is counted.
func TestOpenSSLFlagCrossChecksEachAssessedEndpoint(t *testing.T) {
	runs := fakeOpenSSL(t)
	addr := tlsServer(t, &tls.Config{})
	closed := closedPort(t)
	dir := t.TempDir()
	csvPath, jsonlPath := filepath.Join(dir, "out.csv"), filepath.Join(dir, "out.jsonl")
	o := invoke(t, invocation{args: []string{"--openssl", "--format", "table", "--csv", csvPath, "-o", jsonlPath, addr, closed}})
	if o.code != 0 {
		t.Fatalf("exit %d: %s", o.code, o.stderr)
	}
	if n := runCount(t, runs); n != 1 {
		t.Errorf("openssl ran %d times; want once, for the one endpoint that answered", n)
	}
	if !strings.Contains(o.stderr, "openssl 9.9.9 (fake)") && !strings.Contains(o.stderr, "OpenSSL 9.9.9 (fake)") {
		t.Errorf("stderr doesn't say which openssl is used: %s", o.stderr)
	}
	for _, want := range []string{
		"openssl cross-check: openssl was sent a different server certificate (ECDSA-P384), so it can't confirm this chain",
		"openssl cross-check of the served chains, using OpenSSL 9.9.9 (fake): 0 agree · 0 disagree · 1 was sent a different server certificate · 0 failed",
	} {
		if !strings.Contains(o.stdout, want) {
			t.Errorf("table lacks %q:\n%s", want, o.stdout)
		}
	}

	jl, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(jl)), "\n") {
		r := decode(t, line)
		switch r.Status {
		case model.StatusOK:
			oc := r.OpenSSLChain
			if oc == nil || oc.Result != model.OpenSSLDifferentCert || len(oc.Certs) != 1 || oc.Certs[0].Subject != "CN=other1" || !strings.HasSuffix(oc.ToolPath, "/openssl") {
				t.Errorf("openssl_chain = %+v", oc)
			}
			if r.Assessment.Tier != model.TierGood {
				t.Errorf("tier %s", r.Assessment.Tier)
			}
		default:
			if r.OpenSSLChain != nil {
				t.Errorf("unreached endpoint was cross-checked: %+v", r.OpenSSLChain)
			}
		}
	}

	f, err := os.Open(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	h := rows[0]
	if h[len(h)-2] != "openssl_result" || h[len(h)-1] != "openssl_detail" {
		t.Errorf("CSV header ends %q", h[len(h)-2:])
	}
	if got := rows[1][len(h)-2:]; got[0] != "different_cert" || !strings.HasPrefix(got[1], "CN=other1 (ECDSA-P384)") {
		t.Errorf("CSV cross-check cells = %q", got)
	}
}

// The openssl run is counted in probes: one more connection than without.
func TestOpenSSLConnectionIsCounted(t *testing.T) {
	fakeOpenSSL(t)
	addr := tlsServer(t, &tls.Config{})
	without := decode(t, strings.TrimSpace(invoke(t, invocation{args: []string{"--format", "jsonl", addr}}).stdout))
	with := decode(t, strings.TrimSpace(invoke(t, invocation{args: []string{"--openssl", "--format", "jsonl", addr}}).stdout))
	if with.Probes != without.Probes+1 {
		t.Errorf("probes %d with --openssl, %d without", with.Probes, without.Probes)
	}
}

// End to end with the real openssl, if there is one: it agrees.
func TestOpenSSLFlagWithRealOpenSSL(t *testing.T) {
	tool, err := opensslchain.Find(t.Context(), opensslchain.DefaultCandidates)
	if err != nil {
		if os.Getenv("PQSWEEP_REQUIRE_OPENSSL") != "" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	addr := tlsServer(t, &tls.Config{})
	o := invoke(t, invocation{args: []string{"--openssl", "--format", "jsonl", addr}})
	r := decode(t, strings.TrimSpace(o.stdout))
	if o.code != 0 || r.OpenSSLChain == nil || r.OpenSSLChain.Result != model.OpenSSLAgrees {
		t.Errorf("%s: exit %d, cross-check %+v, stderr %s", tool.Version, o.code, r.OpenSSLChain, o.stderr)
	}
}

func decode(t *testing.T, line string) model.Result {
	t.Helper()
	var r model.Result
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("bad JSON Lines record %q: %v", line, err)
	}
	return r
}

// closedPort is an address on loopback with nothing listening.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// The CSV columns and the summary line follow the flag, whatever openssl
// says its version is.
func TestOpenSSLOutputsFollowTheFlagNotTheVersionText(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "openssl")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	withCandidates(t, []string{bin})
	addr := tlsServer(t, &tls.Config{})
	o := invoke(t, invocation{args: []string{"--openssl", "--format", "csv", addr}})
	if head, _, _ := strings.Cut(o.stdout, "\r\n"); !strings.HasSuffix(head, ",openssl_result,openssl_detail") {
		t.Errorf("CSV header = %q", head)
	}
	o = invoke(t, invocation{args: []string{"--openssl", "--format", "table", addr}})
	if !strings.Contains(o.stdout, "using unknown version: ") {
		t.Errorf("table lacks the cross-check line:\n%s", o.stdout)
	}
}
