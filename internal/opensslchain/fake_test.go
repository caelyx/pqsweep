package opensslchain

// Tests against a fake openssl: a shell script the test writes, which logs
// its arguments and prints what the test chose. They cover argument
// building, both output styles, the comparison and every way a run can
// fail, without depending on which openssl the machine has.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
	fx "github.com/caelyx/pqsweep/internal/testutil/tlsfixture"
)

// parsed returns the certificates of a fixture's served chain.
func parsed(t *testing.T, c tls.Certificate) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for _, der := range c.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cert)
	}
	return out
}

// ownRecord is what pqsweep's own handshake recorded for chain.
func ownRecord(chain []*x509.Certificate) model.Result {
	return model.Result{Status: model.StatusOK, Probes: 3, DurationMS: 10,
		Cert: &model.Cert{SHA256: fingerprint(chain[0])}, CertKeys: probe.ChainKeys(chain)}
}

func pemOf(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// openSSLStyle is the shape of OpenSSL 3's s_client -showcerts output.
func openSSLStyle(chain []*x509.Certificate) string {
	var b strings.Builder
	b.WriteString("CONNECTED(00000003)\n---\nCertificate chain\n")
	for i, c := range chain {
		fmt.Fprintf(&b, " %d s:%s\n   i:%s\n   a:PKEY: id-ecPublicKey, 384 (bit); sigalg: ecdsa-with-SHA256\n", i, c.Subject, c.Issuer)
		b.WriteString(pemOf(c))
	}
	b.WriteString("---\nServer certificate\nsubject=CN = x\n---\nNo client certificate CA names sent\n")
	b.WriteString("-----BEGIN SSL SESSION PARAMETERS-----\nMAo=\n-----END SSL SESSION PARAMETERS-----\nDONE\n")
	return b.String()
}

// libreSSLStyle is the shape of LibreSSL's: one-line names, and the
// server certificate isn't repeated after a full chain.
func libreSSLStyle(chain []*x509.Certificate) string {
	var b strings.Builder
	b.WriteString("CONNECTED(00000003)\n---\nCertificate chain\n")
	for i, c := range chain {
		fmt.Fprintf(&b, "%2d s:/CN=%s\n   i:/CN=%s\n", i, c.Subject.CommonName, c.Issuer.CommonName)
		b.WriteString(pemOf(c))
	}
	b.WriteString("---\nServer certificate\nsubject=/CN=x\nissuer=/CN=y\n---\nSSL handshake has read 2345 bytes\nDONE\n")
	return b.String()
}

// fake writes a fake openssl into a new directory: it logs its arguments
// to args (one per line) and then runs body. out, if not empty, is
// written next to it as "out" for the body to print.
type fake struct {
	dir, path string
}

func newFake(t *testing.T, body, out string) fake {
	t.Helper()
	dir := t.TempDir()
	f := fake{dir: dir, path: filepath.Join(dir, "openssl")}
	if out != "" {
		if err := os.WriteFile(filepath.Join(dir, "out"), []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script := "#!/bin/sh\nd='" + dir + "'\nprintf '%s\\n' \"$@\" > \"$d/args\"\n" + body + "\n"
	if err := os.WriteFile(f.path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return f
}

// printing is a fake that prints out and exits 0, as openssl does after a
// completed handshake.
func printing(t *testing.T, out string) fake { return newFake(t, `cat "$d/out"`, out) }

func (f fake) args(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, "args"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func (f fake) checker(o Options) *Checker {
	o.Tool = Tool{Path: f.path, Version: "OpenSSL 3.9.9 (fake)"}
	if o.ConnectTimeout == 0 {
		o.ConnectTimeout = 2 * time.Second
	}
	if o.HandshakeTimeout == 0 {
		o.HandshakeTimeout = 2 * time.Second
	}
	return New(o)
}

var (
	v4 = model.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Port: 443}
	v6 = model.Endpoint{IP: netip.MustParseAddr("2001:db8::7"), Port: 8443}
)

func withSNI(ep model.Endpoint, sni string) model.Endpoint { ep.SNI = sni; return ep }

func TestArguments(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))
	cases := []struct {
		name string
		ep   model.Endpoint
		want string
	}{
		{"IPv4 address, no SNI", v4, "s_client -host 127.0.0.1 -port 443 -showcerts"},
		// LibreSSL's s_client doesn't accept [addr]:port, and OpenSSL's
		// doesn't accept addr:port for IPv6; both accept -host and -port.
		{"IPv6 address, no SNI", v6, "s_client -host 2001:db8::7 -port 8443 -showcerts"},
		{"name with SNI", withSNI(v4, "www.example.com"), "s_client -host 127.0.0.1 -port 443 -showcerts -servername www.example.com"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := printing(t, openSSLStyle(chain))
			f.checker(Options{}).Check(context.Background(), c.ep, ownRecord(chain))
			if got := strings.Join(f.args(t), " "); got != c.want {
				t.Errorf("openssl was run with %q\nwant %q", got, c.want)
			}
		})
	}
}

// A server name that isn't a plain DNS name never reaches openssl: above
// all, nothing that starts with "-", which openssl would read as an
// option.
func TestOddServerNamesAreNotPassedToOpenSSL(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))
	for _, name := range []string{
		"-connect", "-servername", "--x", "a b", "a\nb", "a..b", ".a", "a.", "x\x00y", "exa\u00e9mple.com",
		strings.Repeat("a", 64) + ".com", strings.Repeat("abc.", 64) + "com", "-a.example.com", "a.-b.com", "a-.com",
		"a;rm -rf", "$(id)", "`id`", "_dmarc.example.com", "a_b.example.com",
	} {
		f := printing(t, openSSLStyle(chain))
		r := f.checker(Options{}).Check(context.Background(), withSNI(v4, name), ownRecord(chain))
		if args := f.args(t); args != nil {
			t.Errorf("%q: openssl was run, with %q", name, args)
		}
		oc := r.OpenSSLChain
		if oc == nil || oc.Result != model.OpenSSLFailed || oc.Error == nil || !strings.Contains(*oc.Error, "not a valid DNS name") {
			t.Errorf("%q: cross-check = %+v; want failed, naming the server name", name, oc)
		}
		if r.Probes != 3 {
			t.Errorf("%q: probes = %d; nothing was connected, so want 3", name, r.Probes)
		}
	}
	for _, name := range []string{"www.example.com", "a", "xn--bcher-kva.example", "a-b.c-d.example", "A1.Example.COM", strings.Repeat("a", 63) + ".com"} {
		f := printing(t, openSSLStyle(chain))
		f.checker(Options{}).Check(context.Background(), withSNI(v4, name), ownRecord(chain))
		if args := f.args(t); len(args) == 0 || args[len(args)-1] != name {
			t.Errorf("%q: args = %q; want it passed with -servername", name, args)
		}
	}
}

func TestAnAddressWithAZoneIsNotPassedToOpenSSL(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))
	f := printing(t, openSSLStyle(chain))
	ep := model.Endpoint{IP: netip.MustParseAddr("fe80::1%eth0"), Port: 443}
	r := f.checker(Options{}).Check(context.Background(), ep, ownRecord(chain))
	if f.args(t) != nil || r.OpenSSLChain.Result != model.OpenSSLFailed {
		t.Errorf("args %q, result %+v; want openssl not run", f.args(t), r.OpenSSLChain)
	}
}

func TestBothOutputStylesAreRead(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P256(), elliptic.P384()))
	for name, out := range map[string]string{"OpenSSL": openSSLStyle(chain), "LibreSSL": libreSSLStyle(chain)} {
		t.Run(name, func(t *testing.T) {
			r := printing(t, out).checker(Options{}).Check(context.Background(), v4, ownRecord(chain))
			oc := r.OpenSSLChain
			if oc.Result != model.OpenSSLAgrees || oc.Error != nil {
				t.Fatalf("result %q, error %v; want agrees", oc.Result, oc.Error)
			}
			if len(oc.Certs) != 2 {
				t.Fatalf("%d certificates; want the 2 served", len(oc.Certs))
			}
			for i, c := range chain {
				got := oc.Certs[i]
				want := model.ChainCert{Subject: c.Subject.String(), Issuer: c.Issuer.String(),
					PublicKeyAlg: probe.PublicKeyAlg(c), SignatureAlg: c.SignatureAlgorithm.String(), SHA256: fingerprint(c)}
				if got != want {
					t.Errorf("certificate %d = %+v\nwant %+v", i, got, want)
				}
			}
			if *oc.ServerCert != model.ServerCertSame || *oc.P256CA != (model.FindingPair{PQSweep: model.CAKeyIssuing, OpenSSL: model.CAKeyIssuing}) ||
				*oc.ServerKeyP256 != (model.KeyPair{PQSweep: model.No, OpenSSL: model.No}) {
				t.Errorf("comparison = %v %+v %+v", *oc.ServerCert, *oc.P256CA, *oc.ServerKeyP256)
			}
			if oc.Tool != "OpenSSL 3.9.9 (fake)" || !strings.HasSuffix(oc.ToolPath, "/openssl") {
				t.Errorf("tool %q at %q", oc.Tool, oc.ToolPath)
			}
		})
	}
}

// Only the certificates in openssl's "Certificate chain" section are
// read: s_client prints whatever application data the server sends after
// the handshake, and a certificate in it wasn't served in the handshake,
// even if the data imitates the section.
func TestOnlyTheChainSectionIsRead(t *testing.T) {
	full := parsed(t, fx.ChainCert(t, elliptic.P256(), elliptic.P384()))
	leaf := full[:1]
	decoy := issueNamed(t, "decoy, not served")
	appData := "\n" + pemOf(full[1]) + "Certificate chain\n" + pemOf(decoy) + "---\n"
	for name, out := range map[string]string{"OpenSSL": openSSLStyle(leaf), "LibreSSL": libreSSLStyle(leaf)} {
		t.Run(name, func(t *testing.T) {
			r := printing(t, out+appData).checker(Options{}).Check(context.Background(), v4, ownRecord(leaf))
			oc := r.OpenSSLChain
			if oc.Result != model.OpenSSLAgrees || len(oc.Certs) != 1 || oc.Certs[0].SHA256 != fingerprint(leaf[0]) {
				t.Errorf("result %s (%s), %d certificates; want agrees on the leaf alone", oc.Result, deref(oc.Error), len(oc.Certs))
			}
		})
	}
	// Certificates outside a chain section aren't a chain.
	r := printing(t, "CONNECTED(00000003)\n---\n"+pemOf(leaf[0])).checker(Options{}).Check(context.Background(), v4, ownRecord(leaf))
	if oc := r.OpenSSLChain; oc.Result != model.OpenSSLFailed || !strings.Contains(deref(oc.Error), "no certificates") {
		t.Errorf("result %s (%s); want failed: no certificates", oc.Result, deref(oc.Error))
	}
}

// The comparison: the same certificate and the same findings agree; the
// same certificate with other findings disagrees; another certificate
// can't be compared.
func TestComparison(t *testing.T) {
	p256Int := parsed(t, fx.ChainCert(t, elliptic.P256(), elliptic.P384()))
	p384Int := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))

	// pqsweep's reading of the same certificate gave another finding: as
	// if one of the two parsers had gone wrong.
	misread := ownRecord(p256Int)
	misread.CertKeys = model.CertKeys{CA: model.CAKeyNone}
	leafMisread := ownRecord(p256Int)
	leafMisread.CertKeys.LeafP256 = true
	noCert := ownRecord(p256Int)
	noCert.Cert, noCert.CertKeys = nil, model.CertKeys{}

	cases := []struct {
		name    string
		own     model.Result
		served  []*x509.Certificate
		want    model.OpenSSLResult
		match   model.ServerCertMatch
		pair    model.FindingPair
		keyPair model.KeyPair
	}{
		{"same chain", ownRecord(p256Int), p256Int, model.OpenSSLAgrees, model.ServerCertSame,
			model.FindingPair{PQSweep: model.CAKeyIssuing, OpenSSL: model.CAKeyIssuing}, model.KeyPair{PQSweep: model.No, OpenSSL: model.No}},
		{"same certificate, other CA finding", misread, p256Int, model.OpenSSLDisagrees, model.ServerCertSame,
			model.FindingPair{PQSweep: model.CAKeyNone, OpenSSL: model.CAKeyIssuing}, model.KeyPair{PQSweep: model.No, OpenSSL: model.No}},
		{"same certificate, other server-key finding", leafMisread, p256Int, model.OpenSSLDisagrees, model.ServerCertSame,
			model.FindingPair{PQSweep: model.CAKeyIssuing, OpenSSL: model.CAKeyIssuing}, model.KeyPair{PQSweep: model.Yes, OpenSSL: model.No}},
		{"another certificate", ownRecord(p256Int), p384Int, model.OpenSSLDifferentCert, model.ServerCertDifferent,
			model.FindingPair{PQSweep: model.CAKeyIssuing, OpenSSL: model.CAKeyNone}, model.KeyPair{PQSweep: model.No, OpenSSL: model.No}},
		{"pqsweep recorded no certificate", noCert, p256Int, model.OpenSSLDifferentCert, model.ServerCertDifferent,
			model.FindingPair{PQSweep: model.CAKeyNone, OpenSSL: model.CAKeyIssuing}, model.KeyPair{PQSweep: model.NotTested, OpenSSL: model.No}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := printing(t, openSSLStyle(c.served)).checker(Options{}).Check(context.Background(), v4, c.own)
			oc := r.OpenSSLChain
			if oc.Result != c.want || *oc.ServerCert != c.match || *oc.P256CA != c.pair || *oc.ServerKeyP256 != c.keyPair {
				t.Errorf("got %s, %s, %+v, %+v\nwant %s, %s, %+v, %+v", oc.Result, *oc.ServerCert, *oc.P256CA, *oc.ServerKeyP256,
					c.want, c.match, c.pair, c.keyPair)
			}
			if r.CertKeys != c.own.CertKeys || r.Status != model.StatusOK || r.CertFingerprint() != c.own.CertFingerprint() {
				t.Error("the cross-check changed pqsweep's own findings")
			}
		})
	}
}

// Every way openssl can fail is recorded, with why, and leaves the rest
// of the record alone.
func TestFailures(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))
	notACert := "-----BEGIN CERTIFICATE-----\naGVsbG8gd29ybGQ=\n-----END CERTIFICATE-----\n"
	badBase64 := "-----BEGIN CERTIFICATE-----\n!!!! not base64 !!!!\n-----END CERTIFICATE-----\n"
	cases := []struct {
		name, body, out, want string
	}{
		{"non-zero exit", `echo 'CONNECTED(00000003)'; echo '40B7:error:0A000410:SSL routines::sslv3 alert handshake failure' >&2; exit 1`, "",
			"openssl exited with status 1: 40B7:error:0A000410:SSL routines::sslv3 alert handshake failure"},
		{"non-zero exit after printing unreadable output", `cat "$d/out"; echo boom >&2; exit 1`, "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n",
			"openssl exited with status 1: boom"},
		{"no certificates", `echo 'CONNECTED(00000003)'; echo '---'; echo 'no peer certificate available'`, "", "openssl's output had no certificates"},
		{"malformed PEM", `cat "$d/out"`, badBase64, "openssl's output had no certificates"},
		{"a block that isn't a certificate", `cat "$d/out"`, "Certificate chain\n" + notACert + "---\n", "openssl printed a certificate that couldn't be parsed"},
		{"killed by a signal", `kill -9 $$`, "", "openssl was killed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			own := ownRecord(chain)
			r := newFake(t, c.body, c.out).checker(Options{}).Check(context.Background(), v4, own)
			oc := r.OpenSSLChain
			if oc.Result != model.OpenSSLFailed || oc.Error == nil || !strings.Contains(*oc.Error, c.want) {
				t.Fatalf("got %+v (error %q); want failed, with %q", oc, deref(oc.Error), c.want)
			}
			if oc.ServerCert != nil || oc.P256CA != nil || oc.ServerKeyP256 != nil || len(oc.Certs) != 0 {
				t.Errorf("a failed cross-check has comparison data: %+v", oc)
			}
			if r.Status != model.StatusOK || r.CertKeys != own.CertKeys || r.Error != nil {
				t.Error("a failed cross-check changed the record")
			}
			if r.Probes != own.Probes+1 {
				t.Errorf("probes = %d; want %d: openssl ran, so it connected", r.Probes, own.Probes+1)
			}
		})
	}
}

func deref(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

// openssl exits with an error when the server refuses the rest of the
// handshake (it wants a client certificate, say), but by then it has
// printed the chain it was sent: that chain is cross-checked.
func TestAChainPrintedBeforeAFailedExitCounts(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P256(), elliptic.P384()))
	for name, out := range map[string]string{"OpenSSL": openSSLStyle(chain), "LibreSSL": libreSSLStyle(chain)} {
		r := newFake(t, `cat "$d/out"; echo 'alert certificate required' >&2; exit 1`, out).checker(Options{}).
			Check(context.Background(), v4, ownRecord(chain))
		if oc := r.OpenSSLChain; oc.Result != model.OpenSSLAgrees || oc.Error != nil || len(oc.Certs) != 2 {
			t.Errorf("%s: result %s (%s), %d certificates", name, oc.Result, deref(oc.Error), len(oc.Certs))
		}
	}
}

// A hang is bounded: openssl, and any child holding its output open, is
// killed at the deadline, connect timeout plus handshake timeout plus a
// second.
func TestAHangIsKilledAtTheDeadline(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))
	for name, body := range map[string]string{
		"openssl hangs":                 `sleep 30`,
		"a child keeps its output open": `sleep 30 & wait`,
		"it ignores the polite signals": `trap '' TERM INT HUP; sleep 30`,
		"it prints a chain, then hangs": `cat "$d/out"; sleep 30`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t, body, openSSLStyle(chain))
			start := time.Now()
			r := f.checker(Options{ConnectTimeout: 100 * time.Millisecond, HandshakeTimeout: 100 * time.Millisecond}).
				Check(context.Background(), v4, ownRecord(chain))
			if el := time.Since(start); el > 5*time.Second {
				t.Errorf("took %v; want it bounded near 1.2s", el)
			}
			oc := r.OpenSSLChain
			if oc.Result != model.OpenSSLFailed || !strings.Contains(deref(oc.Error), "openssl didn't finish within 1.2s") {
				t.Errorf("got %s, %q; want failed, naming the deadline", oc.Result, deref(oc.Error))
			}
		})
	}
}

// A hostile server can send a huge chain: only so much of openssl's
// output is read, and openssl is then stopped.
func TestOversizedOutputIsCut(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))
	f := newFake(t, `cat "$d/out"; while :; do echo 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; done`, openSSLStyle(chain))
	start := time.Now()
	r := f.checker(Options{MaxOutput: 64 << 10}).Check(context.Background(), v4, ownRecord(chain))
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("took %v; want openssl stopped as soon as the limit was passed", el)
	}
	if oc := r.OpenSSLChain; oc.Result != model.OpenSSLFailed || !strings.Contains(deref(oc.Error), "openssl printed more than 64 KiB") {
		t.Errorf("got %s, %q", oc.Result, deref(oc.Error))
	}
}

func TestTheDefaultOutputLimitIsOneMiB(t *testing.T) {
	if c := New(Options{}); c.o.MaxOutput != 1<<20 {
		t.Errorf("MaxOutput = %d", c.o.MaxOutput)
	}
}

// No more certificates are read than certKeys looks at.
func TestAtMostMaxChainCertsAreRead(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))
	long := append([]*x509.Certificate{chain[0]}, make([]*x509.Certificate, 40)...)
	for i := 1; i < len(long); i++ {
		long[i] = chain[1]
	}
	r := printing(t, openSSLStyle(long)).checker(Options{}).Check(context.Background(), v4, ownRecord(chain))
	if n := len(r.OpenSSLChain.Certs); n != probe.MaxChainCerts {
		t.Errorf("%d certificates recorded; want %d", n, probe.MaxChainCerts)
	}
}

// Subjects and issuers are server-controlled: they are capped in length
// here, and model.Result.Sanitised makes them safe to print, as for every
// other field.
func TestServerSuppliedNamesAreCappedAndMadeSafe(t *testing.T) {
	evil := "evil\x1b[2J\u202e\n-----BEGIN CERTIFICATE-----\n" + strings.Repeat("x", 2000)
	chain := []*x509.Certificate{issueNamed(t, evil)}
	r := printing(t, openSSLStyle(chain)).checker(Options{}).Check(context.Background(), v4, ownRecord(chain))
	if n := len(r.OpenSSLChain.Certs); n != 1 {
		t.Fatalf("%d certificates; want 1 (a name can't forge a PEM block)", n)
	}
	c := r.Sanitised().OpenSSLChain.Certs[0]
	for what, s := range map[string]string{"subject": c.Subject, "issuer": c.Issuer} {
		if strings.ContainsAny(s, "\x1b\u202e\n") || !strings.Contains(s, `\x1b[2J\u{202E}\x0a`) {
			t.Errorf("%s %q isn't safe to print", what, s)
		}
		if n := len([]rune(s)); n > maxName+200 {
			t.Errorf("%s is %d characters; want it capped", what, n)
		}
	}
}

// A subject or issuer is cut by the rule the probe applies to the names it
// records: at most 255 bytes, before a character rather than inside one,
// ending "…". Counting characters instead let a name of multi-byte
// characters run to four times that.
func TestSubjectAndIssuerAreCutToTheProbesLimit(t *testing.T) {
	name := "x" + strings.Repeat("é", 400) // a 2-byte character straddles the limit
	chain := []*x509.Certificate{issueNamed(t, name)}
	r := printing(t, openSSLStyle(chain)).checker(Options{}).Check(context.Background(), v4, ownRecord(chain))
	c := r.OpenSSLChain.Certs[0]
	for what, s := range map[string]string{"subject": c.Subject, "issuer": c.Issuer} {
		if len(s) > 255+len("…") || !strings.HasSuffix(s, "…") || !utf8.ValidString(s) || model.SafeText(s) != s {
			t.Errorf("%s is %d bytes (%q…); want valid UTF-8 cut to at most 255 bytes and marked", what, len(s), s[:min(len(s), 12)])
		}
	}
	short := issueNamed(t, "www.example.com")
	r = printing(t, openSSLStyle([]*x509.Certificate{short})).checker(Options{}).Check(context.Background(), v4, ownRecord([]*x509.Certificate{short}))
	if got := r.OpenSSLChain.Certs[0].Subject; got != "CN=www.example.com" {
		t.Errorf("subject = %q, want a short name unchanged", got)
	}
}

// Wait (--rate) and Acquire (--per-host) gate openssl's connection like
// any other, before its deadline starts, and the connection is counted.
func TestConnectionLimitsAreApplied(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))
	var waited, acquired, released int
	var gotIP netip.Addr
	o := Options{
		Wait: func(context.Context) error { waited++; time.Sleep(1500 * time.Millisecond); return nil },
		Acquire: func(_ context.Context, ip netip.Addr) (func(), error) {
			acquired++
			gotIP = ip
			return func() { released++ }, nil
		},
		ConnectTimeout: 500 * time.Millisecond, HandshakeTimeout: 500 * time.Millisecond,
	}
	own := ownRecord(chain)
	r := printing(t, openSSLStyle(chain)).checker(o).Check(context.Background(), v4, own)
	if waited != 1 || acquired != 1 || released != 1 || gotIP != v4.IP {
		t.Errorf("wait %d, acquire %d (ip %v), release %d; want 1 each, for %v", waited, acquired, gotIP, released, v4.IP)
	}
	if r.OpenSSLChain.Result != model.OpenSSLAgrees {
		t.Errorf("result %s (%s); waiting for the rate limit must not count against the deadline", r.OpenSSLChain.Result, deref(r.OpenSSLChain.Error))
	}
	if r.Probes != own.Probes+1 || r.DurationMS < own.DurationMS+1500 {
		t.Errorf("probes %d, duration %d ms; want %d and at least %d", r.Probes, r.DurationMS, own.Probes+1, own.DurationMS+1500)
	}
}

// Cancelled (Ctrl-C after the grace period), the cross-check stops and
// says so; the probe's own result stands.
func TestCancellation(t *testing.T) {
	chain := parsed(t, fx.ChainCert(t, elliptic.P384(), elliptic.P384()))
	t.Run("while openssl runs", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(200*time.Millisecond, cancel)
		start := time.Now()
		r := newFake(t, `sleep 30`, "").checker(Options{}).Check(ctx, v4, ownRecord(chain))
		if el := time.Since(start); el > 3*time.Second {
			t.Errorf("took %v", el)
		}
		if oc := r.OpenSSLChain; oc.Result != model.OpenSSLFailed || deref(oc.Error) != "interrupted" || r.Status != model.StatusOK {
			t.Errorf("got %+v, status %s", oc, r.Status)
		}
	})
	t.Run("before it starts", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		f := printing(t, openSSLStyle(chain))
		own := ownRecord(chain)
		r := f.checker(Options{}).Check(ctx, v4, own)
		if f.args(t) != nil || deref(r.OpenSSLChain.Error) != "interrupted" || r.Probes != own.Probes {
			t.Errorf("args %q, result %+v, probes %d; want openssl not run and nothing counted", f.args(t), r.OpenSSLChain, r.Probes)
		}
	})
	t.Run("while waiting for its turn", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		f := printing(t, openSSLStyle(chain))
		own := ownRecord(chain)
		r := f.checker(Options{Wait: func(ctx context.Context) error { return ctx.Err() }}).Check(ctx, v4, own)
		if f.args(t) != nil || deref(r.OpenSSLChain.Error) != "interrupted" || r.Probes != own.Probes {
			t.Errorf("args %q, result %+v, probes %d; want openssl not run and nothing counted", f.args(t), r.OpenSSLChain, r.Probes)
		}
	})
}

// openssl is never run for a record whose probe didn't complete.
func TestOnlyCompletedProbesAreCrossChecked(t *testing.T) {
	f := printing(t, "")
	for _, st := range []model.Status{model.StatusTimeout, model.StatusClosed, model.StatusNoTLS, model.StatusHandshakeFailed, model.StatusError} {
		r := f.checker(Options{}).Check(context.Background(), v4, model.Result{Status: st})
		if r.OpenSSLChain != nil || f.args(t) != nil {
			t.Errorf("%s: cross-check ran", st)
		}
	}
}

func TestFind(t *testing.T) {
	versionOK := newFake(t, `[ "$1" = version ] && echo 'LibreSSL 3.3.6'`, "")
	versionFails := newFake(t, `echo 'cannot load' >&2; exit 1`, "")
	versionHangs := newFake(t, `sleep 30`, "")
	missing := filepath.Join(t.TempDir(), "openssl")
	notExecutable := filepath.Join(t.TempDir(), "openssl")
	if err := os.WriteFile(notExecutable, []byte("#!/bin/sh\necho no\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("the first executable candidate is used", func(t *testing.T) {
		tool, err := Find(context.Background(), []string{missing, notExecutable, versionOK.path, versionFails.path})
		if err != nil || tool.Path != versionOK.path || tool.Version != "LibreSSL 3.3.6" {
			t.Errorf("Find = %+v, %v", tool, err)
		}
		if got := versionOK.args(t); len(got) != 1 || got[0] != "version" {
			t.Errorf("version was asked with %q", got)
		}
	})
	t.Run("none installed", func(t *testing.T) {
		_, err := Find(context.Background(), []string{missing, notExecutable})
		if err == nil || !strings.Contains(err.Error(), "openssl isn't installed") || !strings.Contains(err.Error(), "--openssl") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("version fails", func(t *testing.T) {
		_, err := Find(context.Background(), []string{versionFails.path, versionOK.path})
		if err == nil || !strings.Contains(err.Error(), versionFails.path) || !strings.Contains(err.Error(), "cannot load") {
			t.Errorf("err = %v; want the failing binary named, not another one tried", err)
		}
	})
	t.Run("version hangs", func(t *testing.T) {
		start := time.Now()
		_, err := Find(context.Background(), []string{versionHangs.path})
		if err == nil || time.Since(start) > 8*time.Second {
			t.Errorf("err = %v after %v", err, time.Since(start))
		}
	})
	t.Run("a bare name is looked up on PATH", func(t *testing.T) {
		t.Setenv("PATH", versionOK.dir)
		tool, err := Find(context.Background(), []string{missing, "openssl"})
		if err != nil || tool.Path != versionOK.path {
			t.Errorf("Find = %+v, %v", tool, err)
		}
	})
	t.Run("an empty version", func(t *testing.T) {
		f := newFake(t, `exit 0`, "")
		tool, err := Find(context.Background(), []string{f.path})
		if err != nil || tool.Version != "unknown version" {
			t.Errorf("Find = %+v, %v", tool, err)
		}
	})
	t.Run("hostile version text is cut to a line", func(t *testing.T) {
		f := newFake(t, `printf 'OpenSSL 3\033[2J\nsecond line\n'`, "")
		tool, err := Find(context.Background(), []string{f.path})
		if err != nil || tool.Version != `OpenSSL 3\x1b[2J` {
			t.Errorf("Find = %+v, %v", tool, err)
		}
	})
}

func TestDefaultCandidates(t *testing.T) {
	want := []string{"/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "openssl", "/usr/bin/openssl"}
	if strings.Join(DefaultCandidates, " ") != strings.Join(want, " ") {
		t.Errorf("DefaultCandidates = %q, want %q", DefaultCandidates, want)
	}
}

// issueNamed is a self-signed certificate with cn as its common name.
func issueNamed(t *testing.T, cn string) *x509.Certificate {
	_, c := selfSigned(t, cn)
	return c
}

// selfSigned is a self-signed certificate with cn as its common name, and
// its key.
func selfSigned(t *testing.T, cn string) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return k, c
}
