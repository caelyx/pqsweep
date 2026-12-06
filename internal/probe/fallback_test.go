package probe

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ztls "github.com/zmap/zcrypto/tls"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/tlsfixture"
)

// fakeZcrypto stands in for the zcrypto adapter:
// it "completes" every TLS ≤ 1.2 attempt and records what it was asked to
// do. It tests the retry wiring only: when the retry runs and how a success
// is recorded. What the real engine does is tested further down.
type fakeZcrypto struct {
	mu       sync.Mutex
	versions []uint16
}

func (f *fakeZcrypto) handshake(_ context.Context, _ net.Conn, a attempt) outcome {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a.maxVersion <= tls.VersionTLS12 { // a version fallback, not a pure ML-KEM group probe
		f.versions = append(f.versions, a.maxVersion)
		return outcome{ok: true, version: a.maxVersion}
	}
	return outcome{fail: failAlert, alert: alertHandshakeFailure}
}

func withFakeZcrypto(f *fakeZcrypto) func(Engine) engine {
	return func(e Engine) engine {
		if e == EngineZcrypto {
			return f
		}
		return stdEngine{}
	}
}

// noCommonSuiteServer accepts only TLS 1.2 RSA-authenticated suites but has
// an ECDSA certificate, so every TLS 1.2 handshake gets handshake_failure,
// whichever engine makes it.
func noCommonSuiteServer(t *testing.T) string {
	return goServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	})
}

func TestVersionFallbackRetriesWithZcryptoAfterHandshakeFailure(t *testing.T) {
	f := &fakeZcrypto{}
	p := newProber(testOptions(), withFakeZcrypto(f))
	r := p.Probe(context.Background(), endpoint(t, noCommonSuiteServer(t), ""))

	checkStatus(t, r, model.StatusOK)
	checkMap(t, "versions", r.TLS.Versions, versions(no, yes, no, no))
	if r.TLS.ConfirmedBy["1.2"] != "zcrypto" {
		t.Errorf("tls.confirmed_by = %v, want 1.2 by zcrypto", r.TLS.ConfirmedBy)
	}
	if str(r.TLS.MaxVersion) != "1.2" {
		t.Errorf("max_version = %s", str(r.TLS.MaxVersion))
	}
	// TLS 1.1 and 1.0 got protocol_version, which doesn't trigger a fallback.
	if len(f.versions) != 1 || f.versions[0] != tls.VersionTLS12 {
		t.Errorf("zcrypto fallback attempts = %x, want only TLS 1.2", f.versions)
	}
}

func TestNoVersionFallbackWhenCryptoTLSSucceeds(t *testing.T) {
	f := &fakeZcrypto{}
	p := newProber(testOptions(), withFakeZcrypto(f))
	r := p.Probe(context.Background(), endpoint(t, goServer(t, &tls.Config{}), ""))
	checkStatus(t, r, model.StatusOK)
	if len(f.versions) != 0 {
		t.Errorf("unexpected zcrypto version fallbacks: %x", f.versions)
	}
}

// The real adapter completes a TLS 1.2 handshake with its legacy suite list.
func TestZcryptoEngineTLS12(t *testing.T) {
	fc := fixtureCert(t)
	cfg := &ztls.Config{
		Certificates: []ztls.Certificate{{Certificate: fc.Certificate, PrivateKey: fc.PrivateKey}},
		MinVersion:   ztls.VersionTLS12, MaxVersion: ztls.VersionTLS12,
	}
	ln := listen(t)
	serveConns(ln, func(c net.Conn) {
		zc := ztls.Server(c, cfg)
		if zc.Handshake() == nil {
			io.Copy(io.Discard, zc)
		}
	})
	o := try(t, engineFor(EngineZcrypto), ln.Addr().String(),
		attempt{minVersion: tls.VersionTLS12, maxVersion: tls.VersionTLS12}, 2*time.Second)
	if !o.ok || o.version != tls.VersionTLS12 || len(o.certs) == 0 {
		t.Errorf("outcome = %+v (err %v)", o, o.err)
	}
}

// The path the V-fallback covers, with the real engines: a TLS 1.2 server
// that can only sign with SHA-1. crypto/tls gets handshake_failure; the
// zcrypto retry completes the handshake.
func TestVersionFallbackConfirmsSHA1OnlyTLS12WithRealZcrypto(t *testing.T) {
	r := probeAddr(t, tlsfixture.SHA1OnlyServer(t))
	checkStatus(t, r, model.StatusOK)
	checkMap(t, "versions", r.TLS.Versions, versions(no, yes, yes, yes))
	// TLS 1.1 and 1.0 have fixed signature hashes, so crypto/tls manages them.
	checkMap(t, "tls.confirmed_by", r.TLS.ConfirmedBy, map[string]string{"1.2": "zcrypto", "1.1": "crypto/tls", "1.0": "crypto/tls"})
	if str(r.TLS.MaxVersion) != "1.2" {
		t.Errorf("max_version = %s, want 1.2", str(r.TLS.MaxVersion))
	}
	if r.Error != nil {
		t.Errorf("error = %q, want nil", *r.Error)
	}
}

// With the real engines, a server crypto/tls can't agree a suite with is
// refused by the zcrypto retry too: an alert both times, so "no". (The fake
// above answers "yes" to exercise the retry wiring; it isn't what zcrypto
// does against this server.)
func TestVersionFallbackRefusedByBothEnginesIsNo(t *testing.T) {
	r := probeAddr(t, noCommonSuiteServer(t))
	checkStatus(t, r, model.StatusHandshakeFailed)
	checkTri(t, "TLS 1.2", r.TLS.Versions["1.2"], no)
	if r.Error == nil || !strings.Contains(*r.Error, "received TLS alert") {
		t.Errorf("error = %q, want the last alert", str(r.Error))
	}
}

// KNOWN LIMITATION: no probe offers finite-field DHE cipher
// suites, so a server that accepts nothing else can't be handshaken with.
// It is reported as handshake_failed, with no version marked "yes", and the
// zcrypto retry runs without offering DHE either. This test documents that;
// if it starts failing because DHE-only servers are detected, update the
// README's known limitations.
func TestKnownLimitationDHEOnlyServerHandshakeFails(t *testing.T) {
	addr := tlsfixture.DHEOnlyServer(t)

	// Control: the fixture does complete a DHE handshake with a client that
	// offers one.
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	zc := ztls.Client(conn, tlsfixture.DHEClientConfig())
	if err := zc.Handshake(); err != nil {
		t.Fatalf("control DHE handshake: %v", err)
	}
	conn.Close()

	for _, quick := range []bool{false, true} {
		o := testOptions()
		o.Quick = quick
		r := probeWith(t, o, addr)
		checkStatus(t, r, model.StatusHandshakeFailed)
		if r.TLS.MaxVersion != nil || len(r.TLS.ConfirmedBy) != 0 {
			t.Errorf("quick %v: max_version = %s, confirmed_by = %v; want none", quick, str(r.TLS.MaxVersion), r.TLS.ConfirmedBy)
		}
		// Every version probe was refused with an alert, so each reads
		// "no", TLS 1.2 included, although the server does speak TLS 1.2.
		// The README says so; "handshake_failed" is the status to go by.
		checkMap(t, "versions", r.TLS.Versions, versions(no, no, no, no))
		if r.Error == nil || !strings.Contains(*r.Error, "received TLS alert") {
			t.Errorf("quick %v: error = %q, want the server's alert", quick, str(r.Error))
		}
	}
}

// The zcrypto retry offers no finite-field DHE suite: the
// adapter's list has none, and zcrypto wouldn't send them unless forced to.
func TestZcryptoFallbackOffersNoDHESuites(t *testing.T) {
	for _, id := range legacySuites {
		if slices.Contains(ztls.DHECiphers, id) {
			t.Errorf("legacySuites offers DHE suite %#04x", id)
		}
	}
}
