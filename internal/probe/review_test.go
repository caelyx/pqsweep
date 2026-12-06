package probe

// Regression tests for the prober.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ztls "github.com/zmap/zcrypto/tls"

	"github.com/caelyx/pqsweep/internal/model"
)

// mTLS must be detected when the first CertificateRequest arrives on a
// zcrypto attempt (here the only group the server accepts is MLKEM512).
func TestMTLSDetectedOnZcryptoAttempts(t *testing.T) {
	addr := zServerWith(t, func(c *ztls.Config) { c.ClientAuth = ztls.RequireAnyClientCert }, ztls.MLKEM512)
	r := probeAddr(t, addr)
	checkStatus(t, r, model.StatusOK)
	checkTri(t, "MLKEM512", r.PQ.Groups["MLKEM512"], yes)
	checkTri(t, "mtls_required", r.Flags.MTLSRequired, yes)
}

// fakeTimeoutZcrypto times out on every TLS <= 1.2 attempt.
type fakeTimeoutZcrypto struct{}

func (fakeTimeoutZcrypto) handshake(_ context.Context, _ net.Conn, a attempt) outcome {
	if a.maxVersion <= tls.VersionTLS12 {
		return outcome{fail: failTimeout, err: errors.New("i/o timeout")}
	}
	return outcome{fail: failAlert, alert: alertHandshakeFailure}
}

// A V-fallback that times out leaves the version unknown, not "no".
func TestVersionFallbackTimeoutIsInconclusive(t *testing.T) {
	p := newProber(testOptions(), func(e Engine) engine {
		if e == EngineZcrypto {
			return fakeTimeoutZcrypto{}
		}
		return stdEngine{}
	})
	r := p.Probe(context.Background(), endpoint(t, noCommonSuiteServer(t), ""))
	checkTri(t, "TLS 1.2", r.TLS.Versions["1.2"], inc)
}

// garbageTLSServer sends a well-formed record header carrying nonsense, so
// the client fails with an error that is neither an alert, a reset nor a
// timeout.
func garbageTLSServer(t *testing.T) string {
	return rawServer(t, func(c net.Conn) {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0xff, 0x00, 0x00, 0x00}) // handshake record, unknown message type
		io.Copy(io.Discard, c)
	})
}

// P1b runs only after a reset, EOF or timeout, so another kind
// of failure must not be reported as large-ClientHello intolerance.
func TestP1bRunsOnlyAfterResetEOFOrTimeout(t *testing.T) {
	r := probeAddr(t, garbageTLSServer(t))
	if r.Flags.LargeClientHelloIntolerance == model.Yes || r.Flags.LargeClientHelloIntolerance == model.NotTested {
		t.Errorf("intolerance = %q, want inconclusive (P1b mustn't run)", r.Flags.LargeClientHelloIntolerance)
	}
}

// handshake_failed records the last alert, even when later
// attempts merely timed out.
func TestHandshakeFailedKeepsTheLastAlert(t *testing.T) {
	cert := fixtureCert(t)
	var conns atomic.Int32
	addr := rawServer(t, func(c net.Conn) {
		if conns.Add(1) == 1 { // the first attempt gets a TLS alert
			tc := tls.Server(c, &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				return nil, errors.New("refused")
			}, Certificates: []tls.Certificate{cert}})
			tc.Handshake()
			return
		}
		io.Copy(io.Discard, c) // later attempts hang
	})
	o := testOptions()
	o.HandshakeTimeout = 150 * time.Millisecond
	r := probeWith(t, o, addr)
	checkStatus(t, r, model.StatusHandshakeFailed)
	if r.Error == nil || !strings.Contains(*r.Error, "received TLS alert") {
		t.Errorf("error = %q, want the alert", str(r.Error))
	}
}
