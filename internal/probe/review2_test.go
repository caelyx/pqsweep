package probe

// More regression tests for the prober.

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
)

// oneAtATimeServer serves TLS but resets any connection made while the
// client has another one open. It returns the server's address and the dial
// function the client must use (Options.Dial).
//
// "Open" is counted on the client, in dial: before a connection is dialled
// until the client closes it. A count kept by the server is racy: the server
// learns of a close a moment after the client made it, so a strictly
// sequential client was reset on about 1 connection in 20, and the test
// below failed about once in 150 runs.
func oneAtATimeServer(t *testing.T, cfg *tls.Config) (addr string, dial func(context.Context, string, string) (net.Conn, error)) {
	t.Helper()
	cfg.Certificates = []tls.Certificate{fixtureCert(t)}
	var open atomic.Int32
	addr = rawServer(t, func(c net.Conn) {
		if open.Load() > 1 {
			c.(*net.TCPConn).SetLinger(0)
			return
		}
		tc := tls.Server(c, cfg)
		if tc.Handshake() == nil {
			io.Copy(io.Discard, tc)
		}
	})
	return addr, func(ctx context.Context, network, a string) (net.Conn, error) {
		open.Add(1)
		var d net.Dialer
		c, err := d.DialContext(ctx, network, a)
		if err != nil {
			open.Add(-1)
			return nil, err
		}
		return &countedConn{Conn: c, open: &open}, nil
	}
}

// countedConn decrements open when it is first closed.
type countedConn struct {
	net.Conn
	open *atomic.Int32
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

// The fixture does what it says: a second simultaneous connection is reset,
// and a connection made after the first is closed is served.
func TestOneAtATimeServerResetsOnlySimultaneousConnections(t *testing.T) {
	addr, dial := oneAtATimeServer(t, &tls.Config{})
	hello := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		return tls.Client(c, &tls.Config{InsecureSkipVerify: true}).Handshake()
	}
	first, err := dial(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := hello(first); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	// The reset can arrive before connect returns, or during the handshake.
	if second, err := dial(context.Background(), "tcp", addr); err == nil {
		if hello(second) == nil {
			t.Error("a second simultaneous connection was served, want a reset")
		}
		second.Close()
	}
	first.Close()
	third, err := dial(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if err := hello(third); err != nil {
		t.Errorf("a connection made after the others closed: %v", err)
	}
}

// panickyZcrypto panics in a stage-2 (zcrypto group) probe.
type panickyZcrypto struct{}

func (panickyZcrypto) handshake(context.Context, net.Conn, attempt) outcome {
	panic("malformed server message")
}

// A panic in a stage-2 probe reaches the caller's goroutine, where the
// pipeline recovers it, instead of killing the process.
func TestStageTwoPanicReachesTheCaller(t *testing.T) {
	for _, parallel := range []int{1, 4} {
		o := testOptions()
		o.ParallelProbes = parallel
		p := newProber(o, func(e Engine) engine {
			if e == EngineZcrypto {
				return panickyZcrypto{}
			}
			return stdEngine{}
		})
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			p.Probe(context.Background(), endpoint(t, goServer(t, &tls.Config{}), ""))
		}()
		if recovered == nil {
			t.Errorf("parallel %d: the panic didn't reach the caller", parallel)
		}
	}
}

// legacy_tls reflects what was observed, under --quick too.
func TestLegacyTLSReflectsObservedVersions(t *testing.T) {
	quick := testOptions()
	quick.Quick = true
	// PQ-only: quick probes 1.2, 1.1 and 1.0 to prove "PQ only"; all refused.
	r := probeWith(t, quick, goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}))
	checkTri(t, "legacy_tls (PQ only, quick)", r.Flags.LegacyTLS, no)
	// TLS 1.0-1.2: quick stops at P1's TLS 1.2, so legacy isn't known.
	legacy := goServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: allCipherSuites()})
	r = probeWith(t, quick, legacy)
	checkTri(t, "legacy_tls (quick)", r.Flags.LegacyTLS, nt)
	// --fail-on legacy needs the answer: quick then still runs the checks.
	quick.LegacyChecks = true
	r = probeWith(t, quick, legacy)
	checkTri(t, "legacy_tls (quick + legacy checks)", r.Flags.LegacyTLS, yes)
	checkMap(t, "versions", r.TLS.Versions, versions(no, yes, yes, yes))
	_ = model.Yes
}

// timeoutError is a connect timeout worded unlike Go's own.
type timeoutError struct{}

func (timeoutError) Error() string   { return "no answer from the far end" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// A TCP connection that timed out is recorded as that kind of timeout,
// whatever the dialler's error says.
func TestConnectTimeoutIsATypedCause(t *testing.T) {
	p := New(Options{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, timeoutError{} }})
	r := p.Probe(context.Background(), model.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Port: 1})
	if r.Status != model.StatusTimeout || r.Cause.Kind != model.CauseConnectTimeout {
		t.Errorf("status %q, cause %+v; want timeout with CauseConnectTimeout", r.Status, r.Cause)
	}
	// A handshake that times out is a timeout of the other kind.
	r = New(Options{HandshakeTimeout: 100 * time.Millisecond}).Probe(context.Background(), endpoint(t, rawServer(t, func(c net.Conn) { io.Copy(io.Discard, c) }), ""))
	if r.Status != model.StatusTimeout || r.Cause.Kind != model.CauseNone {
		t.Errorf("silent server: status %q, cause %+v; want timeout with no cause", r.Status, r.Cause)
	}
}
