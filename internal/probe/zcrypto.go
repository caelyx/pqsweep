package probe

// Adapter for github.com/zmap/zcrypto. This is the only
// non-test file that imports zcrypto, so an upstream change is confined here.
// zcrypto probes the pure ML-KEM groups crypto/tls lacks (MLKEM512,
// MLKEM768) and runs the V-fallback for TLS ≤ 1.2: a second opinion from a
// client that still offers what crypto/tls has dropped (today, SHA-1
// signatures in TLS 1.2). It doesn't offer finite-field DHE suites, so
// DHE-only servers aren't detected.

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"time"

	ztls "github.com/zmap/zcrypto/tls"
)

// zcryptoEngine runs each zcrypto handshake on a goroutine of its own and
// stops waiting for it when ctx ends (the attempt's deadline, or the run
// being interrupted). zcrypto checks certificate and handshake signatures
// even with InsecureSkipVerify set, and doesn't bound the size of an RSA
// public exponent, so a hostile server can make one handshake take
// minutes of CPU that no deadline interrupts. Such a handshake is
// abandoned: the attempt ends as failAbandoned (inconclusive), the caller
// closes the connection, and the goroutine is left to finish on its own.
type zcryptoEngine struct {
	inner     engine               // the handshake itself: zcryptoHandshake, except in tests
	abandoned *abandonedHandshakes // the process-wide count of abandoned ones
}

// Why a zcrypto attempt ended inconclusive without an answer.
var (
	errZcryptoAbandoned = errors.New(causeAbandoned)
	errZcryptoBusy      = errors.New(causeZcryptoBusy)
)

func (z zcryptoEngine) handshake(ctx context.Context, conn net.Conn, a attempt) outcome {
	// Buffered, so the goroutine can always deliver and finish, even when
	// nothing is left to receive.
	done := make(chan outcome, 1)
	go func() { done <- z.inner.handshake(ctx, conn, a) }()
	select {
	case o := <-done:
		return o
	case <-ctx.Done():
	}
	// A handshake waiting on the network ends as soon as ctx does (it
	// closes the connection); only one busy computing goes on.
	grace := time.NewTimer(abandonGrace)
	defer grace.Stop()
	select {
	case o := <-done:
		return o
	case <-grace.C:
	}
	z.abandoned.n.Add(1)
	go func() {
		<-done
		z.abandoned.n.Add(-1)
	}()
	return outcome{fail: failAbandoned, err: errZcryptoAbandoned}
}

// abandonGrace is how long a zcrypto handshake may take to return once its
// context has ended before it is abandoned.
const abandonGrace = 250 * time.Millisecond

// decline refuses new zcrypto attempts while too many abandoned
// handshakes are still running.
func (z zcryptoEngine) decline() error {
	if z.abandoned.full() {
		return errZcryptoBusy
	}
	return nil
}

// abandonedHandshakes counts abandoned handshakes that are still running.
type abandonedHandshakes struct {
	n     atomic.Int64
	limit func() int64
}

// full reports whether the count has reached the limit.
func (h *abandonedHandshakes) full() bool { return h.n.Load() >= h.limit() }

// zcryptoAbandoned counts the process's abandoned zcrypto handshakes. Each
// keeps a CPU core busy, so new zcrypto attempts are declined (and are
// inconclusive) while half the cores are taken by them: a set of hostile
// servers can then slow a scan down by about half, but not stop it, and
// crypto/tls probes, which have no such cost, carry on. One is allowed on a
// single core, so zcrypto probes still run there. The limit is checked
// before each attempt, not reserved, so attempts already under way when it
// is reached can still be abandoned: at worst the limit plus the number of
// probes running at once.
var zcryptoAbandoned = abandonedHandshakes{limit: func() int64 {
	return int64(max(1, runtime.GOMAXPROCS(0)/2))
}}

// zcryptoHandshake is the zcrypto handshake itself. zcryptoEngine runs it on
// its own goroutine, which may outlive the attempt: everything it writes
// must be its own (the outcome is a local, delivered when it returns).
type zcryptoHandshake struct{}

func (zcryptoHandshake) handshake(ctx context.Context, conn net.Conn, a attempt) outcome {
	var o outcome // this goroutine's own: GetClientCertificate writes it
	cfg := &ztls.Config{
		InsecureSkipVerify:       true,
		MinVersion:               a.minVersion,
		MaxVersion:               a.maxVersion,
		CipherSuites:             a.suites,
		ServerName:               a.serverName,
		ExplicitCurvePreferences: len(a.groups) > 0,
		GetClientCertificate: func(*ztls.CertificateRequestInfo) (*ztls.Certificate, error) {
			o.certRequested = true
			return &ztls.Certificate{}, nil
		},
	}
	if a.suites == nil && a.maxVersion <= ztls.VersionTLS12 {
		cfg.CipherSuites = legacySuites // the V-fallback
	}
	for _, g := range a.groups {
		cfg.CurvePreferences = append(cfg.CurvePreferences, ztls.CurveID(g))
	}
	c := ztls.Client(conn, cfg)
	err := c.HandshakeContext(ctx)
	st := c.ConnectionState()
	o.version = st.Version
	raws := make([][]byte, len(st.PeerCertificates))
	for i, zc := range st.PeerCertificates {
		raws[i] = zc.Raw
	}
	o.certs = parseChain(raws)
	if err != nil {
		o.err = err
		o.fail, o.alert = classify(err, zRemoteAlert, isZRecordHeaderError)
		return o
	}
	o.ok = true
	if o.certRequested && st.Version == ztls.VersionTLS13 && a.mtlsRead > 0 {
		// As in the crypto/tls engine: a TLS 1.3 server refuses a missing
		// client certificate only after the handshake.
		conn.SetReadDeadline(time.Now().Add(a.mtlsRead))
		_, rerr := c.Read(make([]byte, 1))
		o.postAlert, o.postAlertSeen = zRemoteAlert(rerr)
	}
	// zcrypto's ConnectionState doesn't report the group. Each zcrypto
	// attempt offers exactly one, so a completed handshake proves it.
	if len(a.groups) == 1 {
		o.group = a.groups[0]
	}
	return o
}

// legacySuites is every ECDHE and RSA key-exchange suite zcrypto offers, for
// TLS ≤ 1.2 fallback probes. Finite-field DHE suites are left out on
// purpose. Listing ztls.DHECiphers here never put them in
// the ClientHello anyway: zcrypto drops them unless Config.ForceSuites is
// set, and its DHE key exchange does unbounded work on a prime the server
// chooses, so ForceSuites must stay unset.
var legacySuites = func() []uint16 {
	var out []uint16
	seen := map[uint16]bool{}
	for _, list := range [][]uint16{ztls.ECDHECiphers, ztls.RSACiphers} {
		for _, id := range list {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}()

func zRemoteAlert(err error) (uint8, bool) {
	var oe *net.OpError
	if !errors.As(err, &oe) || oe.Op != "remote error" {
		return 0, false
	}
	var za ztls.Alert
	if errors.As(oe.Err, &za) {
		return uint8(za), true
	}
	return 0, false
}

func isZRecordHeaderError(err error) bool {
	var rhe ztls.RecordHeaderError
	return errors.As(err, &rhe)
}

// parseChain parses the chain zcrypto received with crypto/x509. A CA
// certificate it can't parse is left out (the path then stops there). If
// the server certificate itself can't be parsed there is no chain, so that
// the next certificate isn't taken for the server's.
func parseChain(raws [][]byte) []*x509.Certificate {
	if len(raws) == 0 {
		return nil
	}
	leaf, err := x509.ParseCertificate(raws[0])
	if err != nil {
		return nil
	}
	out := []*x509.Certificate{leaf}
	for _, raw := range raws[1:] {
		if cert, err := x509.ParseCertificate(raw); err == nil {
			out = append(out, cert)
		}
	}
	return out
}
