package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"syscall"
	"time"
)

// TLS alert codes the probe logic interprets (RFC 8446 §6).
const (
	alertHandshakeFailure     uint8 = 40
	alertProtocolVersion      uint8 = 70
	alertInsufficientSecurity uint8 = 71
	alertCertificateRequired  uint8 = 116
)

// failKind classifies why an attempt didn't complete.
type failKind int

const (
	failNone    failKind = iota
	failAlert            // the server sent a TLS alert (outcome.alert holds the code)
	failNotTLS           // the server replied with something that isn't TLS
	failTimeout          // no reply within the deadline
	failClosed           // EOF or connection reset before the handshake finished
	failOther
	failAbandoned // the handshake overran the deadline and was left running (see zcryptoEngine)
	failSkipped   // not attempted, and no connection opened (outcome.err says why)
)

func (f failKind) String() string {
	return [...]string{"none", "alert", "not TLS", "timeout", "closed", "other", "abandoned", "skipped"}[f]
}

// attempt is one handshake's parameters.
type attempt struct {
	minVersion, maxVersion uint16
	groups                 []tls.CurveID // nil means the engine's default
	suites                 []uint16      // TLS ≤ 1.2 cipher suites; nil means the default
	serverName             string        // SNI; empty sends none
	// mtlsRead, when positive, makes the engine wait this long after a
	// completed TLS 1.3 handshake in which the server requested a client
	// certificate, to catch a refusal alert. No application
	// data is sent.
	mtlsRead time.Duration
}

// outcome is what one attempt observed.
type outcome struct {
	ok            bool
	version       uint16      // negotiated version; set even on failure if a ServerHello arrived
	group         tls.CurveID // negotiated key-exchange group
	fail          failKind
	alert         uint8 // with failAlert
	err           error
	certRequested bool  // the server sent a CertificateRequest
	postAlertSeen bool  // an alert arrived during the mtlsRead window
	postAlert     uint8 // that alert's code, for tests and diagnostics
	certs         []*x509.Certificate
}

// accepted reports whether the server accepted the attempt's version and
// parameters: either the handshake completed, or the server went on to
// request a client certificate, which it only does after a ServerHello.
func (o outcome) accepted() bool { return o.ok || (o.certRequested && o.version != 0) }

// engine performs one handshake on an established connection. The caller
// owns the connection and its deadline.
type engine interface {
	handshake(ctx context.Context, conn net.Conn, a attempt) outcome
}

// decliner is an engine that may decline an attempt before a connection
// is opened for it. decline returns why, or nil to go ahead.
type decliner interface {
	decline() error
}

func engineFor(e Engine) engine {
	if e == EngineZcrypto {
		return zcryptoEngine{inner: zcryptoHandshake{}, abandoned: &zcryptoAbandoned}
	}
	return stdEngine{}
}

// stdEngine uses Go crypto/tls.
type stdEngine struct{}

func (stdEngine) handshake(ctx context.Context, conn net.Conn, a attempt) outcome {
	var o outcome
	cfg := &tls.Config{
		InsecureSkipVerify: true, // an inventory, not trust validation
		MinVersion:         a.minVersion,
		MaxVersion:         a.maxVersion,
		CurvePreferences:   a.groups,
		CipherSuites:       a.suites,
		ServerName:         a.serverName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			o.certRequested = true
			return &tls.Certificate{}, nil // send none
		},
	}
	c := tls.Client(conn, cfg)
	err := c.HandshakeContext(ctx)
	st := c.ConnectionState()
	o.version, o.group, o.certs = st.Version, st.CurveID, st.PeerCertificates
	if err != nil {
		o.err = err
		o.fail, o.alert = classify(err, stdRemoteAlert, isStdRecordHeaderError)
		return o
	}
	o.ok = true
	if o.certRequested && st.Version == tls.VersionTLS13 && a.mtlsRead > 0 {
		conn.SetReadDeadline(time.Now().Add(a.mtlsRead))
		_, rerr := c.Read(make([]byte, 1))
		o.postAlert, o.postAlertSeen = stdRemoteAlert(rerr)
	}
	return o
}

func isStdRecordHeaderError(err error) bool {
	var rhe tls.RecordHeaderError
	return errors.As(err, &rhe)
}

// classify maps a handshake error to a failKind, using engine-specific
// helpers for alerts and record-header errors.
func classify(err error, alertOf func(error) (uint8, bool), isRecordHeader func(error) bool) (failKind, uint8) {
	if code, ok := alertOf(err); ok {
		return failAlert, code
	}
	if isRecordHeader(err) {
		return failNotTLS, 0
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return failTimeout, 0
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return failClosed, 0
	}
	return failOther, 0
}
