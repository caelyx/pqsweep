// Package tlsfixture provides in-process TLS and TCP test servers for the
// probe and assessment tests. Every listener binds to 127.0.0.1 only. Only
// tests import it, so it is never linked into pqsweep.
package tlsfixture

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	zrsa "github.com/zmap/zcrypto/rsa"
	ztls "github.com/zmap/zcrypto/tls"
)

var (
	certOnce sync.Once
	certDER  []byte
	certKey  *ecdsa.PrivateKey
)

const CN = "fixture.test"

// Cert is the fixtures' self-signed server certificate. Its key is P-384,
// not P-256, so reasons in tests about key exchange don't carry the
// ECDSA P-256 server-key note.
func Cert(t testing.TB) tls.Certificate {
	t.Helper()
	certOnce.Do(func() {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			panic(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: CN},
			DNSNames:     []string{CN, "www.example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if err != nil {
			panic(err)
		}
		certDER, certKey = der, k
	})
	return tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: certKey}
}

// ChainCert is a server certificate (P-384 key) issued by an intermediate CA
// with an intCurve key, which is issued by a root with a rootCurve key. The
// server sends its certificate and the intermediate, not the root, as most
// servers do.
func ChainCert(t testing.TB, intCurve, rootCurve elliptic.Curve) tls.Certificate {
	t.Helper()
	mk := func(name string, curve elliptic.Curve, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
			BasicConstraintsValid: true,
			IsCA:                  isCA,
		}
		if isCA {
			tpl.KeyUsage = x509.KeyUsageCertSign
		} else {
			tpl.DNSNames = []string{CN}
			tpl.KeyUsage = x509.KeyUsageDigitalSignature
		}
		if parent == nil {
			parent, parentKey = tpl, k
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, k
	}
	root, rootKey := mk("fixture root", rootCurve, true, nil, nil)
	inter, interKey := mk("fixture intermediate", intCurve, true, root, rootKey)
	leaf, leafKey := mk(CN, elliptic.P384(), false, inter, interKey)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: leafKey}
}

// Listen opens a loopback TCP listener closed at test cleanup.
func Listen(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// ServeConns runs handle for every accepted connection.
func ServeConns(ln net.Listener, handle func(net.Conn)) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				handle(c)
			}()
		}
	}()
}

// GoServer is a crypto/tls server. After the handshake it keeps reading so
// that post-handshake alerts (TLS 1.3 mTLS) reach the client.
func GoServer(t testing.TB, cfg *tls.Config) string {
	t.Helper()
	if cfg.Certificates == nil && cfg.GetConfigForClient == nil {
		cfg.Certificates = []tls.Certificate{Cert(t)}
	}
	ln := Listen(t)
	ServeConns(ln, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if tc.Handshake() == nil {
			io.Copy(io.Discard, tc)
		}
	})
	return ln.Addr().String()
}

// ZServer is a zcrypto server, used for groups crypto/tls can't serve.
func ZServer(t testing.TB, groups ...ztls.CurveID) string {
	t.Helper()
	return ZServerWith(t, func(*ztls.Config) {}, groups...)
}

// ZServerWith is ZServer with a hook to adjust the config.
func ZServerWith(t testing.TB, adjust func(*ztls.Config), groups ...ztls.CurveID) string {
	t.Helper()
	fc := Cert(t)
	cfg := &ztls.Config{
		Certificates:             []ztls.Certificate{{Certificate: fc.Certificate, PrivateKey: fc.PrivateKey}},
		MinVersion:               ztls.VersionTLS13,
		MaxVersion:               ztls.VersionTLS13,
		CurvePreferences:         groups,
		ExplicitCurvePreferences: true,
	}
	adjust(cfg)
	ln := Listen(t)
	ServeConns(ln, func(c net.Conn) {
		zc := ztls.Server(c, cfg)
		if zc.Handshake() == nil {
			io.Copy(io.Discard, zc)
		}
	})
	return ln.Addr().String()
}

// SHA1OnlyServer is a zcrypto TLS 1.0-1.2 server whose certificate can only
// sign with SHA-1, as old TLS stacks do. crypto/tls no longer offers SHA-1
// signatures in TLS 1.2, so its TLS 1.2 handshake gets handshake_failure;
// zcrypto's client still offers them.
func SHA1OnlyServer(t testing.TB) string {
	t.Helper()
	fc := Cert(t)
	cfg := &ztls.Config{
		Certificates: []ztls.Certificate{{Certificate: fc.Certificate, PrivateKey: fc.PrivateKey,
			SupportedSignatureAlgorithms: []ztls.SignatureScheme{ztls.ECDSAWithSHA1}}},
		MinVersion: ztls.VersionTLS10,
		MaxVersion: ztls.VersionTLS12,
	}
	return zServe(t, cfg)
}

// SHA1OnlyTLS12Server is a zcrypto TLS 1.2-only server that serves cert's
// chain and signs only with SHA-1, so only pqsweep's zcrypto probe
// completes a handshake with it. cert's key must be ECDSA.
func SHA1OnlyTLS12Server(t testing.TB, cert tls.Certificate) string {
	t.Helper()
	return zServe(t, &ztls.Config{
		Certificates: []ztls.Certificate{{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey,
			SupportedSignatureAlgorithms: []ztls.SignatureScheme{ztls.ECDSAWithSHA1}}},
		MinVersion: ztls.VersionTLS12,
		MaxVersion: ztls.VersionTLS12,
	})
}

// DHEOnlyServer is a zcrypto TLS 1.2 server that accepts only finite-field
// DHE cipher suites (RSA certificate). No pqsweep probe offers one.
func DHEOnlyServer(t testing.TB) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: CN},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	// zcrypto's DHE key agreement signs with its own RSA key type.
	key := &zrsa.PrivateKey{PublicKey: zrsa.PublicKey{N: k.N, E: big.NewInt(int64(k.E))}, D: k.D, Primes: k.Primes}
	return zServe(t, &ztls.Config{
		Certificates: []ztls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   ztls.VersionTLS12,
		MaxVersion:   ztls.VersionTLS12,
		CipherSuites: []uint16{ztls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, ztls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA},
		ForceSuites:  true,
	})
}

// DHEClientConfig is a zcrypto client configuration that does offer DHE
// suites: the control that shows DHEOnlyServer completes handshakes.
func DHEClientConfig() *ztls.Config {
	return &ztls.Config{InsecureSkipVerify: true, MaxVersion: ztls.VersionTLS12, CipherSuites: ztls.DHECiphers, ForceSuites: true}
}

func zServe(t testing.TB, cfg *ztls.Config) string {
	t.Helper()
	ln := Listen(t)
	ServeConns(ln, func(c net.Conn) {
		zc := ztls.Server(c, cfg)
		if zc.Handshake() == nil {
			io.Copy(io.Discard, zc)
		}
	})
	return ln.Addr().String()
}

// RawServer runs handle on plain TCP connections.
func RawServer(t testing.TB, handle func(net.Conn)) string {
	t.Helper()
	ln := Listen(t)
	ServeConns(ln, handle)
	return ln.Addr().String()
}

// ClosedPort returns a loopback address with nothing listening.
func ClosedPort(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// SizeLimitProxy forwards to upstream but resets any connection whose first
// TLS record is longer than limit bytes, like a middlebox that chokes on a
// large post-quantum ClientHello.
func SizeLimitProxy(t testing.TB, upstream string, limit int) string {
	t.Helper()
	return RawServer(t, func(c net.Conn) {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		if int(binary.BigEndian.Uint16(hdr[3:5])) > limit {
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetLinger(0) // close with RST
			}
			return
		}
		up, err := net.Dial("tcp", upstream)
		if err != nil {
			return
		}
		defer up.Close()
		up.Write(hdr)
		go io.Copy(up, c)
		io.Copy(c, up)
	})
}

// Action is what a Front does with one connection.
type Action int

const (
	Forward Action = iota // pass it to the upstream server
	Reset                 // read the ClientHello, then close with a TCP RST
	Close                 // read the ClientHello, then close cleanly (FIN), with no TLS alert
	Hang                  // read and never answer
)

// Front accepts every connection, reads its first TLS record, and then does
// what decide says for the n-th connection (counted from 1), whose first
// record is size bytes long: like a load balancer, rate limiter or busy
// device that closes after accepting.
func Front(t testing.TB, upstream string, decide func(n, size int) Action) string {
	t.Helper()
	var mu sync.Mutex
	n := 0
	return RawServer(t, func(c net.Conn) {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		mu.Lock()
		n++
		act := decide(n, len(body))
		mu.Unlock()
		switch act {
		case Reset:
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetLinger(0)
			}
			return
		case Close:
			return
		case Hang:
			io.Copy(io.Discard, c)
			return
		}
		up, err := net.Dial("tcp", upstream)
		if err != nil {
			return
		}
		defer up.Close()
		up.Write(append(hdr, body...))
		go io.Copy(up, c)
		io.Copy(c, up)
	})
}

// DelayProxy forwards to upstream, delaying each chunk in each direction by
// delay, to simulate network latency for benchmarks.
func DelayProxy(t testing.TB, upstream string, delay time.Duration) string {
	t.Helper()
	return RawServer(t, func(c net.Conn) {
		c.SetDeadline(time.Time{})
		up, err := net.Dial("tcp", upstream)
		if err != nil {
			return
		}
		defer up.Close()
		pipe := func(dst, src net.Conn) {
			buf := make([]byte, 32*1024)
			for {
				n, err := src.Read(buf)
				if n > 0 {
					time.Sleep(delay)
					if _, werr := dst.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}
		go func() { pipe(up, c); up.Close() }()
		pipe(c, up)
	})
}
