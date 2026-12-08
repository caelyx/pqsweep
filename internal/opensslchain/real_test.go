package opensslchain

// Integration tests against the real openssl: every distinct binary among
// DefaultCandidates, so a macOS runner exercises both Homebrew's OpenSSL
// and the system's LibreSSL. Servers are in-process, on loopback.
//
// With no openssl installed they skip, unless PQSWEEP_REQUIRE_OPENSSL is
// set (CI sets it, so they can't silently stop running there).
// PQSWEEP_REQUIRE_LIBRESSL additionally fails them unless one of the
// binaries is LibreSSL (CI sets it on macOS).

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
	fx "github.com/caelyx/pqsweep/internal/testutil/tlsfixture"
)

// installed returns every distinct openssl among DefaultCandidates.
func installed(t *testing.T) []Tool {
	t.Helper()
	var tools []Tool
	seen := map[string]bool{}
	for _, c := range DefaultCandidates {
		tool, err := Find(context.Background(), []string{c})
		if err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(tool.Path)
		if err != nil {
			real = tool.Path
		}
		if !seen[real] {
			seen[real] = true
			tools = append(tools, tool)
		}
	}
	libre := false
	for _, tool := range tools {
		libre = libre || strings.HasPrefix(tool.Version, "LibreSSL")
	}
	switch {
	case len(tools) == 0 && os.Getenv("PQSWEEP_REQUIRE_OPENSSL") != "":
		t.Fatalf("no openssl found among %q, and PQSWEEP_REQUIRE_OPENSSL is set", DefaultCandidates)
	case len(tools) == 0:
		t.Skipf("no openssl installed (looked for %q)", DefaultCandidates)
	case !libre && os.Getenv("PQSWEEP_REQUIRE_LIBRESSL") != "":
		t.Fatalf("PQSWEEP_REQUIRE_LIBRESSL is set, but none of %+v is LibreSSL", tools)
	}
	return tools
}

// eachTool runs f as a subtest for every installed openssl.
func eachTool(t *testing.T, f func(t *testing.T, tool Tool)) {
	for _, tool := range installed(t) {
		t.Run(tool.Version+" at "+tool.Path, func(t *testing.T) { f(t, tool) })
	}
}

func endpoint(t *testing.T, addr string) model.Endpoint {
	t.Helper()
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return model.Endpoint{IP: ap.Addr(), Port: ap.Port()}
}

func ownProbe(ep model.Endpoint) model.Result {
	return probe.New(probe.Options{ConnectTimeout: 2 * time.Second, HandshakeTimeout: 3 * time.Second, Quick: true}).
		Probe(context.Background(), ep)
}

func realChecker(tool Tool) *Checker {
	return New(Options{Tool: tool, ConnectTimeout: 2 * time.Second, HandshakeTimeout: 3 * time.Second})
}

// The real openssl is served the same chain as pqsweep, and reads it the
// same way, for each shape of chain the P-256 check distinguishes.
func TestRealOpenSSLAgreesWithPQSweep(t *testing.T) {
	eachTool(t, func(t *testing.T, tool Tool) {
		for name, cert := range map[string]tls.Certificate{
			"P-256 issuing CA":        fx.ChainCert(t, elliptic.P256(), elliptic.P384()),
			"P-256 root, not served":  fx.ChainCert(t, elliptic.P384(), elliptic.P256()),
			"P-384 throughout":        fx.ChainCert(t, elliptic.P384(), elliptic.P384()),
			"self-signed certificate": fx.Cert(t),
		} {
			t.Run(name, func(t *testing.T) {
				ep := endpoint(t, fx.GoServer(t, &tls.Config{Certificates: []tls.Certificate{cert}}))
				own := ownProbe(ep)
				if own.Status != model.StatusOK {
					t.Fatalf("pqsweep's own probe: %s", own.Status)
				}
				r := realChecker(tool).Check(context.Background(), ep, own)
				oc := r.OpenSSLChain
				if oc.Result != model.OpenSSLAgrees {
					t.Fatalf("result %s (%s); want agrees", oc.Result, deref(oc.Error))
				}
				if len(oc.Certs) != len(cert.Certificate) {
					t.Errorf("%d certificates; want the %d served", len(oc.Certs), len(cert.Certificate))
				}
				for i, der := range cert.Certificate {
					if c := parsed(t, tls.Certificate{Certificate: [][]byte{der}})[0]; i < len(oc.Certs) && oc.Certs[i].SHA256 != fingerprint(c) {
						t.Errorf("certificate %d isn't the one served in that place", i)
					}
				}
				if r.Probes != own.Probes+1 {
					t.Errorf("probes %d; want %d", r.Probes, own.Probes+1)
				}
			})
		}
	})
}

// SNI is sent exactly when pqsweep sent it, with the same name; never for
// an address target.
func TestRealOpenSSLSendsSNIOnlyWhenPQSweepDid(t *testing.T) {
	eachTool(t, func(t *testing.T, tool Tool) {
		var mu sync.Mutex
		var names []string
		cert := fx.Cert(t)
		ep := endpoint(t, fx.GoServer(t, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			names = append(names, h.ServerName)
			mu.Unlock()
			return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
		}}))
		own := model.Result{Status: model.StatusOK}
		for _, sni := range []string{"", "www.example.com"} {
			mu.Lock()
			names = nil
			mu.Unlock()
			e := ep
			e.SNI = sni
			r := realChecker(tool).Check(context.Background(), e, own)
			if r.OpenSSLChain.Result == model.OpenSSLFailed {
				t.Fatalf("SNI %q: %s", sni, deref(r.OpenSSLChain.Error))
			}
			mu.Lock()
			got := names
			mu.Unlock()
			if len(got) != 1 || got[0] != sni {
				t.Errorf("pqsweep's SNI %q: the server saw %q", sni, got)
			}
		}
	})
}

// An IPv6 address reaches openssl in a form both OpenSSL and LibreSSL
// accept.
func TestRealOpenSSLConnectsOverIPv6(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback on this machine: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	cert := fx.ChainCert(t, elliptic.P256(), elliptic.P384())
	fx.ServeConns(ln, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		if tc.Handshake() == nil {
			tc.Read(make([]byte, 1))
		}
	})
	ep := endpoint(t, ln.Addr().String())
	eachTool(t, func(t *testing.T, tool Tool) {
		own := ownProbe(ep)
		if own.Status != model.StatusOK {
			t.Fatalf("pqsweep's own probe: %s", own.Status)
		}
		if r := realChecker(tool).Check(context.Background(), ep, own); r.OpenSSLChain.Result != model.OpenSSLAgrees {
			t.Errorf("result %s (%s)", r.OpenSSLChain.Result, deref(r.OpenSSLChain.Error))
		}
	})
}

// A server with two certificates may give openssl another one than it
// gave pqsweep. That is reported, not treated as an error.
func TestRealOpenSSLGivenAnotherCertificate(t *testing.T) {
	eachTool(t, func(t *testing.T, tool Tool) {
		first, later := fx.ChainCert(t, elliptic.P256(), elliptic.P384()), fx.ChainCert(t, elliptic.P384(), elliptic.P384())
		var n atomic.Int32
		ep := endpoint(t, fx.GoServer(t, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if n.Add(1) == 1 {
				return &first, nil
			}
			return &later, nil
		}}))
		// pqsweep's record of the first handshake.
		own := ownRecord(parsed(t, first))
		r := realChecker(tool).Check(context.Background(), ep, own)
		oc := r.OpenSSLChain
		if oc.Result != model.OpenSSLDifferentCert || *oc.ServerCert != model.ServerCertDifferent ||
			*oc.P256CA != (model.FindingPair{PQSweep: model.CAKeyIssuing, OpenSSL: model.CAKeyNone}) {
			t.Errorf("got %+v (%s)", oc, deref(oc.Error))
		}
	})
}

// Control characters in a served certificate's names reach the record
// only as visible escapes, whatever openssl prints for them.
func TestRealOpenSSLHostileNames(t *testing.T) {
	eachTool(t, func(t *testing.T, tool Tool) {
		key, crt := selfSigned(t, "evil\x1b]0;owned\x07\u202e\n-----BEGIN CERTIFICATE-----")
		ep := endpoint(t, fx.GoServer(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{crt.Raw}, PrivateKey: key}}}))
		r := realChecker(tool).Check(context.Background(), ep, ownRecord(parsed(t, tls.Certificate{Certificate: [][]byte{crt.Raw}})))
		if r.OpenSSLChain.Result != model.OpenSSLAgrees || len(r.OpenSSLChain.Certs) != 1 {
			t.Fatalf("result %s (%s), %d certificates", r.OpenSSLChain.Result, deref(r.OpenSSLChain.Error), len(r.OpenSSLChain.Certs))
		}
		s := r.Sanitised().OpenSSLChain.Certs[0].Subject
		if strings.ContainsAny(s, "\x1b\x07\u202e\n") || !strings.Contains(s, `owned\x07\u{202E}\x0a`) {
			t.Errorf("subject %q isn't safe to print", s)
		}
	})
}

// A port that refuses TLS: openssl fails, and the cross-check says so.
func TestRealOpenSSLHandshakeRefused(t *testing.T) {
	eachTool(t, func(t *testing.T, tool Tool) {
		ln := fx.Listen(t)
		fx.ServeConns(ln, func(c net.Conn) { c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n")) })
		ep := endpoint(t, ln.Addr().String())
		start := time.Now()
		r := realChecker(tool).Check(context.Background(), ep, model.Result{Status: model.StatusOK})
		if oc := r.OpenSSLChain; oc.Result != model.OpenSSLFailed || !strings.HasPrefix(deref(oc.Error), "openssl exited with status ") {
			t.Errorf("got %s, %q (after %v)", oc.Result, deref(oc.Error), time.Since(start))
		}
	})
}

// Nothing listening: openssl fails within the deadline.
func TestRealOpenSSLNothingListening(t *testing.T) {
	eachTool(t, func(t *testing.T, tool Tool) {
		ln := fx.Listen(t)
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		ep := model.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Port: uint16(port)}
		r := realChecker(tool).Check(context.Background(), ep, model.Result{Status: model.StatusOK})
		if oc := r.OpenSSLChain; oc.Result != model.OpenSSLFailed {
			t.Errorf("port %s: got %s", strconv.Itoa(port), oc.Result)
		}
	})
}

// A server that requires a client certificate refuses openssl's
// handshake, so openssl exits with an error; but it has been sent the
// chain by then, and the chain is what is cross-checked.
func TestRealOpenSSLClientCertificateRequired(t *testing.T) {
	eachTool(t, func(t *testing.T, tool Tool) {
		for name, v := range map[string]uint16{"TLS 1.3": tls.VersionTLS13, "TLS 1.2": tls.VersionTLS12} {
			t.Run(name, func(t *testing.T) {
				cert := fx.ChainCert(t, elliptic.P256(), elliptic.P384())
				ep := endpoint(t, fx.GoServer(t, &tls.Config{Certificates: []tls.Certificate{cert},
					ClientAuth: tls.RequireAnyClientCert, MinVersion: v, MaxVersion: v}))
				r := realChecker(tool).Check(context.Background(), ep, ownRecord(parsed(t, cert)))
				if oc := r.OpenSSLChain; oc.Result != model.OpenSSLAgrees || len(oc.Certs) != 2 {
					t.Errorf("result %s (%s), %d certificates; want agrees on the 2 served", oc.Result, deref(oc.Error), len(oc.Certs))
				}
			})
		}
	})
}

// A server can send application data as soon as the handshake is done,
// and s_client prints it after its handshake report. Certificates in it
// weren't served in the handshake, so they aren't part of openssl's chain,
// even in data that imitates the chain section. (With TLS 1.3 the data
// can only follow the client's Finished, so whether openssl reads it
// before it stops is a race; TestOnlyTheChainSectionIsRead doesn't
// depend on it.)
func TestRealOpenSSLIgnoresCertificatesSentAfterTheHandshake(t *testing.T) {
	eachTool(t, func(t *testing.T, tool Tool) {
		full := fx.ChainCert(t, elliptic.P256(), elliptic.P384()) // a P-256 issuing CA
		leafOnly := tls.Certificate{Certificate: full.Certificate[:1], PrivateKey: full.PrivateKey}
		issuer := parsed(t, tls.Certificate{Certificate: full.Certificate[1:2]})[0]
		_, decoy := selfSigned(t, "decoy, not served")
		for name, v := range map[string]uint16{"TLS 1.3": tls.VersionTLS13, "TLS 1.2": tls.VersionTLS12} {
			t.Run(name, func(t *testing.T) {
				ln := fx.Listen(t)
				fx.ServeConns(ln, func(c net.Conn) {
					hc := &holdingConn{Conn: c}
					tc := tls.Server(hc, &tls.Config{Certificates: []tls.Certificate{leafOnly}, MinVersion: v, MaxVersion: v})
					if tc.Handshake() == nil {
						tc.Write([]byte("\nCertificate chain\n" + pemOf(issuer) + pemOf(decoy) + "---\n"))
						hc.flush()
						tc.Read(make([]byte, 1))
					}
				})
				ep := endpoint(t, ln.Addr().String())
				r := realChecker(tool).Check(context.Background(), ep, ownRecord(parsed(t, leafOnly)))
				oc := r.OpenSSLChain
				if oc.Result != model.OpenSSLAgrees || len(oc.Certs) != 1 {
					t.Errorf("result %s (%s), %d certificates; want agrees on the 1 served in the handshake", oc.Result, deref(oc.Error), len(oc.Certs))
				}
			})
		}
	})
}

// A name with a line break and "---" in it can't end the chain section
// early: openssl escapes the line break.
func TestRealOpenSSLNameCantEndTheChain(t *testing.T) {
	eachTool(t, func(t *testing.T, tool Tool) {
		chain := parsed(t, fx.ChainCert(t, elliptic.P256(), elliptic.P384()))
		key, leaf := selfSigned(t, "evil\n---\n")
		cert := tls.Certificate{Certificate: [][]byte{leaf.Raw, chain[1].Raw}, PrivateKey: key}
		ep := endpoint(t, fx.GoServer(t, &tls.Config{Certificates: []tls.Certificate{cert}}))
		r := realChecker(tool).Check(context.Background(), ep, ownRecord(parsed(t, cert)))
		if oc := r.OpenSSLChain; oc.Result != model.OpenSSLAgrees || len(oc.Certs) != 2 {
			t.Errorf("result %s (%s), %d certificates; want agrees on the 2 served", oc.Result, deref(oc.Error), len(oc.Certs))
		}
	})
}

// holdingConn holds back what is written until the next read, or flush:
// the server's last handshake message then reaches openssl in the same
// segment as the application data after it, so openssl reads that data
// before it notices that its standard input is empty and stops.
type holdingConn struct {
	net.Conn
	held []byte
}

func (h *holdingConn) Write(p []byte) (int, error) { h.held = append(h.held, p...); return len(p), nil }

func (h *holdingConn) Read(p []byte) (int, error) {
	if err := h.flush(); err != nil {
		return 0, err
	}
	return h.Conn.Read(p)
}

func (h *holdingConn) flush() error {
	_, err := h.Conn.Write(h.held)
	h.held = nil
	return err
}
