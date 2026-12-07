// Command demo starts slow TLS servers on 127.0.0.1 for trying pqsweep's
// live progress view without touching any other host. See README.md.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// kinds are the server configurations, one of each per round, with the
// verdict pqsweep gives them.
var kinds = []*tls.Config{
	{}, // GOOD: PQ preferred
	{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519}},                // RECONFIGURE: PQ available
	{MaxVersion: tls.VersionTLS12},                                                      // UPGRADE: TLS 1.2 only
	{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, // GOOD: PQ only
	{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},                        // UPGRADE: TLS 1.3 without PQ
}

func main() {
	delay := flag.Duration("delay", 300*time.Millisecond, "pause before each handshake, to slow the scan down")
	n := flag.Int("n", 12, "rounds: each starts one server of each kind and lists one closed port")
	flag.Parse()
	addrs, stop, err := start(*n, *delay)
	if err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}
	defer stop()
	for _, a := range addrs {
		fmt.Println(a)
	}
	fmt.Fprintf(os.Stderr, "demo: %d TLS servers and %d closed ports on 127.0.0.1; press Ctrl-C to stop\n", *n*len(kinds), *n)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}

// start opens n rounds of servers on 127.0.0.1 and returns their addresses
// (including one closed port per round) and a function that stops them.
func start(n int, delay time.Duration) ([]string, func(), error) {
	cert, err := selfSigned()
	if err != nil {
		return nil, nil, err
	}
	var addrs []string
	var listeners, reserved []net.Listener
	stop := func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}
	// A closed port is one that was listened on and closed again. Each is
	// held until every server has its port, so that no server is handed a
	// port already listed as closed.
	release := func() {
		for _, ln := range reserved {
			ln.Close()
		}
	}
	defer release()
	for range n {
		for _, k := range kinds {
			cfg := k.Clone()
			cfg.Certificates = []tls.Certificate{cert}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				stop()
				return nil, nil, err
			}
			listeners = append(listeners, ln)
			addrs = append(addrs, ln.Addr().String())
			go serve(ln, cfg, delay)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			stop()
			return nil, nil, err
		}
		reserved = append(reserved, ln)
		addrs = append(addrs, ln.Addr().String())
	}
	return addrs, stop, nil
}

func serve(ln net.Listener, cfg *tls.Config, delay time.Duration) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			time.Sleep(delay)
			tc := tls.Server(c, cfg)
			if tc.Handshake() == nil {
				tc.Read(make([]byte, 1)) // wait for the client to close
			}
		}()
	}
}

func selfSigned() (tls.Certificate, error) {
	// P-384, not P-256: a P-256 key would add pqsweep's server-key note
	// to every row, and the demo is about key exchange.
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "demo.test"},
		DNSNames:     []string{"demo.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
