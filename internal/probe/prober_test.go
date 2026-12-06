package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ztls "github.com/zmap/zcrypto/tls"

	"github.com/caelyx/pqsweep/internal/model"
)

const (
	yes = model.Yes
	no  = model.No
	nt  = model.NotTested
	inc = model.Inconclusive
)

func testOptions() Options {
	return Options{ConnectTimeout: time.Second, HandshakeTimeout: 2 * time.Second, MTLSRead: 250 * time.Millisecond}
}

func endpoint(t testing.TB, addr, sni string) model.Endpoint {
	t.Helper()
	ap := netip.MustParseAddrPort(addr)
	return model.Endpoint{IP: ap.Addr(), Port: ap.Port(), SNI: sni}
}

func probeWith(t *testing.T, o Options, addr string) model.Result {
	t.Helper()
	return New(o).Probe(context.Background(), endpoint(t, addr, ""))
}

func probeAddr(t *testing.T, addr string) model.Result {
	t.Helper()
	return probeWith(t, testOptions(), addr)
}

// pqGroups builds the expected pq.groups map: every PQ group is "no"
// unless listed in set.
func pqGroups(set map[string]model.TriState) map[string]model.TriState {
	m := map[string]model.TriState{}
	for _, g := range PQGroups() {
		m[g.Name] = no
	}
	maps.Copy(m, set)
	return m
}

func versions(v13, v12, v11, v10 model.TriState) map[string]model.TriState {
	return map[string]model.TriState{"1.3": v13, "1.2": v12, "1.1": v11, "1.0": v10, "ssl3": nt}
}

func str(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func checkStatus(t *testing.T, r model.Result, want model.Status) {
	t.Helper()
	if r.Status != want {
		t.Fatalf("status = %q (error %q), want %q", r.Status, str(r.Error), want)
	}
}

func checkMap[V comparable](t *testing.T, what string, got, want map[string]V) {
	t.Helper()
	if !maps.Equal(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

func checkTri(t *testing.T, what string, got, want model.TriState) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

func TestProbeDefaultGoServerPrefersPQ(t *testing.T) {
	addr := goServer(t, &tls.Config{})
	r := probeAddr(t, addr)

	checkStatus(t, r, model.StatusOK)
	if r.Error != nil {
		t.Errorf("error = %q, want nil", *r.Error)
	}
	ap := netip.MustParseAddrPort(addr)
	if r.IP != ap.Addr().String() || r.Port != int(ap.Port()) || r.SNI != nil {
		t.Errorf("ip/port/sni = %s/%d/%v", r.IP, r.Port, r.SNI)
	}
	if str(r.PQ.DefaultGroup) != "X25519MLKEM768" {
		t.Errorf("default_group = %s, want X25519MLKEM768", str(r.PQ.DefaultGroup))
	}
	// Go servers enable the three hybrids by default, but not MLKEM1024.
	checkMap(t, "groups", r.PQ.Groups, pqGroups(map[string]model.TriState{
		"X25519MLKEM768": yes, "SecP256r1MLKEM768": yes, "SecP384r1MLKEM1024": yes,
	}))
	checkMap(t, "pq.confirmed_by", r.PQ.ConfirmedBy, map[string]string{
		"X25519MLKEM768": "crypto/tls", "SecP256r1MLKEM768": "crypto/tls", "SecP384r1MLKEM1024": "crypto/tls",
	})
	checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, yes)
	checkMap(t, "versions", r.TLS.Versions, versions(yes, yes, no, no))
	checkMap(t, "tls.confirmed_by", r.TLS.ConfirmedBy, map[string]string{"1.3": "crypto/tls", "1.2": "crypto/tls"})
	if str(r.TLS.MaxVersion) != "1.3" {
		t.Errorf("max_version = %s", str(r.TLS.MaxVersion))
	}
	checkTri(t, "intolerance", r.Flags.LargeClientHelloIntolerance, no)
	checkTri(t, "mtls_required", r.Flags.MTLSRequired, no)
	checkTri(t, "legacy_tls", r.Flags.LegacyTLS, no)

	// P1, five more PQ groups, V1.2, V1.1, V1.0; C is skipped because TLS 1.2
	// already proves classical key exchange is accepted.
	if r.Probes != 9 {
		t.Errorf("probes = %d, want 9", r.Probes)
	}
	c := r.Cert
	if c == nil {
		t.Fatal("cert = nil")
	}
	if c.SubjectCN != fixtureCN || strings.Join(c.SANs, ",") != "fixture.test,www.example.com" ||
		!c.NotAfter.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) ||
		c.PublicKeyAlg != "ECDSA-P256" || c.SignatureAlg != "ECDSA-SHA256" {
		t.Errorf("cert = %+v", *c)
	}
	if r.ScannedAt.IsZero() || r.DurationMS < 0 {
		t.Errorf("scanned_at/duration = %v/%d", r.ScannedAt, r.DurationMS)
	}
}

func TestProbePQOnlyServer(t *testing.T) {
	r := probeAddr(t, goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}))
	checkStatus(t, r, model.StatusOK)
	checkMap(t, "groups", r.PQ.Groups, pqGroups(map[string]model.TriState{"X25519MLKEM768": yes}))
	checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, no)
	checkMap(t, "versions", r.TLS.Versions, versions(yes, no, no, no))
	if r.Probes != 10 { // P1, 5 groups, 3 versions, C
		t.Errorf("probes = %d, want 10", r.Probes)
	}
}

// A server accepting only pure ML-KEM rejects the browser-like offer;
// probing must continue and find it.
func TestProbePureMLKEMOnlyServerContinuesAfterP1Alert(t *testing.T) {
	r := probeAddr(t, goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.MLKEM1024}}))
	checkStatus(t, r, model.StatusOK)
	if r.PQ.DefaultGroup != nil {
		t.Errorf("default_group = %s, want nil (browser-like offer rejected)", *r.PQ.DefaultGroup)
	}
	checkMap(t, "groups", r.PQ.Groups, pqGroups(map[string]model.TriState{"MLKEM1024": yes}))
	checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, no)
	checkMap(t, "versions", r.TLS.Versions, versions(yes, no, no, no))
	checkTri(t, "intolerance", r.Flags.LargeClientHelloIntolerance, no)
	if r.Cert == nil {
		t.Error("cert = nil; the MLKEM1024 handshake should supply it")
	}
}

func TestProbeZcryptoGroupsOnZcryptoServers(t *testing.T) {
	for _, c := range []struct {
		name string
		id   ztls.CurveID
	}{{"MLKEM512", ztls.MLKEM512}, {"MLKEM768", ztls.MLKEM768}} {
		t.Run(c.name, func(t *testing.T) {
			r := probeAddr(t, zServer(t, c.id))
			checkStatus(t, r, model.StatusOK)
			checkMap(t, "groups", r.PQ.Groups, pqGroups(map[string]model.TriState{c.name: yes}))
			checkMap(t, "pq.confirmed_by", r.PQ.ConfirmedBy, map[string]string{c.name: "zcrypto"})
			checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, no)
		})
	}
}

func TestProbeClassicalOnlyTLS13(t *testing.T) {
	r := probeAddr(t, goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}))
	checkStatus(t, r, model.StatusOK)
	if str(r.PQ.DefaultGroup) != "X25519" {
		t.Errorf("default_group = %s, want X25519", str(r.PQ.DefaultGroup))
	}
	checkMap(t, "groups", r.PQ.Groups, pqGroups(nil))
	checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, yes)
	checkMap(t, "versions", r.TLS.Versions, versions(yes, no, no, no))
}

func TestProbePQAvailableButNotPreferred(t *testing.T) {
	// Supports a hybrid the browser-like offer doesn't include.
	r := probeAddr(t, goServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519}}))
	checkStatus(t, r, model.StatusOK)
	if str(r.PQ.DefaultGroup) != "X25519" {
		t.Errorf("default_group = %s, want X25519", str(r.PQ.DefaultGroup))
	}
	checkMap(t, "groups", r.PQ.Groups, pqGroups(map[string]model.TriState{"SecP256r1MLKEM768": yes}))
}

// A server that supports X25519MLKEM768 but prefers classical when both are
// offered (built with GetConfigForClient).
func TestProbeServerPreferringClassical(t *testing.T) {
	cert := fixtureCert(t)
	addr := goServer(t, &tls.Config{GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
		for _, g := range chi.SupportedCurves {
			if g == tls.X25519 || g == tls.CurveP256 {
				cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
				break
			}
		}
		return cfg, nil
	}})
	r := probeAddr(t, addr)
	checkStatus(t, r, model.StatusOK)
	if str(r.PQ.DefaultGroup) != "X25519" {
		t.Errorf("default_group = %s, want X25519", str(r.PQ.DefaultGroup))
	}
	checkMap(t, "groups", r.PQ.Groups, pqGroups(map[string]model.TriState{"X25519MLKEM768": yes}))
}

func TestProbeTLS12OnlyServer(t *testing.T) {
	r := probeAddr(t, goServer(t, &tls.Config{MaxVersion: tls.VersionTLS12}))
	checkStatus(t, r, model.StatusOK)
	checkMap(t, "versions", r.TLS.Versions, versions(no, yes, no, no))
	if str(r.TLS.MaxVersion) != "1.2" {
		t.Errorf("max_version = %s, want 1.2", str(r.TLS.MaxVersion))
	}
	// TLS 1.2 can't do PQ key exchange, so the groups are "no" without probing.
	checkMap(t, "groups", r.PQ.Groups, pqGroups(nil))
	checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, yes)
	if r.Probes != 3 { // P1, V1.1, V1.0
		t.Errorf("probes = %d, want 3", r.Probes)
	}
}

func TestProbeLegacyVersionsAndQuickMode(t *testing.T) {
	addr := goServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: allCipherSuites()})

	r := probeAddr(t, addr)
	checkStatus(t, r, model.StatusOK)
	checkMap(t, "versions", r.TLS.Versions, versions(no, yes, yes, yes))
	checkTri(t, "legacy_tls", r.Flags.LegacyTLS, yes)

	o := testOptions()
	o.Quick = true
	r = probeWith(t, o, addr)
	checkStatus(t, r, model.StatusOK)
	checkMap(t, "quick versions", r.TLS.Versions, versions(no, yes, nt, nt))
	checkTri(t, "quick legacy_tls", r.Flags.LegacyTLS, nt)
	if r.Probes != 1 { // P1 chose TLS 1.2: nothing else can change the verdict
		t.Errorf("quick probes = %d, want 1", r.Probes)
	}
}

func TestProbeMutualTLS(t *testing.T) {
	cases := []struct {
		name string
		cfg  *tls.Config
		max  string
		want model.TriState
	}{
		{"TLS 1.3 required", &tls.Config{ClientAuth: tls.RequireAnyClientCert}, "1.3", yes},
		{"TLS 1.2 required", &tls.Config{ClientAuth: tls.RequireAnyClientCert, MaxVersion: tls.VersionTLS12}, "1.2", yes},
		{"TLS 1.3 optional", &tls.Config{ClientAuth: tls.RequestClientCert}, "1.3", no},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := probeAddr(t, goServer(t, c.cfg))
			checkStatus(t, r, model.StatusOK)
			checkTri(t, "mtls_required", r.Flags.MTLSRequired, c.want)
			if str(r.TLS.MaxVersion) != c.max {
				t.Errorf("max_version = %s, want %s", str(r.TLS.MaxVersion), c.max)
			}
		})
	}
}

func TestProbeUnreachableAndNonTLSEndpoints(t *testing.T) {
	short := testOptions()
	short.HandshakeTimeout = 200 * time.Millisecond

	cases := []struct {
		name   string
		addr   string
		status model.Status
		probes int
	}{
		{"closed port", closedPort(t), model.StatusClosed, 0},
		{"non-TLS", rawServer(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n")) }), model.StatusNoTLS, 1},
		// A silent listener: P1 times out, then P1b, then probing stops.
		{"silent", rawServer(t, func(c net.Conn) { io.Copy(io.Discard, c) }), model.StatusTimeout, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := probeWith(t, short, c.addr)
			checkStatus(t, r, c.status)
			if r.Error == nil || r.Probes != c.probes {
				t.Errorf("error = %v, probes = %d; want an error and %d probes", r.Error, r.Probes, c.probes)
			}
			checkMap(t, "groups", r.PQ.Groups, map[string]model.TriState{
				"X25519MLKEM768": nt, "SecP256r1MLKEM768": nt, "SecP384r1MLKEM1024": nt,
				"MLKEM512": nt, "MLKEM768": nt, "MLKEM1024": nt,
			})
			checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, nt)
			if r.Cert != nil {
				t.Error("cert should be nil")
			}
		})
	}
}

func TestProbeLargeClientHelloIntolerance(t *testing.T) {
	r := probeAddr(t, sizeLimitProxy(t, goServer(t, &tls.Config{}), 1024))
	checkStatus(t, r, model.StatusOK)
	checkTri(t, "intolerance", r.Flags.LargeClientHelloIntolerance, yes)
	if r.PQ.DefaultGroup != nil {
		t.Errorf("default_group = %s, want nil: the browser-like offer never completed", *r.PQ.DefaultGroup)
	}
	if v := r.TLS.Versions["1.3"]; v != yes {
		t.Errorf("TLS 1.3 = %q, want yes (from the classical fallback)", v)
	}
	// The hybrid probes are dropped by the same middlebox: not a "no".
	checkTri(t, "X25519MLKEM768", r.PQ.Groups["X25519MLKEM768"], inc)
	checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, yes)
}

func TestProbeEveryHandshakeRefused(t *testing.T) {
	addr := goServer(t, &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return nil, errors.New("refused")
	}})
	r := probeAddr(t, addr)
	checkStatus(t, r, model.StatusHandshakeFailed)
	if r.Error == nil || !strings.Contains(*r.Error, "alert") {
		t.Errorf("error = %v, want the last alert", r.Error)
	}
}

func TestProbeSendsSNIOnlyWhenGiven(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	cert := fixtureCert(t)
	addr := goServer(t, &tls.Config{GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		seen[chi.ServerName]++
		mu.Unlock()
		return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
	}})

	r := New(testOptions()).Probe(context.Background(), endpoint(t, addr, "www.example.com"))
	checkStatus(t, r, model.StatusOK)
	if str(r.SNI) != "www.example.com" {
		t.Errorf("sni = %s", str(r.SNI))
	}
	mu.Lock()
	if seen[""] != 0 || seen["www.example.com"] != r.Probes {
		t.Errorf("server saw SNI %v over %d probes; want every probe to send www.example.com", seen, r.Probes)
	}
	clear(seen)
	mu.Unlock()

	r = probeAddr(t, addr)
	mu.Lock()
	defer mu.Unlock()
	if seen["www.example.com"] != 0 || seen[""] != r.Probes {
		t.Errorf("IP-only endpoint: server saw SNI %v", seen)
	}
}

// Every connection goes through Options.Dial, so the pipeline can apply its
// rate and per-host limits there.
func TestProbeDialsThroughOptionsDial(t *testing.T) {
	var dials atomic.Int32
	o := testOptions()
	o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	r := probeWith(t, o, goServer(t, &tls.Config{}))
	checkStatus(t, r, model.StatusOK)
	if int(dials.Load()) != r.Probes {
		t.Errorf("dials = %d, probes = %d; want equal", dials.Load(), r.Probes)
	}
}

func TestProbeStopsWhenContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	r := New(testOptions()).Probe(ctx, endpoint(t, goServer(t, &tls.Config{}), ""))
	if time.Since(start) > time.Second || r.Status == model.StatusOK {
		t.Errorf("cancelled probe took %v with status %q", time.Since(start), r.Status)
	}
}
