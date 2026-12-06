package pipeline

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
	"github.com/caelyx/pqsweep/internal/target"
)

func targets(t *testing.T, ss ...string) []model.Target {
	t.Helper()
	ts, errs := target.ParseList(strings.NewReader(strings.Join(ss, "\n")))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return ts
}

func TestPlanAddressesDeduplicatesAndListsInputs(t *testing.T) {
	ts := targets(t, "10.0.0.0/30", "10.0.0.2", "10.0.0.3:8443", "www.example.com")
	jobs, count := PlanAddresses(ts, []uint16{443, 8443})

	type key struct {
		ip   string
		port uint16
	}
	got := map[key][]string{}
	n := 0
	for j := range jobs {
		n++
		k := key{j.Endpoint.IP.String(), j.Endpoint.Port}
		if _, dup := got[k]; dup {
			t.Errorf("duplicate job %v", k)
		}
		got[k] = j.Base.Inputs
		if j.Endpoint.SNI != "" || j.Base.Source != "input" || j.Base.Scope != model.ScopeIn || j.Base.Status != "" {
			t.Errorf("job %v base = %+v", k, j.Base)
		}
	}
	want := map[key][]string{
		{"10.0.0.0", 443}:  {"10.0.0.0/30"},
		{"10.0.0.1", 443}:  {"10.0.0.0/30"},
		{"10.0.0.2", 443}:  {"10.0.0.0/30", "10.0.0.2"},
		{"10.0.0.3", 443}:  {"10.0.0.0/30"},
		{"10.0.0.0", 8443}: {"10.0.0.0/30"},
		{"10.0.0.1", 8443}: {"10.0.0.0/30"},
		{"10.0.0.2", 8443}: {"10.0.0.0/30", "10.0.0.2"},
		{"10.0.0.3", 8443}: {"10.0.0.0/30", "10.0.0.3:8443"},
	}
	if n != len(want) || count != uint64(len(want)) {
		t.Errorf("jobs = %d, count = %d, want %d", n, count, len(want))
	}
	for k, w := range want {
		if !slices.Equal(got[k], w) {
			t.Errorf("%v inputs = %v, want %v", k, got[k], w)
		}
	}
}

func TestPlanAddressesStreamsLargeRanges(t *testing.T) {
	jobs, count := PlanAddresses(targets(t, "10.0.0.0/8"), []uint16{443})
	if count != 1<<24 {
		t.Errorf("count = %d, want %d", count, 1<<24)
	}
	n := 0
	for range jobs {
		if n++; n == 5 {
			break
		}
	}
	if n != 5 {
		t.Errorf("iterated %d", n)
	}
}

// fakeProber records concurrency and can block until released.
type fakeProber struct {
	mu        sync.Mutex
	inFlight  int
	maxFlight int
	perIP     map[netip.Addr]int
	maxPerIP  int
	block     chan struct{} // nil: return at once
	started   atomic.Int32
}

func (f *fakeProber) Probe(ctx context.Context, ep model.Endpoint) model.Result {
	f.mu.Lock()
	if f.perIP == nil {
		f.perIP = map[netip.Addr]int{}
	}
	f.inFlight++
	f.perIP[ep.IP]++
	f.maxFlight = max(f.maxFlight, f.inFlight)
	f.maxPerIP = max(f.maxPerIP, f.perIP[ep.IP])
	f.mu.Unlock()
	f.started.Add(1)

	r := probe.Blank(ep, time.Now())
	r.Status = model.StatusOK
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			r.Status = model.StatusError
		}
	} else {
		time.Sleep(5 * time.Millisecond)
	}

	f.mu.Lock()
	f.inFlight--
	f.perIP[ep.IP]--
	f.mu.Unlock()
	return r
}

func jobsFor(ips []string, port uint16) []Job {
	var js []Job
	for _, s := range ips {
		ep := model.Endpoint{IP: netip.MustParseAddr(s), Port: port}
		js = append(js, Job{Endpoint: ep, Base: model.Result{Inputs: []string{s}, Source: "input", Scope: model.ScopeIn}})
	}
	return js
}

func collect(t *testing.T, ctx context.Context, jobs []Job, p probe.Prober, o Options) ([]model.Result, bool) {
	t.Helper()
	var mu sync.Mutex
	var out []model.Result
	interrupted := Run(ctx, slices.Values(jobs), p, o, func(r model.Result) {
		mu.Lock()
		out = append(out, r)
		mu.Unlock()
	})
	return out, interrupted
}

func TestRunBoundsConcurrencyAndEndpointsPerIP(t *testing.T) {
	var ips []string
	for i := range 40 {
		ips = append(ips, netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}).String())
	}
	jobs := jobsFor(ips, 443)
	// Many ports on one IP: the per-host limit applies.
	for p := range 10 {
		jobs = append(jobs, jobsFor([]string{"10.9.9.9"}, uint16(8000+p))...)
	}
	f := &fakeProber{}
	out, interrupted := collect(t, context.Background(), jobs, f, Options{Concurrency: 8, PerHost: 2})
	if interrupted || len(out) != len(jobs) {
		t.Fatalf("results = %d (interrupted %v), want %d", len(out), interrupted, len(jobs))
	}
	if f.maxFlight > 8 || f.maxFlight < 2 {
		t.Errorf("max in flight = %d, want 2..8", f.maxFlight)
	}
	// At most --per-host endpoints per IP are admitted at once.
	if f.maxPerIP > 2 {
		t.Errorf("max endpoints in flight on one IP = %d, want <= 2", f.maxPerIP)
	}
}

func TestRunAssessesAndKeepsMetadata(t *testing.T) {
	skip := probe.Blank(model.Endpoint{IP: netip.MustParseAddr("198.51.100.7"), Port: 443, SNI: "cdn.example.com"}, time.Now())
	skip.Status = model.StatusSkippedOutOfScope
	skip.Scope, skip.Source = model.ScopeOut, "subfinder"
	fq := "cdn.example.com"
	skip.FQDN = &fq
	skip.Inputs = []string{"example.com"}

	jobs := append(jobsFor([]string{"10.0.0.1"}, 443), Job{Endpoint: model.Endpoint{IP: netip.MustParseAddr("198.51.100.7"), Port: 443, SNI: fq}, Base: skip})
	f := &fakeProber{}
	out, _ := collect(t, context.Background(), jobs, f, Options{Tool: model.Tool{Version: "test", Go: "go1.27"}})
	if len(out) != 2 {
		t.Fatalf("results = %d, want 2", len(out))
	}
	if f.started.Load() != 1 {
		t.Errorf("probes started = %d, want 1 (skipped records aren't probed)", f.started.Load())
	}
	for _, r := range out {
		if r.Tool.Version != "test" || r.Assessment.Tier == "" {
			t.Errorf("result %s: tool %+v, assessment %+v", r.IP, r.Tool, r.Assessment)
		}
		switch r.IP {
		case "10.0.0.1":
			if !slices.Equal(r.Inputs, []string{"10.0.0.1"}) || r.Source != "input" || r.Scope != model.ScopeIn {
				t.Errorf("probed metadata lost: %+v", r)
			}
		case "198.51.100.7":
			if r.Status != model.StatusSkippedOutOfScope || r.Assessment.Reason != "out of scope" || r.Scope != model.ScopeOut ||
				r.FQDN == nil || *r.FQDN != "cdn.example.com" || r.TLS.Versions["1.3"] != model.NotTested {
				t.Errorf("skipped record = %+v", r)
			}
		}
	}
}

func TestRunInterruptStopsDispatchAndMarksCutProbes(t *testing.T) {
	var ips []string
	for i := range 50 {
		ips = append(ips, netip.AddrFrom4([4]byte{10, 0, 1, byte(i)}).String())
	}
	f := &fakeProber{block: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for f.started.Load() < 4 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	start := time.Now()
	out, interrupted := collect(t, ctx, jobsFor(ips, 443), f, Options{Concurrency: 4, Grace: 100 * time.Millisecond})
	if !interrupted {
		t.Error("interrupted = false")
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("Run took %v after interrupt", time.Since(start))
	}
	// Only the probes already running are reported, each marked interrupted.
	if len(out) != 4 {
		t.Errorf("results = %d, want the 4 in flight", len(out))
	}
	for _, r := range out {
		if r.Status != model.StatusError || r.Error == nil || *r.Error != "interrupted" {
			t.Errorf("cut probe: status %q error %v", r.Status, r.Error)
		}
		if r.Cause.Kind != model.CauseInterrupted || r.Assessment.Reason != "interrupted" || r.Assessment.Cause != "interrupted" {
			t.Errorf("cut probe: cause %+v, assessment %+v", r.Cause, r.Assessment)
		}
	}
}

func TestRateLimiterSpacesConnections(t *testing.T) {
	wait := RateLimiter(50) // 50 per second, burst 1
	start := time.Now()
	for range 11 {
		if err := wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 150*time.Millisecond {
		t.Errorf("11 waits at 50/s took %v, want >= ~200ms", el)
	}
	if err := RateLimiter(0)(context.Background()); err != nil {
		t.Errorf("rate 0 means unlimited: %v", err)
	}
}

// When the rate queue is longer than the
// connect timeout, healthy endpoints must still be assessed correctly.
func TestRunAtAPoliteRateDoesNotFailHealthyEndpoints(t *testing.T) {
	addr := loopbackTLS(t)
	ap := netip.MustParseAddrPort(addr)
	p := probe.New(probe.Options{ConnectTimeout: 300 * time.Millisecond, HandshakeTimeout: 2 * time.Second, Wait: RateLimiter(10)})
	var jobs []Job
	for i := range 4 {
		ep := model.Endpoint{IP: ap.Addr(), Port: ap.Port(), SNI: fmt.Sprintf("h%d.example.test", i)}
		jobs = append(jobs, Job{Endpoint: ep, Base: model.Result{Inputs: []string{ep.SNI}, Source: "input", Scope: model.ScopeAsserted}})
	}
	out, _ := collect(t, context.Background(), jobs, p, Options{Concurrency: 4})
	for _, r := range out {
		if r.Assessment.Tier != model.TierGood {
			t.Errorf("%s: %s %q (error %v)", *r.SNI, r.Assessment.Tier, r.Assessment.Reason, r.Error)
		}
	}
}

// End to end: the real prober against a loopback server, through Run.
func TestRunWithRealProber(t *testing.T) {
	ap := netip.MustParseAddrPort(loopbackTLS(t))
	p := probe.New(probe.Options{ConnectTimeout: time.Second, HandshakeTimeout: 2 * time.Second, Wait: RateLimiter(1000)})
	out, _ := collect(t, context.Background(), jobsFor([]string{ap.Addr().String()}, ap.Port()), p, Options{})
	if len(out) != 1 || out[0].Assessment.Tier != model.TierGood {
		t.Fatalf("results = %+v", out)
	}
}

// loopbackTLS starts a default Go TLS server on 127.0.0.1.
func loopbackTLS(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); c.(*tls.Conn).Handshake(); io.Copy(io.Discard, c) }()
		}
	}()
	return ln.Addr().String()
}

// Endpoints still waiting for their IP's turn when the run is interrupted
// haven't started, so they aren't reported.
func TestRunInterruptDropsEndpointsWaitingForTheirIP(t *testing.T) {
	var jobs []Job
	for p := range 8 {
		jobs = append(jobs, jobsFor([]string{"10.7.7.7"}, uint16(9000+p))...)
	}
	f := &fakeProber{block: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for f.started.Load() < 1 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	out, _ := collect(t, ctx, jobs, f, Options{Concurrency: 8, PerHost: 1, Grace: 100 * time.Millisecond})
	if len(out) != 1 || f.started.Load() != 1 {
		t.Errorf("reported %d, started %d; want only the 1 endpoint in flight", len(out), f.started.Load())
	}
}

func TestClampConcurrencyCountsSocketsPerEndpoint(t *testing.T) {
	cases := []struct {
		c, sockets int
		limit      uint64
		want       int
		lowered    bool
	}{
		{100, 1, 1024, 100, false},
		{500, 1, 256, 192, true},
		{500, 4, 256, 48, true}, // (256 - 64 headroom) / 4 sockets each
		{10, 1, 40, 1, true},
	}
	for _, c := range cases {
		got, lowered := ClampConcurrency(c.c, c.sockets, c.limit)
		if got != c.want || lowered != c.lowered {
			t.Errorf("ClampConcurrency(%d, %d, %d) = %d, %v; want %d, %v", c.c, c.sockets, c.limit, got, lowered, c.want, c.lowered)
		}
	}
}

// Wiring: the real prober with one shared HostLimiter never opens more
// than --per-host connections to an IP, across endpoints.
func TestHostLimiterIsSharedAcrossEndpoints(t *testing.T) {
	addr := loopbackTLS(t)
	ap := netip.MustParseAddrPort(addr)
	h := NewHostLimiter(1)
	var held, most atomic.Int32
	acquire := func(ctx context.Context, ip netip.Addr) (func(), error) {
		release, err := h.Acquire(ctx, ip)
		if err != nil {
			return nil, err
		}
		n := held.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		return func() { held.Add(-1); release() }, nil
	}
	p := probe.New(probe.Options{ConnectTimeout: time.Second, HandshakeTimeout: 2 * time.Second, Acquire: acquire, ParallelProbes: 4})
	var jobs []Job
	for i := range 4 {
		ep := model.Endpoint{IP: ap.Addr(), Port: ap.Port(), SNI: fmt.Sprintf("h%d.example.test", i)}
		jobs = append(jobs, Job{Endpoint: ep, Base: model.Result{Source: model.SourceInput, Scope: model.ScopeAsserted}})
	}
	out, _ := collect(t, context.Background(), jobs, p, Options{Concurrency: 4, PerHost: 4})
	if len(out) != 4 || most.Load() != 1 {
		t.Errorf("results %d, peak connections to one IP %d; want 4 and 1", len(out), most.Load())
	}
}
