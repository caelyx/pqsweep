package pipeline

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

// goodProber returns a record that assesses as GOOD, or one with status
// for the addresses in other.
type goodProber struct{ other map[netip.Addr]model.Status }

func (g goodProber) Probe(_ context.Context, ep model.Endpoint) model.Result {
	r := probe.Blank(ep, time.Now())
	if st, ok := g.other[ep.IP]; ok {
		r.Status = st
		return r
	}
	r.Status = model.StatusOK
	v := "1.3"
	grp := "X25519MLKEM768"
	r.TLS.MaxVersion, r.PQ.DefaultGroup = &v, &grp
	r.TLS.Versions["1.3"], r.TLS.Versions["1.2"] = model.Yes, model.No
	for _, g := range probe.PQGroups() {
		r.PQ.Groups[g.Name] = model.No
	}
	r.PQ.Groups["X25519MLKEM768"] = model.Yes
	r.PQ.ClassicalAccepted = model.Yes
	r.Flags = model.Flags{LargeClientHelloIntolerance: model.No, MTLSRequired: model.No, LegacyTLS: model.No}
	r.Probes = 2
	return r
}

// The cross-check runs only after a completed probe, on the endpoint's
// record, before it is assessed and made safe to print.
func TestRunCrossChecksCompletedProbes(t *testing.T) {
	ok, closed := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	jobs := jobsFor([]string{ok.String(), closed.String()}, 443)
	var calls atomic.Int32
	check := func(_ context.Context, ep model.Endpoint, r model.Result) model.Result {
		calls.Add(1)
		if ep.IP != ok || r.Status != model.StatusOK || r.Probes != 2 {
			t.Errorf("cross-check called for %v with status %s, probes %d", ep.IP, r.Status, r.Probes)
		}
		msg := "openssl said \x1b[2J"
		r.OpenSSLChain = &model.OpenSSLChain{Result: model.OpenSSLFailed, Error: &msg}
		r.Probes++
		return r
	}
	out, _ := collect(t, context.Background(), jobs, goodProber{other: map[netip.Addr]model.Status{closed: model.StatusClosed}},
		Options{CrossCheck: check})
	if calls.Load() != 1 {
		t.Errorf("cross-check ran %d times; want once, for the completed probe", calls.Load())
	}
	for _, r := range out {
		switch r.IP {
		case ok.String():
			if r.OpenSSLChain == nil || *r.OpenSSLChain.Error != `openssl said \x1b[2J` || r.Probes != 3 || r.Assessment.Tier != model.TierGood {
				t.Errorf("checked record: %+v, probes %d, tier %s", r.OpenSSLChain, r.Probes, r.Assessment.Tier)
			}
		case closed.String():
			if r.OpenSSLChain != nil {
				t.Errorf("unprobed record has a cross-check: %+v", r.OpenSSLChain)
			}
		}
	}
}

// The cross-check runs while the endpoint still holds its --per-host
// admission, so it counts against the cap.
func TestRunCrossCheckHoldsTheEndpointsAdmission(t *testing.T) {
	var mu sync.Mutex
	inFlight, most := 0, 0
	check := func(_ context.Context, _ model.Endpoint, r model.Result) model.Result {
		mu.Lock()
		inFlight++
		most = max(most, inFlight)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return r
	}
	var jobs []Job
	for p := range 8 {
		jobs = append(jobs, jobsFor([]string{"10.9.9.9"}, uint16(8000+p))...)
	}
	collect(t, context.Background(), jobs, goodProber{}, Options{Concurrency: 8, PerHost: 2, CrossCheck: check})
	if most > 2 {
		t.Errorf("%d cross-checks ran at once on one IP; want at most --per-host (2)", most)
	}
}

// Ctrl-C stops a running cross-check at once (it is an extra, not a
// probe, so it gets no grace period), and its context is already done for
// a probe that completes during the grace period, so no new openssl
// starts. Neither undoes the completed probe: a GOOD endpoint stays GOOD.
func TestRunInterruptDuringCrossCheckKeepsTheVerdict(t *testing.T) {
	started := make(chan struct{})
	var stoppedAfter time.Duration
	check := func(ctx context.Context, _ model.Endpoint, r model.Result) model.Result {
		begin := time.Now()
		close(started)
		<-ctx.Done()
		stoppedAfter = time.Since(begin)
		msg := "interrupted"
		r.OpenSSLChain = &model.OpenSSLChain{Result: model.OpenSSLFailed, Error: &msg}
		return r
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-started; cancel() }()
	out, interrupted := collect(t, ctx, jobsFor([]string{"10.0.0.1"}, 443), goodProber{},
		Options{Grace: 5 * time.Second, CrossCheck: check})
	if !interrupted || len(out) != 1 {
		t.Fatalf("interrupted %v, %d results", interrupted, len(out))
	}
	if stoppedAfter > time.Second {
		t.Errorf("the cross-check was stopped %v after Ctrl-C; want at once, not after the grace period", stoppedAfter)
	}
	r := out[0]
	if r.Status != model.StatusOK || r.Error != nil || r.Assessment.Tier != model.TierGood {
		t.Errorf("status %s, error %v, tier %s; want the probe's own result, GOOD", r.Status, r.Error, r.Assessment.Tier)
	}
	if r.OpenSSLChain == nil || r.OpenSSLChain.Result != model.OpenSSLFailed {
		t.Errorf("cross-check = %+v; want it recorded as failed", r.OpenSSLChain)
	}
}

// slowGood completes its probe only after the run has been interrupted.
type slowGood struct {
	goodProber
	started chan struct{}
}

func (s slowGood) Probe(ctx context.Context, ep model.Endpoint) model.Result {
	close(s.started)
	time.Sleep(200 * time.Millisecond)
	return s.goodProber.Probe(ctx, ep)
}

func TestRunCrossCheckOfAProbeFinishedAfterCtrlCSeesTheInterrupt(t *testing.T) {
	p := slowGood{started: make(chan struct{})}
	var ctxDone atomic.Bool
	check := func(ctx context.Context, _ model.Endpoint, r model.Result) model.Result {
		ctxDone.Store(ctx.Err() != nil)
		return r
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-p.started; cancel() }()
	out, _ := collect(t, ctx, jobsFor([]string{"10.0.0.1"}, 443), p, Options{Grace: 5 * time.Second, CrossCheck: check})
	if len(out) != 1 || out[0].Status != model.StatusOK {
		t.Fatalf("results %+v", out)
	}
	if !ctxDone.Load() {
		t.Error("the cross-check's context wasn't done: openssl would start after Ctrl-C")
	}
}

// A panic in the cross-check is its own failure: it doesn't take the
// probe's result with it.
func TestRunContainsACrossCheckPanic(t *testing.T) {
	check := func(context.Context, model.Endpoint, model.Result) model.Result { panic("boom") }
	out, _ := collect(t, context.Background(), jobsFor([]string{"10.0.0.1"}, 443), goodProber{}, Options{CrossCheck: check})
	if len(out) != 1 {
		t.Fatalf("%d results", len(out))
	}
	r := out[0]
	if r.Status != model.StatusOK || r.Assessment.Tier != model.TierGood {
		t.Errorf("status %s, tier %s; want ok, GOOD", r.Status, r.Assessment.Tier)
	}
	if oc := r.OpenSSLChain; oc == nil || oc.Result != model.OpenSSLFailed || oc.Error == nil || !strings.Contains(*oc.Error, "internal error: boom") {
		t.Errorf("cross-check = %+v", oc)
	}
}

// A probe cut short by the interrupt isn't cross-checked.
func TestRunInterruptedProbeIsNotCrossChecked(t *testing.T) {
	f := &fakeProber{block: make(chan struct{})}
	var calls atomic.Int32
	check := func(_ context.Context, _ model.Endpoint, r model.Result) model.Result { calls.Add(1); return r }
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for f.started.Load() < 1 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	collect(t, ctx, jobsFor([]string{"10.0.0.1"}, 443), f, Options{Grace: 20 * time.Millisecond, CrossCheck: check})
	if calls.Load() != 0 {
		t.Errorf("cross-check ran %d times after an interrupted probe", calls.Load())
	}
}
