package probe

import (
	"context"
	"crypto/tls"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

// capAcquire is a connection cap of n, a stand-in for pipeline.HostLimiter
// (which probe can't import). It ignores the address: tests use one IP.
func capAcquire(n int) func(context.Context, netip.Addr) (func(), error) {
	acquire, _ := countingCap(n)
	return acquire
}

// countingCap is capAcquire that also reports the most attempts that held a
// slot at once, measured on the client side (a server only notices a
// close a moment later, so its own count can overlap).
func countingCap(n int) (func(context.Context, netip.Addr) (func(), error), func() int32) {
	sem := make(chan struct{}, n)
	var held, most atomic.Int32
	return func(ctx context.Context, _ netip.Addr) (func(), error) {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		h := held.Add(1)
		for m := most.Load(); h > m && !most.CompareAndSwap(m, h); m = most.Load() {
		}
		return func() { held.Add(-1); <-sem }, nil
	}, most.Load
}

// Stage-2 probes run one at a time by default, and overlap only with
// ParallelProbes > 1, within the per-IP connection cap.
func TestStageTwoIsSequentialUnlessParallelProbesIsSet(t *testing.T) {
	for _, c := range []struct {
		parallel, cap    int
		wantMin, wantMax int32
	}{{0, 4, 1, 1}, {1, 4, 1, 1}, {4, 1, 1, 1}, {4, 2, 1, 2}, {4, 4, 2, 4}} {
		acquire, peak := countingCap(c.cap)
		o := testOptions()
		o.ParallelProbes = c.parallel
		o.Acquire = acquire
		r := probeWith(t, o, goServer(t, &tls.Config{}))
		checkStatus(t, r, model.StatusOK)
		if p := peak(); p < c.wantMin || p > c.wantMax {
			t.Errorf("parallel %d, cap %d: peak simultaneous connections = %d, want %d..%d", c.parallel, c.cap, p, c.wantMin, c.wantMax)
		}
		// Same result whatever the concurrency.
		checkMap(t, "groups", r.PQ.Groups, pqGroups(map[string]model.TriState{
			"X25519MLKEM768": yes, "SecP256r1MLKEM768": yes, "SecP384r1MLKEM1024": yes,
		}))
	}
}

// A server that resets a second simultaneous connection (common on small
// devices) gets the right verdict by default, because an endpoint's probes
// never overlap.
func TestOneConnectionAtATimeServerByDefault(t *testing.T) {
	addr, dial := oneAtATimeServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519}})
	o := testOptions()
	o.Dial = dial
	for range 5 {
		r := probeWith(t, o, addr)
		checkStatus(t, r, model.StatusOK)
		checkTri(t, "SecP256r1MLKEM768", r.PQ.Groups["SecP256r1MLKEM768"], yes)
		checkTri(t, "TLS 1.2", r.TLS.Versions["1.2"], yes)
		// Nothing was reset, so nothing is inconclusive.
		if r.Error != nil {
			t.Errorf("error = %q, want nil", *r.Error)
		}
	}
}
