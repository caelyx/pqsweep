package pipeline

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --per-host caps simultaneous connections to one IP.
func TestHostLimiterCapsConnectionsPerIP(t *testing.T) {
	h := NewHostLimiter(2)
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	var inA, peakA, inB atomic.Int32
	var wg sync.WaitGroup
	for i := range 10 {
		ip, in := a, &inA
		if i%5 == 0 {
			ip, in = b, &inB
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := h.Acquire(context.Background(), ip)
			if err != nil {
				t.Error(err)
				return
			}
			n := in.Add(1)
			if ip == a {
				for {
					p := peakA.Load()
					if n <= p || peakA.CompareAndSwap(p, n) {
						break
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
			in.Add(-1)
			release()
		}()
	}
	wg.Wait()
	if p := peakA.Load(); p != 2 {
		t.Errorf("peak connections to one IP = %d, want 2", p)
	}
	if n := h.entries(); n != 0 {
		t.Errorf("%d limiter entries left after release", n)
	}
	// A cancelled wait gives up.
	r1, _ := h.Acquire(context.Background(), a)
	r2, _ := h.Acquire(context.Background(), a)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Acquire(ctx, a); err == nil {
		t.Error("Acquire with a cancelled context: expected an error")
	}
	r1()
	r2()
}

// entries is the number of IPs with a live limiter entry (tests only).
func (h *HostLimiter) entries() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.slots)
}
