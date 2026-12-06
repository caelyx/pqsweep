package probe

import (
	"context"
	"crypto/tls"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

// Every connection takes a per-IP slot through Options.Acquire and gives
// it back afterwards.
func TestEveryConnectionAcquiresAndReleasesAHostSlot(t *testing.T) {
	var acquired, held atomic.Int32
	o := testOptions()
	o.Acquire = func(ctx context.Context, ip netip.Addr) (func(), error) {
		if ip != netip.MustParseAddr("127.0.0.1") {
			t.Errorf("Acquire for %v", ip)
		}
		acquired.Add(1)
		held.Add(1)
		return func() { held.Add(-1) }, nil
	}
	r := probeWith(t, o, goServer(t, &tls.Config{}))
	checkStatus(t, r, model.StatusOK)
	if int(acquired.Load()) != r.Probes || held.Load() != 0 {
		t.Errorf("acquired %d slots for %d connections; %d still held", acquired.Load(), r.Probes, held.Load())
	}
}
