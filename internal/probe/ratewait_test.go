package probe

import (
	"context"
	"crypto/tls"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
)

// Waiting for a rate-limit token must happen before, and not count
// against, the TCP connect timeout (at polite --rate
// settings, healthy servers came back as error/timeout/inconclusive).
func TestRateWaitDoesNotEatTheConnectTimeout(t *testing.T) {
	var waits atomic.Int32
	o := testOptions()
	o.ConnectTimeout = 300 * time.Millisecond
	o.Wait = func(ctx context.Context) error {
		waits.Add(1)
		select {
		case <-time.After(400 * time.Millisecond): // longer than the connect timeout
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r := probeWith(t, o, goServer(t, &tls.Config{}))
	checkStatus(t, r, model.StatusOK)
	checkTri(t, "SecP256r1MLKEM768", r.PQ.Groups["SecP256r1MLKEM768"], yes)
	if int(waits.Load()) != r.Probes {
		t.Errorf("Wait called %d times for %d connections", waits.Load(), r.Probes)
	}
}
