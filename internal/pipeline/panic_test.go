package pipeline

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

type panickyProber struct{}

func (panickyProber) Probe(_ context.Context, ep model.Endpoint) model.Result {
	if ep.IP == netip.MustParseAddr("10.0.0.2") {
		panic("malformed certificate")
	}
	r := probe.Blank(ep, time.Now())
	r.Status = model.StatusOK
	return r
}

// One endpoint that panics must not take down the whole sweep.
func TestRunSurvivesAPanickingProbe(t *testing.T) {
	out, _ := collect(t, context.Background(), jobsFor([]string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, 443), panickyProber{}, Options{})
	if len(out) != 3 {
		t.Fatalf("results = %d, want 3", len(out))
	}
	for _, r := range out {
		if r.IP == "10.0.0.2" {
			if r.Status != model.StatusError || r.Error == nil || !strings.Contains(*r.Error, "internal error") ||
				r.Assessment.Tier != model.TierNotAssessed || len(r.Inputs) != 1 {
				t.Errorf("panicked endpoint record = %+v", r)
			}
		}
	}
}

// A panic mustn't keep the endpoint's per-IP slot: with --per-host 1 the
// next endpoint on that address would wait for ever.
func TestPanickingProbeReleasesItsHostSlot(t *testing.T) {
	jobs := append(jobsFor([]string{"10.0.0.2"}, 443), jobsFor([]string{"10.0.0.2"}, 8443)...)
	jobs = append(jobs, jobsFor([]string{"10.0.0.2"}, 9443)...)
	done := make(chan []model.Result, 1)
	go func() {
		out, _ := collect(t, context.Background(), jobs, panickyProber{}, Options{PerHost: 1})
		done <- out
	}()
	select {
	case out := <-done:
		if len(out) != 3 {
			t.Errorf("results = %d, want 3", len(out))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the run hung: the panicking probe kept its per-IP slot")
	}
}
