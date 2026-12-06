package pipeline

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

type fakePrescanner struct {
	open  map[netip.AddrPort]bool
	asked []netip.AddrPort
}

func (f *fakePrescanner) Open(_ context.Context, eps []netip.AddrPort) (map[netip.AddrPort]bool, error) {
	f.asked = append(f.asked, eps...)
	return f.open, nil
}

func TestPrescanDropsClosedEndpointsToClosedRecords(t *testing.T) {
	ap := netip.MustParseAddrPort
	fq := "www.example.com"
	jobs := jobsFor([]string{"10.0.0.1", "10.0.0.2"}, 443)
	jobs[1].Base.FQDN = &fq
	jobs[1].Endpoint.SNI = fq
	skipped := Job{Endpoint: model.Endpoint{IP: netip.MustParseAddr("198.51.100.1"), Port: 443},
		Base: model.Result{Status: model.StatusSkippedOutOfScope, Scope: model.ScopeOut}}
	jobs = append(jobs, skipped)

	f := &fakePrescanner{open: map[netip.AddrPort]bool{ap("10.0.0.1:443"): true}}
	out, err := Prescan(context.Background(), slices.Values(jobs), f)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.asked, []netip.AddrPort{ap("10.0.0.1:443"), ap("10.0.0.2:443")}) {
		t.Errorf("prescanned %v; records that won't be probed mustn't be scanned", f.asked)
	}
	if len(out) != 3 {
		t.Fatalf("jobs = %d, want 3", len(out))
	}
	if out[0].Base.Status != "" {
		t.Errorf("open endpoint changed: %+v", out[0].Base)
	}
	c := out[1].Base
	if c.Status != model.StatusClosed || c.Error == nil || c.IP != "10.0.0.2" || c.FQDN == nil || *c.FQDN != fq ||
		c.SNI == nil || !slices.Equal(c.Inputs, []string{"10.0.0.2"}) || c.Scope != model.ScopeIn ||
		c.TLS.Versions["1.3"] != model.NotTested {
		t.Errorf("closed record = %+v", c)
	}
	// The record says what kind of "closed" this is, and the verdict's
	// reason comes from that, not from the error's wording.
	if c.Cause.Kind != model.CausePrescan {
		t.Errorf("closed record's cause = %+v, want CausePrescan", c.Cause)
	}
	results, _ := collect(t, context.Background(), out[1:2], &fakeProber{}, Options{})
	if len(results) != 1 || results[0].Assessment.Reason != "closed: no open port found by the prescan" {
		t.Errorf("assessed closed record = %+v", results)
	}
	if out[2].Base.Status != model.StatusSkippedOutOfScope {
		t.Errorf("skipped record changed: %+v", out[2].Base)
	}
}
