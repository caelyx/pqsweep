package pipeline

import (
	"context"
	"iter"
	"net/netip"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

// Prescanner reports which endpoints have an open TCP port (--prescan).
type Prescanner interface {
	Open(ctx context.Context, eps []netip.AddrPort) (map[netip.AddrPort]bool, error)
}

// Prescan runs s over the endpoints that would be probed and
// turns the ones it finds closed into unprobed "closed" records, so the
// output lists them as a scan without prescan would. Records that won't be
// probed anyway pass through unscanned. It materialises the jobs.
func Prescan(ctx context.Context, jobs iter.Seq[Job], s Prescanner) ([]Job, error) {
	var all []Job
	var eps []netip.AddrPort
	for j := range jobs {
		all = append(all, j)
		if j.Base.Status == "" {
			eps = append(eps, j.Endpoint.Addr())
		}
	}
	open, err := s.Open(ctx, eps)
	if err != nil {
		return nil, err
	}
	for i, j := range all {
		if j.Base.Status != "" || open[j.Endpoint.Addr()] {
			continue
		}
		b := probe.Blank(j.Endpoint, time.Now())
		b = carryOver(b, j.Base)
		b.Status, b.Cause.Kind = model.StatusClosed, model.CausePrescan
		msg := "no open TCP port found by the prescan"
		b.Error = &msg
		all[i].Base = b
	}
	return all, nil
}
