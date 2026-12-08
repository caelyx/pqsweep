// Package pipeline turns targets into endpoint jobs and runs them through a
// bounded worker pool with per-IP admission and cancellation. It also
// provides the rate and per-host connection limiters that the prober
// applies to each connection.
package pipeline

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"go4.org/netipx"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
	"github.com/caelyx/pqsweep/internal/target"
)

// Job is one unit of work: an endpoint to probe with the metadata to carry
// into its record. If Base.Status is set, Base is emitted as is (for
// example skipped_out_of_scope or nxdomain) without probing.
type Job struct {
	Endpoint model.Endpoint
	Base     model.Result
}

// --- Planning ---

type span struct {
	r     netipx.IPRange
	input int // index into the targets
}

type interval struct {
	r      netipx.IPRange
	inputs []string
}

// PlanAddresses yields one job per (address, port) for the address targets,
// with every input that produced it in Inputs. An explicit
// target port replaces ports for that target. Name targets are ignored.
// Jobs are produced lazily from merged ranges, so large ranges cost no
// memory; count is the number of jobs (saturating).
func PlanAddresses(ts []model.Target, ports []uint16) (iter.Seq[Job], uint64) {
	byPort := map[uint16][]span{}
	for i, t := range ts {
		if t.Kind != model.KindAddrs {
			continue
		}
		tp := ports
		if t.Port != 0 {
			tp = []uint16{t.Port}
		}
		for _, p := range tp {
			for _, pf := range t.Prefixes {
				byPort[p] = append(byPort[p], span{netipx.RangeOfPrefix(pf), i})
			}
		}
	}
	portOrder := slices.Sorted(maps.Keys(byPort))

	plan := map[uint16][]interval{}
	var count uint64
	for _, p := range portOrder {
		ivs := sweep(byPort[p], ts)
		plan[p] = ivs
		for _, iv := range ivs {
			count = target.AddSaturating(count, rangeSize(iv.r))
		}
	}

	jobs := func(yield func(Job) bool) {
		for _, p := range portOrder {
			for _, iv := range plan[p] {
				for a := iv.r.From(); ; a = a.Next() {
					j := Job{
						Endpoint: model.Endpoint{IP: a, Port: p},
						Base:     model.Result{Inputs: iv.inputs, Source: model.SourceInput, Scope: model.ScopeIn},
					}
					if !yield(j) {
						return
					}
					if a == iv.r.To() {
						break
					}
				}
			}
		}
	}
	return jobs, count
}

// sweep merges overlapping spans into disjoint intervals, each listing the
// inputs that cover it, in target order. IPv4 and IPv6 are swept apart.
func sweep(spans []span, ts []model.Target) []interval {
	var out []interval
	for _, is4 := range []bool{true, false} {
		type event struct {
			at    netip.Addr
			input int
			add   bool
		}
		var evs []event
		for _, s := range spans {
			if s.r.From().Is4() != is4 {
				continue
			}
			evs = append(evs, event{s.r.From(), s.input, true})
			if end := s.r.To().Next(); end.IsValid() && end.Is4() == is4 {
				evs = append(evs, event{end, s.input, false})
			}
		}
		slices.SortFunc(evs, func(a, b event) int { return a.at.Compare(b.at) })

		active := map[int]int{}
		for i := 0; i < len(evs); {
			at := evs[i].at
			for ; i < len(evs) && evs[i].at == at; i++ {
				if evs[i].add {
					active[evs[i].input]++
				} else if active[evs[i].input]--; active[evs[i].input] == 0 {
					delete(active, evs[i].input)
				}
			}
			if len(active) == 0 {
				continue
			}
			end := familyMax(is4)
			if i < len(evs) {
				end = evs[i].at.Prev()
			}
			out = append(out, interval{netipx.IPRangeFrom(at, end), inputsOf(active, ts)})
		}
	}
	return out
}

func inputsOf(active map[int]int, ts []model.Target) []string {
	idx := slices.Sorted(maps.Keys(active))
	var out []string
	for _, i := range idx {
		if !slices.Contains(out, ts[i].Input) {
			out = append(out, ts[i].Input)
		}
	}
	return out
}

func familyMax(is4 bool) netip.Addr {
	if is4 {
		return netip.AddrFrom4([4]byte{255, 255, 255, 255})
	}
	return netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
}

func rangeSize(r netipx.IPRange) uint64 {
	var n uint64
	for _, pf := range r.Prefixes() {
		n = target.AddSaturating(n, target.PrefixSize(pf))
	}
	return n
}

// --- Running ---

// Defaults, used for zero Options and flag defaults.
const (
	DefaultConcurrency = 100
	DefaultPerHost     = 2
	DefaultRate        = 200 // new connections per second
	// PrescanHint is the sweep size above which --prescan is suggested (a /20).
	PrescanHint = 4096
)

// ClampConcurrency limits concurrency so that c endpoints, each holding up
// to socketsPerEndpoint connections, fit the open-file limit, keeping
// headroom for files, DNS and the runtime. It reports whether it lowered c.
func ClampConcurrency(c, socketsPerEndpoint int, openFileLimit uint64) (int, bool) {
	const headroom = 64
	most := max(1, (int(min(openFileLimit, 1<<20))-headroom)/max(1, socketsPerEndpoint))
	if c > most {
		return most, true
	}
	return c, false
}

// Options configures Run. Zero values take the defaults.
type Options struct {
	Concurrency int           // endpoints in flight (default 100)
	PerHost     int           // endpoints in flight per IP (default 2)
	Grace       time.Duration // after an interrupt, how long in-flight probes may finish (default 5 s)
	Tool        model.Tool    // stamped on every record
	// CrossCheck, if set, runs after each probe that completed (status
	// ok) and wasn't cut short, while the endpoint still holds its
	// --per-host admission, and returns the record with what it adds (the
	// --openssl cross-check). Its context is the run's: an interrupt
	// stops it at once, without the probes' grace period, and a probe
	// that completes during that period is given a context already done.
	// Neither changes the probe's own status, nor does a panic in it.
	CrossCheck func(ctx context.Context, ep model.Endpoint, r model.Result) model.Result
}

// Run probes every job and passes each assessed record to emit, from a
// single goroutine. On ctx cancellation it stops dispatching, lets
// in-flight probes run for Grace, then cancels them; probes cut short are
// emitted with status "error" and error "interrupted". It returns whether
// the run was interrupted.
func Run(ctx context.Context, jobs iter.Seq[Job], p probe.Prober, o Options, emit func(model.Result)) bool {
	if o.Concurrency <= 0 {
		o.Concurrency = DefaultConcurrency
	}
	if o.PerHost <= 0 {
		o.PerHost = DefaultPerHost
	}
	// At most PerHost endpoints per IP are in flight. Waiting here (on ctx,
	// not the grace-period context) means an endpoint still queued for its
	// IP when the run is interrupted hasn't started and isn't reported, and
	// one IP can't hold every worker slot for the whole run.
	admission := NewHostLimiter(o.PerHost)
	if o.Grace <= 0 {
		o.Grace = 5 * time.Second
	}

	probeCtx, cancelProbes := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelProbes()
	var graceTimer *time.Timer
	var timerMu sync.Mutex
	stopWatch := context.AfterFunc(ctx, func() {
		timerMu.Lock()
		graceTimer = time.AfterFunc(o.Grace, cancelProbes)
		timerMu.Unlock()
	})
	defer func() {
		stopWatch()
		timerMu.Lock()
		if graceTimer != nil {
			graceTimer.Stop()
		}
		timerMu.Unlock()
	}()

	results := make(chan model.Result, o.Concurrency)
	collected := make(chan struct{})
	go func() {
		for r := range results {
			emit(r)
		}
		close(collected)
	}()

	var g errgroup.Group
	g.SetLimit(o.Concurrency)
	for j := range jobs {
		if ctx.Err() != nil {
			break
		}
		g.Go(func() error {
			if r, ok := process(ctx, probeCtx, j, p, admission, o); ok {
				results <- r
			}
			return nil
		})
	}
	g.Wait()
	close(results)
	<-collected
	return ctx.Err() != nil
}

func process(ctx, probeCtx context.Context, j Job, p probe.Prober, admission *HostLimiter, o Options) (r model.Result, emit bool) {
	tool := o.Tool
	// One misbehaving endpoint must not take down the whole sweep.
	defer func() {
		if v := recover(); v != nil {
			r = probe.Blank(j.Endpoint, time.Now())
			r = carryOver(r, j.Base)
			r.Status = model.StatusError
			msg := fmt.Sprintf("internal error: %v", v)
			r.Error = &msg
			r = finalise(r, tool)
			emit = true
		}
	}()
	if j.Base.Status != "" {
		r = j.Base
	} else {
		if ctx.Err() != nil {
			return r, false // dispatched just as the interrupt arrived
		}
		release, err := admission.Acquire(ctx, j.Endpoint.IP)
		if err != nil {
			return r, false // interrupted while waiting for its IP's turn
		}
		cut := false
		func() {
			defer release() // also when the probe panics
			r = p.Probe(probeCtx, j.Endpoint)
			if cut = probeCtx.Err() != nil; !cut && o.CrossCheck != nil && r.Status == model.StatusOK {
				r = crossCheck(ctx, o.CrossCheck, j.Endpoint, r)
			}
		}()
		if cut {
			r.Status, r.Cause = model.StatusError, model.Cause{Kind: model.CauseInterrupted}
			msg := "interrupted"
			r.Error = &msg
		}
		r = carryOver(r, j.Base)
	}
	return finalise(r, tool), true
}

// crossCheck runs check on r. A panic in it is the cross-check's own
// failure, recorded as such: the probe's result stands.
func crossCheck(ctx context.Context, check func(context.Context, model.Endpoint, model.Result) model.Result, ep model.Endpoint, r model.Result) (out model.Result) {
	defer func() {
		if v := recover(); v != nil {
			msg := fmt.Sprintf("internal error: %v", v)
			out = r
			out.OpenSSLChain = &model.OpenSSLChain{Result: model.OpenSSLFailed, Error: &msg}
		}
	}()
	return check(ctx, ep, r)
}

// finalise is the one place a record passes on its way out: text a peer,
// DNS or a tool supplied is made safe to print (model.SafeText) before the
// record is assessed, so the reason and every writer get safe text.
func finalise(r model.Result, tool model.Tool) model.Result {
	r = r.Sanitised()
	r.Tool = tool
	r.Assessment = assess.Assess(r)
	return r
}

// carryOver copies the planning metadata of a job onto its record.
func carryOver(r, base model.Result) model.Result {
	r.Inputs, r.Source, r.FQDN, r.Scope, r.CNAMEChain = base.Inputs, base.Source, base.FQDN, base.Scope, base.CNAMEChain
	r.DNS = base.DNS
	return r
}

// HostLimiter caps simultaneous connections to one IP address
// (--per-host). Entries are dropped when unused.
type HostLimiter struct {
	mu    sync.Mutex
	limit int
	slots map[netip.Addr]*slot
}

type slot struct {
	ch   chan struct{}
	refs int
}

// NewHostLimiter allows n simultaneous connections per IP (DefaultPerHost
// if n <= 0).
func NewHostLimiter(n int) *HostLimiter {
	if n <= 0 {
		n = DefaultPerHost
	}
	return &HostLimiter{limit: n, slots: map[netip.Addr]*slot{}}
}

// Acquire waits for a connection slot for ip, for probe.Options.Acquire.
func (h *HostLimiter) Acquire(ctx context.Context, ip netip.Addr) (func(), error) {
	h.mu.Lock()
	s := h.slots[ip]
	if s == nil {
		s = &slot{ch: make(chan struct{}, h.limit)}
		h.slots[ip] = s
	}
	s.refs++
	h.mu.Unlock()
	select {
	case s.ch <- struct{}{}:
		return func() { <-s.ch; h.drop(ip, s) }, nil
	case <-ctx.Done():
		h.drop(ip, s)
		return nil, ctx.Err()
	}
}

func (h *HostLimiter) drop(ip netip.Addr, s *slot) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s.refs--; s.refs == 0 {
		delete(h.slots, ip)
	}
}

// RateLimiter returns a wait function that limits new connections to
// perSecond across all callers (--rate), for probe.Options.Wait. A
// non-positive rate means unlimited.
func RateLimiter(perSecond float64) func(context.Context) error {
	limit := rate.Inf
	if perSecond > 0 {
		limit = rate.Limit(perSecond)
	}
	lim := rate.NewLimiter(limit, 1)
	return func(ctx context.Context) error { return lim.Wait(ctx) }
}
