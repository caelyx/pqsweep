package pipeline

import (
	"fmt"
	"net/netip"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/scope"
)

// SuspectGroupMin is the fewest distinct names at one address and port,
// all served one certificate that covers none of them, that leaves their
// verdicts in doubt: the DNS answer may be a filter's block page. In the
// sweep that prompted this check, a resolver applying FortiGuard DNS
// filtering pointed 111 names at its block page; among the legitimate
// endpoints, the largest such group was 3 names (one CloudFront address, a
// certificate for another name), and most were 1 or 2. 10 leaves a wide
// margin on both sides. Shared CDN addresses whose certificates cover each
// name are never affected; a load balancer, ingress or platform serving
// its default certificate for 10 or more names is, and the reason says
// that it may be that. Listing the address in --scope keeps the verdicts.
const SuspectGroupMin = 10

// Grouper sits between pipeline.Run and the outputs. It holds back the
// records that could turn out to be in a suspect shared-certificate group,
// decides once every name planned at their address and port is in, and
// emits each record once, with its final status. So no record that ends up
// intercepted is ever emitted with a verdict first.
//
// Names are resolved before anything is probed, so how many names will be
// probed at each address and port is known from the plan. A record is held
// only if it could be in a group: it was probed with SNI, served a
// certificate that doesn't cover its name, at an address and port where at
// least SuspectGroupMin names are planned. Everything else goes straight
// through.
//
// Groups are decided only when the address is finished, not as soon as
// SuspectGroupMin mismatches are in: a later name served the same
// certificate could be covered by it, and then the certificate doesn't
// "cover none of them".
//
// Add and Flush must be called from one goroutine (Run's emit callback).
type Grouper struct {
	scope     scope.Set
	emit      func(model.Result)
	planned   map[netip.AddrPort]int // names planned at each address and port
	remaining map[netip.AddrPort]int // of those, not yet added
	held      map[netip.AddrPort][]model.Result
	// covered records the certificates that covered a name at each
	// address and port.
	covered map[netip.AddrPort]map[string]bool
	nHeld   int
}

// NewGrouper plans from jobs, the whole plan (address jobs may be left
// out: they have no SNI). emit receives every record, once.
func NewGrouper(jobs []Job, in scope.Set, emit func(model.Result)) *Grouper {
	g := &Grouper{
		scope: in, emit: emit,
		planned:   map[netip.AddrPort]int{},
		remaining: map[netip.AddrPort]int{},
		held:      map[netip.AddrPort][]model.Result{},
		covered:   map[netip.AddrPort]map[string]bool{},
	}
	for _, j := range jobs {
		if j.Endpoint.SNI == "" || !j.Endpoint.IP.IsValid() {
			continue
		}
		ap := j.Endpoint.Addr()
		g.planned[ap]++
		g.remaining[ap]++
	}
	return g
}

// Held is how many records are waiting for their address to finish.
func (g *Grouper) Held() int { return g.nHeld }

// Add takes one finished record.
func (g *Grouper) Add(r model.Result) {
	ap, named := recordAddr(r)
	if !named {
		g.emit(r)
		return
	}
	if mismatched(r) && g.planned[ap] >= SuspectGroupMin {
		g.held[ap] = append(g.held[ap], r)
		g.nHeld++
	} else {
		if coveredName(r) {
			if g.covered[ap] == nil {
				g.covered[ap] = map[string]bool{}
			}
			g.covered[ap][r.CertFingerprint()] = true
		}
		g.emit(r)
	}
	if g.remaining[ap] > 0 {
		if g.remaining[ap]--; g.remaining[ap] == 0 {
			g.release(ap)
		}
	}
}

// Flush emits what is still held: the run was cut short. A group that is
// already big enough is decided as usual. The rest can't be: more names
// served the same certificate might have made a group, so they are written
// as not assessed, never with the verdict of what may be a block page;
// inside --scope, where a group keeps its verdicts, they keep them too.
func (g *Grouper) Flush() {
	for ap := range g.held {
		g.release(ap)
	}
}

func (g *Grouper) release(ap netip.AddrPort) {
	unfinished := g.remaining[ap] > 0
	rs := g.held[ap]
	delete(g.held, ap)
	g.nHeld -= len(rs)
	byCert := map[string][]int{}
	var order []string
	for i, r := range rs {
		fp := r.CertFingerprint()
		if _, ok := byCert[fp]; !ok {
			order = append(order, fp)
		}
		byCert[fp] = append(byCert[fp], i)
	}
	inScope := g.scope.Contains(ap.Addr())
	for _, fp := range order {
		members := byCert[fp]
		suspect := len(members) >= SuspectGroupMin && !g.covered[ap][fp]
		for _, i := range members {
			r := rs[i]
			switch {
			case suspect:
				// A known block page's certificate only names the filter
				// of a group that is already suspect: any server can
				// put that name in a certificate, so on its own it is
				// no evidence.
				product, _ := assess.BlockPageCert(r.Cert.SubjectCN)
				ic := model.Interception{Kind: model.InterceptSharedCert, Names: len(members), Product: product}
				if inScope {
					// The operator's own device: the results stand.
					// The summary still names the group.
					r.Interception = &ic
				} else {
					r = intercept(r, ic)
				}
			case unfinished && !inScope && !g.covered[ap][fp]:
				// Inside --scope the verdicts would stand either way.
				r = undecided(r, g.planned[ap]-g.remaining[ap], g.planned[ap])
			}
			g.emit(r)
		}
	}
}

// undecided marks r, held when the run was cut short, as not assessed.
func undecided(r model.Result, in, planned int) model.Result {
	e := fmt.Sprintf("interrupted before every name at this address was probed (%d of %d); its certificate doesn't cover this name, so whether these names were sent to a DNS filter's block page wasn't decided", in, planned)
	r.Status, r.Error = model.StatusError, &e
	r.Assessment = assess.Assess(r)
	return r
}

func intercept(r model.Result, ic model.Interception) model.Result {
	r.Status, r.Interception = model.StatusIntercepted, &ic
	r.Assessment = assess.Assess(r)
	return r
}

// recordAddr is the address and port of a record probed with SNI.
func recordAddr(r model.Result) (netip.AddrPort, bool) {
	if r.SNI == nil || *r.SNI == "" {
		return netip.AddrPort{}, false
	}
	a, err := netip.ParseAddr(r.IP)
	if err != nil || r.Port <= 0 || r.Port > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, uint16(r.Port)), true
}

// mismatched: a completed probe served a certificate that doesn't cover
// the name sent.
func mismatched(r model.Result) bool {
	return r.Status == model.StatusOK && r.Cert != nil && r.Cert.CoversName != nil && *r.Cert.CoversName == model.No
}

func coveredName(r model.Result) bool {
	return r.Cert != nil && r.Cert.CoversName != nil && *r.Cert.CoversName == model.Yes
}
