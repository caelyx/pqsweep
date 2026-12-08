package pipeline

import (
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/discover"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/scope"
)

// madeUpChecks is what lookups of made-up names showed: whether the
// resolver answers names that can't exist anywhere, and whether names
// that don't exist under each enumerated domain still resolve.
type madeUpChecks struct {
	// everything holds the answer for a made-up top-level name; empty if
	// it got none, as it should.
	everything []netip.Addr
	// wildcard holds, for each enumerated domain, the answer for a
	// made-up name under it; absent if none.
	wildcard map[string][]netip.Addr
}

// randomLabel is 20 random lower-case letters. As a top-level domain it
// can't exist; under a domain it is as good as certain not to.
func randomLabel() string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 20)
	rand.Read(b) // never returns an error
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return string(b)
}

// checkMadeUpNames looks up one made-up top-level name, and one made-up
// name under each enumerated domain: a handful of lookups per run. Their
// failures say nothing either way, and are ignored.
func checkMadeUpNames(ctx context.Context, o NameOptions, domains []string) madeUpChecks {
	label := o.MadeUpLabel
	if label == nil {
		label = randomLabel
	}
	c := madeUpChecks{wildcard: map[string][]netip.Addr{}}
	if l := o.Resolver.Resolve(ctx, label()); l.Status == "" {
		c.everything = l.Addrs
	}
	for _, d := range domains {
		if l := o.Resolver.Resolve(ctx, label()+"."+d); l.Status == "" && len(l.Addrs) > 0 {
			c.wildcard[d] = l.Addrs
		}
	}
	return c
}

// interception is the evidence, if any, that a name's answer a is a
// substitute: the unspecified address (a sinkhole filter's answer, and a
// connection there reaches the scanning machine), a known block-page
// address (inside --scope or not: the name was sent to a block page), or
// the answer the resolver gives for names that can't exist (unless a is
// inside --scope, where the device answering is the operator's own).
func (c madeUpChecks) interception(a netip.Addr, in scope.Set) *model.Interception {
	if a.Unmap().IsUnspecified() {
		return &model.Interception{Kind: model.InterceptSinkhole}
	}
	if product, ok := assess.BlockPageAddr(a); ok {
		return &model.Interception{Kind: model.InterceptAddrSignature, Product: product}
	}
	if slices.Contains(c.everything, a) && !in.Contains(a) {
		return &model.Interception{Kind: model.InterceptAnswersEverything}
	}
	return nil
}

// onlyWildcard reports whether every address l found is one that made-up
// names under domain, or anywhere, get too.
func (c madeUpChecks) onlyWildcard(domain string, l discover.Lookup) bool {
	w := append(slices.Clone(c.wildcard[domain]), c.everything...)
	if len(w) == 0 || l.Status != "" || len(l.Addrs) == 0 {
		return false
	}
	for _, a := range l.Addrs {
		if !slices.Contains(w, a) {
			return false
		}
	}
	return true
}

// warn tells the operator what the checks found. dropped counts, by
// domain, the dnsx names left out because they resolve only where
// made-up names do.
func (c madeUpChecks) warn(o NameOptions, dropped map[string]int) {
	if o.Warn == nil {
		return
	}
	if len(c.everything) > 0 {
		s := "the resolver answered a made-up name that can't exist with " + joinAddrs(c.everything) + ": it answers names that don't exist, so names that resolve there are reported as intercepted and not probed"
		if allIn(c.everything, o.Scope) {
			s = "the resolver answered a made-up name that can't exist with " + joinAddrs(c.everything) + ": it answers names that don't exist, but that is inside --scope, so names that resolve there are probed as usual"
		}
		o.Warn(s)
	}
	for _, d := range slices.Sorted(maps.Keys(dropped)) {
		if _, ok := c.wildcard[d]; ok {
			continue // said with the domain's own warning, below
		}
		s := fmt.Sprintf("%d names found only by dnsx under %s resolve only to the answer the resolver gives for names that can't exist, and were dropped", dropped[d], d)
		if dropped[d] == 1 {
			s = fmt.Sprintf("1 name found only by dnsx under %s resolves only to the answer the resolver gives for names that can't exist, and was dropped", d)
		}
		o.Warn(s)
	}
	for _, d := range slices.Sorted(maps.Keys(c.wildcard)) {
		w := c.wildcard[d]
		if len(c.everything) > 0 && subset(w, c.everything) && dropped[d] == 0 {
			continue // the warning above covers it
		}
		s := fmt.Sprintf("names under %s that don't exist still resolve (to %s): enumerated names resolving there may not exist", d, joinAddrs(w))
		switch n := dropped[d]; n {
		case 0:
		case 1:
			s += "; 1 name found only by dnsx resolves only there and was dropped"
		default:
			s += fmt.Sprintf("; %d names found only by dnsx resolve only there and were dropped", n)
		}
		o.Warn(s)
	}
}

func joinAddrs(as []netip.Addr) string {
	ss := make([]string, len(as))
	for i, a := range as {
		ss[i] = a.String()
	}
	return strings.Join(ss, ", ")
}

func allIn(as []netip.Addr, in scope.Set) bool {
	for _, a := range as {
		if !in.Contains(a) {
			return false
		}
	}
	return true
}

func subset(as, of []netip.Addr) bool {
	for _, a := range as {
		if !slices.Contains(of, a) {
			return false
		}
	}
	return true
}
