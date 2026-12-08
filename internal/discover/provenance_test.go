package discover

import (
	"context"
	"slices"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

// Each name's lookup goes to one resolver, and the lookup says which, so a
// record can say who answered it.
func TestEachLookupIsPinnedToOneResolverAndNamesIt(t *testing.T) {
	a := fakedns.Start(t, fakedns.Zone{"www.example.test": {A: []string{"192.0.2.1"}, AAAA: []string{"2001:db8::1"}}})
	b := fakedns.Start(t, fakedns.Zone{"www.example.test": {A: []string{"192.0.2.2"}, AAAA: []string{"2001:db8::2"}}})
	r := NewResolver([]string{a.Addr, b.Addr}, true, 4)
	seen := map[string]bool{}
	for range 8 {
		l := r.Resolve(context.Background(), "www.example.test")
		want := map[string][]string{a.Addr: {"192.0.2.1", "2001:db8::1"}, b.Addr: {"192.0.2.2", "2001:db8::2"}}[l.Resolver]
		if want == nil || !slices.Equal(l.Addrs, addrs(want...)) {
			t.Fatalf("lookup by %q got %v; want one resolver's answers only", l.Resolver, l.Addrs)
		}
		seen[l.Resolver] = true
	}
	if len(seen) != 2 {
		t.Errorf("resolvers used: %v; want both, in turn", seen)
	}
}

// A resolver that fails a lookup gets one retry on the next; the lookup
// names the one that answered. NXDOMAIN is an answer, not a failure.
func TestFailedLookupIsRetriedOnTheNextResolver(t *testing.T) {
	bad := fakedns.Start(t, fakedns.Zone{"www.example.test": {ServFail: true}})
	good := fakedns.Start(t, fakedns.Zone{"www.example.test": {A: []string{"192.0.2.2"}}})
	r := NewResolver([]string{bad.Addr, good.Addr}, false, 4)
	for range 4 {
		l := r.Resolve(context.Background(), "www.example.test")
		if l.Status != "" || l.Resolver != good.Addr {
			t.Fatalf("got %+v; want the good resolver's answer", l)
		}
	}
	l := r.Resolve(context.Background(), "missing.example.test")
	if l.Status != model.StatusNXDomain || l.Resolver == "" {
		t.Errorf("got %+v; want NXDOMAIN from a named resolver", l)
	}
}

func TestSystemResolverIsNamedSystem(t *testing.T) {
	r := NewResolver(nil, false, 1)
	if r.Name() != "system" {
		t.Errorf("Name() = %q", r.Name())
	}
}
