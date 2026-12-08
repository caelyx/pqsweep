package pipeline

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/caelyx/pqsweep/internal/discover"
	"github.com/caelyx/pqsweep/internal/model"
)

// askingResolver is fakeResolver that counts lookups by name.
type askingResolver struct {
	fakeResolver
	mu    sync.Mutex
	asked map[string]int
}

func (c *askingResolver) Resolve(ctx context.Context, host string) discover.Lookup {
	c.mu.Lock()
	if c.asked == nil {
		c.asked = map[string]int{}
	}
	c.asked[host]++
	c.mu.Unlock()
	return c.fakeResolver.Resolve(ctx, host)
}

// sourcedEnumerator returns names with their own sources (dnsx or
// subfinder).
type sourcedEnumerator map[string][]discover.Name

func (s sourcedEnumerator) Enumerate(_ context.Context, domain string) ([]discover.Name, error) {
	return s[domain], nil
}

// madeUp is the fixed label the tests' made-up names use.
func madeUp() string { return "nxcheck" }

type warnings struct{ msgs []string }

func (w *warnings) warn(s string) { w.msgs = append(w.msgs, s) }
func (w *warnings) all() string   { return strings.Join(w.msgs, "\n") }

// A resolver that answers a name that can't exist answers everything:
// names resolving to that answer are intercepted, not probed, unless the
// address is inside --scope.
func TestResolverThatAnswersEverything(t *testing.T) {
	res := &askingResolver{fakeResolver: fakeResolver{
		"nxcheck":          lookup("203.0.113.9"),
		"a.example.org":    lookup("203.0.113.9"),
		"b.example.org":    lookup("198.51.100.1"),
		"dual.example.org": lookup("198.51.100.2", "2001:db8::9"),
		"nxcheck.example":  lookup("2001:db8::9"),
	}}
	res.fakeResolver["nxcheck"] = lookup("203.0.113.9", "2001:db8::9")
	var w warnings
	jobs, err := PlanNames(context.Background(), targets(t, "a.example.org", "b.example.org", "dual.example.org"), NameOptions{
		Resolver: res, Ports: []uint16{443}, Scope: scopeOf(t, "10.0.0.0/8"), MadeUpLabel: madeUp, Warn: w.warn,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	a := m["a.example.org 203.0.113.9 443"].Base
	if a.Status != model.StatusIntercepted || a.Interception == nil || a.Interception.Kind != model.InterceptAnswersEverything {
		t.Errorf("a: %s %+v", a.Status, a.Interception)
	}
	if b := m["b.example.org 198.51.100.1 443"].Base; b.Status != "" {
		t.Errorf("b: %s, want probed", b.Status)
	}
	// IPv4 and IPv6 answers are judged apart.
	if d := m["dual.example.org 198.51.100.2 443"].Base; d.Status != "" {
		t.Errorf("dual v4: %s, want probed", d.Status)
	}
	if d := m["dual.example.org 2001:db8::9 443"].Base; d.Status != model.StatusIntercepted {
		t.Errorf("dual v6: %s, want intercepted", d.Status)
	}
	if want := "the resolver answered a made-up name that can't exist with 203.0.113.9, 2001:db8::9: it answers names that don't exist, so names that resolve there are reported as intercepted and not probed"; !strings.Contains(w.all(), want) {
		t.Errorf("warnings:\n%s\nwant %q", w.all(), want)
	}
	if res.asked["nxcheck"] != 1 || len(res.asked) != 4 {
		t.Errorf("lookups: %v; want the three names and one made-up name", res.asked)
	}

	// Inside --scope, the device answering is the operator's own.
	w = warnings{}
	jobs, _ = PlanNames(context.Background(), targets(t, "a.example.org"), NameOptions{
		Resolver: res, Ports: []uint16{443}, Scope: scopeOf(t, "203.0.113.0/24", "2001:db8::/32"), MadeUpLabel: madeUp, Warn: w.warn,
	})
	if a := byKey(t, jobs)["a.example.org 203.0.113.9 443"].Base; a.Status != "" {
		t.Errorf("in scope: %s, want probed", a.Status)
	}
	if !strings.Contains(w.all(), "inside --scope, so names that resolve there are probed as usual") {
		t.Errorf("warnings:\n%s", w.all())
	}
}

// Wildcard DNS (or a hijacking resolver) under an enumerated domain: a
// warning, and dnsx's guesses that resolve only there are dropped, since
// resolving is all that made them look real.
func TestMadeUpNameUnderAnEnumeratedDomain(t *testing.T) {
	res := &askingResolver{fakeResolver: fakeResolver{
		"example.com":         lookup("192.0.2.20"),
		"nxcheck.example.com": lookup("192.0.2.9"),
		"sub.example.com":     lookup("192.0.2.9"),
		"guess.example.com":   lookup("192.0.2.9"),
		"real.example.com":    lookup("192.0.2.21"),
	}}
	enum := sourcedEnumerator{"example.com": {
		{Host: "sub.example.com", Source: model.SourceSubfinder},
		{Host: "guess.example.com", Source: model.SourceDNSX},
		{Host: "real.example.com", Source: model.SourceDNSX},
	}}
	var w warnings
	jobs, err := PlanNames(context.Background(), targets(t, "example.com"), NameOptions{
		Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "192.0.2.0/24"), MadeUpLabel: madeUp, Warn: w.warn,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	if _, ok := m["guess.example.com 192.0.2.9 443"]; ok {
		t.Error("dnsx's guess at the wildcard address was kept")
	}
	for _, k := range []string{"sub.example.com 192.0.2.9 443", "real.example.com 192.0.2.21 443", "example.com 192.0.2.20 443"} {
		if j, ok := m[k]; !ok || j.Base.Status != "" {
			t.Errorf("%s: %+v (present %v); want probed", k, j.Base.Status, ok)
		}
	}
	want := "names under example.com that don't exist still resolve (to 192.0.2.9): enumerated names resolving there may not exist; 1 name found only by dnsx resolves only there and was dropped"
	if !strings.Contains(w.all(), want) {
		t.Errorf("warnings:\n%s\nwant %q", w.all(), want)
	}
	if res.asked["nxcheck.example.com"] != 1 || res.asked["nxcheck"] != 1 {
		t.Errorf("lookups: %v", res.asked)
	}
}

// A name whose answer is a known block-page address is intercepted and
// not probed, inside --scope or not.
func TestBlockPageAddressIsInterceptedAtPlanning(t *testing.T) {
	res := fakeResolver{"blocked.example.org": lookup("208.91.112.55")}
	for _, sc := range []string{"10.0.0.0/8", "208.91.112.0/24"} {
		jobs, err := PlanNames(context.Background(), targets(t, "blocked.example.org"), NameOptions{
			Resolver: res, Ports: []uint16{443}, Scope: scopeOf(t, sc), MadeUpLabel: madeUp,
		})
		if err != nil {
			t.Fatal(err)
		}
		b := byKey(t, jobs)["blocked.example.org 208.91.112.55 443"].Base
		if b.Status != model.StatusIntercepted || b.Interception == nil || b.Interception.Kind != model.InterceptAddrSignature ||
			b.Interception.Product != "FortiGuard DNS filter" {
			t.Errorf("scope %s: %s %+v", sc, b.Status, b.Interception)
		}
	}
}

// A DNS answer of the unspecified address (0.0.0.0 or ::, also in its
// IPv4-mapped form) is how sinkhole filters block a name. A connection
// there reaches the scanning machine, so it is never probed, for any
// name, inside --scope or not.
func TestUnspecifiedAnswerIsInterceptedAtPlanning(t *testing.T) {
	res := fakeResolver{
		"ads.example.org":    lookup("0.0.0.0"),
		"v6.example.org":     lookup("::"),
		"mapped.example.org": lookup("::ffff:0.0.0.0"),
		"example.org":        lookup("198.51.100.1"),
		"sub.example.org":    lookup("0.0.0.0"),
	}
	enum := &fakeEnumerator{names: map[string][]string{"example.org": {"sub.example.org"}}}
	for _, sc := range []string{"10.0.0.0/8", "0.0.0.0/8"} {
		for _, include := range []bool{false, true} {
			jobs, err := PlanNames(context.Background(), targets(t, "ads.example.org", "v6.example.org", "mapped.example.org", "example.org"), NameOptions{
				Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, sc, "::/128"), IncludeOutOfScope: include, MadeUpLabel: madeUp,
			})
			if err != nil {
				t.Fatal(err)
			}
			m := byKey(t, jobs)
			for _, k := range []string{"ads.example.org 0.0.0.0 443", "v6.example.org :: 443", "mapped.example.org ::ffff:0.0.0.0 443", "sub.example.org 0.0.0.0 443"} {
				b, ok := m[k]
				if !ok || b.Base.Status != model.StatusIntercepted || b.Base.Interception == nil || b.Base.Interception.Kind != model.InterceptSinkhole {
					t.Errorf("scope %s, include %v, %s: %v %s %+v", sc, include, k, keys(m), b.Base.Status, b.Base.Interception)
				}
			}
			if ProbeCount(jobs) != 1 {
				t.Errorf("scope %s, include %v: %d probes, want only example.org's", sc, include, ProbeCount(jobs))
			}
		}
	}
}

// With nothing to resolve, nothing is looked up.
func TestNoMadeUpLookupsWithoutNames(t *testing.T) {
	res := &askingResolver{fakeResolver: fakeResolver{}}
	if _, err := PlanNames(context.Background(), targets(t, "203.0.113.0/30"), NameOptions{Resolver: res, Ports: []uint16{443}, MadeUpLabel: madeUp}); err != nil {
		t.Fatal(err)
	}
	if len(res.asked) != 0 {
		t.Errorf("lookups: %v", res.asked)
	}
}

// The default made-up label is random lower-case letters, long enough that
// it can't be a real top-level domain.
func TestDefaultMadeUpLabel(t *testing.T) {
	a, b := randomLabel(), randomLabel()
	if len(a) != 20 || a == b || strings.Trim(a, "abcdefghijklmnopqrstuvwxyz") != "" {
		t.Errorf("labels %q and %q", a, b)
	}
}

// A resolver that answers everything would make every word in --active's
// wordlist look real: dnsx's guesses at that answer are dropped too.
func TestDNSXGuessesAtTheAnswerForEverythingAreDropped(t *testing.T) {
	res := fakeResolver{
		"nxcheck": lookup("203.0.113.9"),
		// The made-up name under the domain failed (NXDOMAIN by default
		// here), as one lookup can: the answer for everything still counts.
		"example.com":       lookup("203.0.113.9"),
		"word1.example.com": lookup("203.0.113.9"),
		"word2.example.com": lookup("203.0.113.9"),
	}
	enum := sourcedEnumerator{"example.com": {
		{Host: "word1.example.com", Source: model.SourceDNSX},
		{Host: "word2.example.com", Source: model.SourceDNSX},
	}}
	var w warnings
	jobs, err := PlanNames(context.Background(), targets(t, "example.com"), NameOptions{
		Resolver: res, Enumerator: enum, Ports: []uint16{443}, Scope: scopeOf(t, "10.0.0.0/8"), MadeUpLabel: madeUp, Warn: w.warn,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(t, jobs)
	if len(m) != 1 || m["example.com 203.0.113.9 443"].Base.Status != model.StatusIntercepted {
		t.Errorf("jobs %v; want only the typed apex, intercepted", keys(m))
	}
	if !strings.Contains(w.all(), "2 names found only by dnsx under example.com resolve only to the answer the resolver gives for names that can't exist, and were dropped") {
		t.Errorf("warnings:\n%s", w.all())
	}
}
