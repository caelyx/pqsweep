package scope

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/target"
)

func parse(t *testing.T, ss ...string) []model.Target {
	t.Helper()
	targets, errs := target.ParseList(strings.NewReader(strings.Join(ss, "\n")))
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	return targets
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestContainsScopeEntriesAndDirectTargets(t *testing.T) {
	scopeEntries := parse(t, "203.0.113.0/24", "10.0.0.10-10.0.0.20", "2001:db8::1")
	direct := parse(t, "198.51.100.7", "www.example.com", "192.0.2.0/30:8443")

	s, err := Build(scopeEntries, direct)
	if err != nil {
		t.Fatal(err)
	}

	in := []string{
		"203.0.113.0", "203.0.113.255", "10.0.0.10", "10.0.0.20", "2001:db8::1",
		"198.51.100.7",     // a direct IP target is in scope
		"192.0.2.3",        // a direct CIDR target is in scope, whatever its port
		"::ffff:10.0.0.15", // IPv4-mapped form of an in-scope IPv4 address
	}
	out := []string{"203.0.114.0", "10.0.0.9", "10.0.0.21", "2001:db8::2", "198.51.100.8", "192.0.2.4"}
	for _, a := range in {
		if !s.Contains(addr(a)) {
			t.Errorf("Contains(%s) = false, want true", a)
		}
	}
	for _, a := range out {
		if s.Contains(addr(a)) {
			t.Errorf("Contains(%s) = true, want false", a)
		}
	}
}

func TestEmptyScopeContainsNothing(t *testing.T) {
	s, err := Build(nil, parse(t, "www.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Contains(addr("203.0.113.1")) {
		t.Error("a scope built only from names must be empty")
	}
	var zero Set
	if zero.Contains(addr("203.0.113.1")) {
		t.Error("the zero Set must be empty and usable")
	}
}

func TestScopeEntriesMustBeBareAddresses(t *testing.T) {
	cases := map[string]string{ // scope line -> substring expected in the error
		"www.example.com":    "address",
		"example.com":        "address",
		"203.0.113.0/24:443": "port",
	}
	for line, want := range cases {
		entries := parse(t, "198.51.100.0/24", line)
		_, err := Build(entries, nil)
		if err == nil {
			t.Errorf("scope entry %q: expected error", line)
			continue
		}
		if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "line 2") {
			t.Errorf("scope entry %q: error %q should mention %q and line 2", line, err, want)
		}
	}
}
