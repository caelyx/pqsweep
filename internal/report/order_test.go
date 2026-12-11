package report

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

// hostOrder sorts rows that share a tier and port and returns the host of
// each, in order: the name if there is one, otherwise the IP.
func hostOrder(hosts ...string) []string {
	rs := make([]model.Result, len(hosts))
	for i, h := range hosts {
		if _, err := netip.ParseAddr(h); err == nil {
			rs[i] = model.Result{IP: h, Port: 443}
		} else {
			rs[i] = model.Result{FQDN: ptr(h), IP: "192.0.2.1", Port: 443}
		}
	}
	sortResults(rs, OrderBest)
	got := make([]string, len(rs))
	for i, r := range rs {
		got[i] = fqdn(r)
		if got[i] == "" {
			got[i] = r.IP
		}
	}
	return got
}

func TestNamesSortByTheirRightmostLabelFirst(t *testing.T) {
	got := hostOrder("a.a.a.a.edu", "a.b.c.d.com", "d.c.b.a.com")
	want := []string{"d.c.b.a.com", "a.b.c.d.com", "a.a.a.a.edu"}
	if !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}

func TestADomainSortsBeforeItsSubdomains(t *testing.T) {
	got := hostOrder("www.example.com", "zzz.example.com", "example.com", "a.www.example.com", "example.net", "aexample.com")
	want := []string{"aexample.com", "example.com", "www.example.com", "a.www.example.com", "zzz.example.com", "example.net"}
	if !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}

func TestATrailingDotDoesNotChangeANamesPlace(t *testing.T) {
	got := hostOrder("b.example.com.", "a.example.com", "c.example.com")
	want := []string{"a.example.com", "b.example.com.", "c.example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}

func TestAddressesSortNumericallyAfterNames(t *testing.T) {
	got := hostOrder("10.123.0.1", "2001:db8::10", "10.24.0.1", "www.example.com", "9.255.255.255", "2001:db8::9")
	want := []string{"www.example.com", "9.255.255.255", "10.24.0.1", "10.123.0.1", "2001:db8::9", "2001:db8::10"}
	if !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}
