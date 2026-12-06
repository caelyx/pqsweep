package target

import (
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

func mustParse(t *testing.T, ss ...string) []model.Target {
	t.Helper()
	out := make([]model.Target, len(ss))
	for i, s := range ss {
		tg, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		out[i] = tg
	}
	return out
}

// CheckLimits443 checks limits with the default port list.
func CheckLimits443(ts []model.Target, max uint64, force bool) error {
	return CheckLimits(ts, []uint16{443}, max, force)
}

// --max-hosts counts endpoints, addresses × ports.
func TestCheckLimitsCountsEndpoints(t *testing.T) {
	ts := mustParse(t, "10.0.0.0/24", "10.0.1.1:8443")
	ports := make([]uint16, 0, 1024)
	for p := 1; p <= 1024; p++ {
		ports = append(ports, uint16(p))
	}
	err := CheckLimits(ts, ports, DefaultMaxHosts, false)
	if err == nil || !strings.Contains(err.Error(), "endpoints") {
		t.Errorf("256 addresses x 1024 ports: error = %v, want an endpoint-count error", err)
	}
	// An explicit port counts once, whatever --ports says.
	if err := CheckLimits(mustParse(t, "10.0.1.1:8443"), ports, 1, false); err != nil {
		t.Errorf("one address with an explicit port: %v", err)
	}
	if err := CheckLimits(ts, ports, DefaultMaxHosts, true); err != nil {
		t.Errorf("--force: %v", err)
	}
}

func TestCheckLimitsCountsTotalAcrossTargets(t *testing.T) {
	ts := mustParse(t, "www.example.com", "10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24")

	// The name counts as one address.
	if err := CheckLimits(ts, []uint16{443}, 769, false); err != nil {
		t.Errorf("769 endpoints with max 769: unexpected error %v", err)
	}
	err := CheckLimits(ts, []uint16{443}, 600, false)
	if err == nil {
		t.Fatal("769 endpoints with max 600: expected error")
	}
	// The error names the target that pushed the total over the limit.
	if !strings.Contains(err.Error(), "10.0.2.0/24") || !strings.Contains(err.Error(), "--force") {
		t.Errorf("error %q should name 10.0.2.0/24 and mention --force", err)
	}
	if err := CheckLimits(ts, []uint16{443}, 600, true); err != nil {
		t.Errorf("--force: unexpected error %v", err)
	}
}

func TestCheckLimitsDefaultAllowsExactlyASlash16(t *testing.T) {
	if err := CheckLimits443(mustParse(t, "10.1.0.0/16"), DefaultMaxHosts, false); err != nil {
		t.Errorf("/16 at default max: unexpected error %v", err)
	}
	if err := CheckLimits443(mustParse(t, "10.1.0.0/16", "10.2.0.1"), DefaultMaxHosts, false); err == nil {
		t.Error("/16 + 1 at default max: expected error")
	}
}

func TestCheckLimitsRefusesWideIPv6Prefixes(t *testing.T) {
	if err := CheckLimits443(mustParse(t, "2001:db8::/112"), DefaultMaxHosts, false); err != nil {
		t.Errorf("/112: unexpected error %v", err)
	}
	err := CheckLimits443(mustParse(t, "2001:db8::/111"), 1<<40, false)
	if err == nil || !strings.Contains(err.Error(), "/112") || !strings.Contains(err.Error(), "2001:db8::/111") {
		t.Errorf("/111: error = %v, want one naming the target and /112", err)
	}
	// Ranges are checked through their prefixes too.
	if err := CheckLimits443(mustParse(t, "2001:db8::-2001:db8::1:ffff"), 1<<40, false); err == nil {
		t.Error("IPv6 range wider than /112: expected error")
	}
	// --force lifts both limits, and huge counts mustn't overflow.
	if err := CheckLimits443(mustParse(t, "2001:db8::/32", "::/0"), DefaultMaxHosts, true); err != nil {
		t.Errorf("--force: unexpected error %v", err)
	}
}
