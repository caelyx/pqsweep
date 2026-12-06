package target

import (
	"strings"
	"testing"
)

// Name targets count towards --max-hosts, one address per name before
// resolution.
func TestCheckLimitsCountsNameTargets(t *testing.T) {
	ts := mustParse(t, "h1.example.test", "h2.example.test")
	ports := []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	err := CheckLimits(ts, ports, 5, false)
	if err == nil || !strings.Contains(err.Error(), "h1.example.test") || !strings.Contains(err.Error(), "--max-hosts 5") {
		t.Errorf("2 names x 10 ports with max 5: error = %v", err)
	}
	if err := CheckLimits(ts, ports, 20, false); err != nil {
		t.Errorf("2 names x 10 ports with max 20: %v", err)
	}
	if err := CheckLimits(mustParse(t, "h1.example.test:8443", "h2.example.test:8443"), ports, 2, false); err != nil {
		t.Errorf("explicit ports count once: %v", err)
	}
	if err := CheckLimits(ts, ports, 5, true); err != nil {
		t.Errorf("--force: %v", err)
	}
}
