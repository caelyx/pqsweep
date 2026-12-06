package target

import (
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

// An unbracketed IPv6 literal never carries a port, but one
// whose last group could be a port gets a warning.
func TestAmbiguousIPv6PortWarning(t *testing.T) {
	for in, want := range map[string]string{
		"2001:db8::1:443":       "[2001:db8::1]:443",
		"::1:8443":              "[::1]:8443",
		"fe80::1:9443":          "[fe80::1]:9443",
		"2001:db8::1":           "", // stripping the last group leaves "2001:db8:", not an address
		"2001:db8::1:0":         "", // 0 isn't a port
		"2001:db8::1:01bb":      "", // hex group
		"2001:db8::1:0443":      "", // not how anyone writes a port
		"2001:db8:0:0:0:0:1:80": "", // eight groups: can only be an address
		"[2001:db8::1]:443":     "", // bracketed: unambiguous
		"[2001:db8::1:443]":     "",
		"2001:db8::1:0/112":     "",
		"203.0.113.1:443":       "",
		"www.example.com:443":   "",
	} {
		tg, err := Parse(in)
		if err != nil {
			t.Fatalf("Parse(%q): %v", in, err)
		}
		w := Warnings([]model.Target{tg})
		switch {
		case want == "" && len(w) != 0:
			t.Errorf("%q: unexpected warning %q", in, w)
		case want != "" && (len(w) != 1 || !strings.Contains(w[0], want) || !strings.Contains(w[0], in)):
			t.Errorf("%q: warnings = %q; want one suggesting %s", in, w, want)
		}
		// The parse itself is unchanged: still the literal address, no port.
		if want != "" && (tg.Kind != model.KindAddrs || tg.Port != 0 || tg.Prefixes[0].Addr().String() != in) {
			t.Errorf("%q parsed as %+v; want the address as written, no port", in, tg)
		}
	}
	// A line number is named for targets from a file.
	ts, _ := ParseList(strings.NewReader("10.0.0.1\n2001:db8::1:443\n"))
	if w := Warnings(ts); len(w) != 1 || !strings.Contains(w[0], "line 2") {
		t.Errorf("file target: warnings = %q", w)
	}
}

// nmap's short range form isn't in the grammar, and must not be taken for
// a host name and sent to DNS.
func TestNmapStyleRangeIsRejected(t *testing.T) {
	for _, in := range []string{"10.0.0.1-254", "10.0.0.1-254:443", "2001:db8::1-ff", "10.0.0.1-"} {
		_, err := Parse(in)
		if err == nil || !strings.Contains(err.Error(), "CIDR") || !strings.Contains(err.Error(), "10.0.0.1-10.0.0.254") {
			t.Errorf("Parse(%q): err = %v; want a rejection pointing to the full form and CIDR", in, err)
		}
	}
	// Hyphenated names that merely start like an address are still names.
	for _, in := range []string{"10.0.0.1-5.example.com", "host-1.example.com", "10-0-0-1.example.com"} {
		if tg, err := Parse(in); err != nil || tg.Kind == model.KindAddrs {
			t.Errorf("Parse(%q) = %+v, %v; want a name", in, tg, err)
		}
	}
	if tg, err := Parse("10.0.0.1-10.0.0.254"); err != nil || tg.Kind != model.KindAddrs {
		t.Errorf("full range: %+v, %v", tg, err)
	}
}

// A UTF-8 byte-order mark at the start of a targets or scope file (some
// Windows editors write one) isn't part of the first target.
func TestParseListIgnoresALeadingBOM(t *testing.T) {
	ts, errs := ParseList(strings.NewReader("\xef\xbb\xbf10.0.0.1\nwww.example.com\n"))
	if len(errs) != 0 || len(ts) != 2 || ts[0].Input != "10.0.0.1" || ts[0].Kind != model.KindAddrs || ts[0].Line != 1 {
		t.Errorf("targets = %+v, errs = %v", ts, errs)
	}
	// Also when the first line is a comment or blank.
	ts, errs = ParseList(strings.NewReader("\xef\xbb\xbf# our ranges\n10.0.0.0/24\n"))
	if len(errs) != 0 || len(ts) != 1 {
		t.Errorf("BOM before a comment: targets = %+v, errs = %v", ts, errs)
	}
	// Only at the very start.
	if _, errs := ParseList(strings.NewReader("10.0.0.1\n\xef\xbb\xbf10.0.0.2\n")); len(errs) != 1 {
		t.Errorf("a BOM on line 2 isn't a byte-order mark: errs = %v", errs)
	}
}

// One endpoint is "1 endpoint".
func TestLimitMessageIsSingularForOneEndpoint(t *testing.T) {
	tg, err := Parse("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	err = CheckLimits([]model.Target{tg}, []uint16{443}, 0, false)
	if err == nil || !strings.Contains(err.Error(), "brings the total to 1 endpoint (") {
		t.Errorf("got %v", err)
	}
}
