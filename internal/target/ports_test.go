package target

import (
	"slices"
	"strings"
	"testing"
)

func TestParsePorts(t *testing.T) {
	cases := []struct {
		in   string
		want []uint16
	}{
		{"443", []uint16{443}},
		{"443,8443,9000-9002", []uint16{443, 8443, 9000, 9001, 9002}},
		{" 443 , 8443 ", []uint16{443, 8443}},
		{"443,443,440-443", []uint16{443, 440, 441, 442}}, // de-duplicated, first-seen order
		{"1,65535", []uint16{1, 65535}},
	}
	for _, c := range cases {
		got, err := ParsePorts(c.in)
		if err != nil {
			t.Errorf("ParsePorts(%q): unexpected error %v", c.in, err)
			continue
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("ParsePorts(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestParsePortsRejectsInvalid(t *testing.T) {
	for _, in := range []string{"", "0", "65536", "10-5", "abc", "443,", "1-2-3", "-443", "443-"} {
		if got, err := ParsePorts(in); err == nil {
			t.Errorf("ParsePorts(%q) = %v, expected error", in, got)
		}
	}
	if _, err := ParsePorts("443,,8443"); err == nil || !strings.Contains(err.Error(), "empty") || strings.Contains(err.Error(), "':'") {
		t.Errorf("ParsePorts(443,,8443) error = %v, want one about an empty entry", err)
	}
}
