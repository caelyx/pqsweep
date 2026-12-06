package target

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func TestParseAddressForms(t *testing.T) {
	cases := []struct {
		in   string
		want []netip.Prefix
		port uint16
	}{
		{"203.0.113.10", prefixes("203.0.113.10/32"), 0},
		{"2001:db8::1", prefixes("2001:db8::1/128"), 0},
		{"203.0.113.0/24", prefixes("203.0.113.0/24"), 0},
		{"203.0.113.5/24", prefixes("203.0.113.0/24"), 0}, // host bits masked
		{"10.0.0.0-10.0.0.255", prefixes("10.0.0.0/24"), 0},
		{"10.0.0.1-10.0.0.6", prefixes("10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"), 0},
		{"2001:db8::-2001:db8::ff", prefixes("2001:db8::/120"), 0},
		{"10.0.0.7-10.0.0.7", prefixes("10.0.0.7/32"), 0},
		{"203.0.113.10:8443", prefixes("203.0.113.10/32"), 8443},
		{"[2001:db8::1]:443", prefixes("2001:db8::1/128"), 443},
		{"[2001:db8::/120]:8443", prefixes("2001:db8::/120"), 8443},
		{"203.0.113.0/24:8443", prefixes("203.0.113.0/24"), 8443},
		{"10.0.0.1-10.0.0.6:443", prefixes("10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"), 443},
		{"::ffff:203.0.113.10", prefixes("203.0.113.10/32"), 0}, // IPv4-mapped is unmapped
		{"::ffff:10.0.0.0/120", prefixes("10.0.0.0/24"), 0},     // so are IPv4-mapped prefixes
	}
	for _, c := range cases {
		got, err := Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q): unexpected error: %v", c.in, err)
			continue
		}
		if got.Kind != model.KindAddrs || !slices.Equal(got.Prefixes, c.want) || got.Port != c.port || got.Input != c.in {
			t.Errorf("Parse(%q) = %+v, want addrs %v port %d", c.in, got, c.want, c.port)
		}
	}
}

func TestParseNameForms(t *testing.T) {
	cases := []struct {
		in   string
		kind model.TargetKind
		name string
		port uint16
	}{
		{"www.example.com", model.KindFQDN, "www.example.com", 0},
		{"WWW.Example.COM.", model.KindFQDN, "www.example.com", 0},
		{"example.com", model.KindDomain, "example.com", 0},
		{"example.com.au", model.KindDomain, "example.com.au", 0},
		{"www.example.com.au", model.KindFQDN, "www.example.com.au", 0},
		{"example.gov.au", model.KindDomain, "example.gov.au", 0},
		{"www.health.gov.au", model.KindFQDN, "www.health.gov.au", 0},
		{"bücher.de", model.KindDomain, "xn--bcher-kva.de", 0},
		{"xn--bcher-kva.de", model.KindDomain, "xn--bcher-kva.de", 0},
		// Only registrable domains under ICANN suffixes are enumerated;
		// internal and private names are hosts.
		{"bücher.example", model.KindFQDN, "xn--bcher-kva.example", 0},
		{"nas.lan", model.KindFQDN, "nas.lan", 0},
		{"fileserver.local", model.KindFQDN, "fileserver.local", 0},
		{"host.internal", model.KindFQDN, "host.internal", 0},
		{"printer.home.arpa", model.KindFQDN, "printer.home.arpa", 0},
		{"foo.github.io", model.KindFQDN, "foo.github.io", 0},
		{"domain:nas.lan", model.KindDomain, "nas.lan", 0},
		// Valid DNS names the IDNA rules would reject.
		{"r3---sn-abc.googlevideo.com", model.KindFQDN, "r3---sn-abc.googlevideo.com", 0},
		{"web_01.corp.example.com", model.KindFQDN, "web_01.corp.example.com", 0},
		{"www.Bücher.de", model.KindFQDN, "www.xn--bcher-kva.de", 0},
		{"www.example.com:8443", model.KindFQDN, "www.example.com", 8443},
		{"example.com:443", model.KindDomain, "example.com", 443},
		{"domain:corp.example.com", model.KindDomain, "corp.example.com", 0},
		{"DOMAIN:Corp.Example.com", model.KindDomain, "corp.example.com", 0},
		{"host:example.com", model.KindFQDN, "example.com", 0},
		{"host:example.com:8443", model.KindFQDN, "example.com", 8443},
		{"intranet", model.KindFQDN, "intranet", 0},
		{"intranet:8443", model.KindFQDN, "intranet", 8443},
	}
	for _, c := range cases {
		got, err := Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q): unexpected error: %v", c.in, err)
			continue
		}
		if got.Kind != c.kind || got.Name != c.name || got.Port != c.port || got.Input != c.in {
			t.Errorf("Parse(%q) = kind %v name %q port %d, want kind %v name %q port %d",
				c.in, got.Kind, got.Name, got.Port, c.kind, c.name, c.port)
		}
	}
}

func TestParseRejectsInvalidTargets(t *testing.T) {
	cases := map[string]string{ // input -> substring expected in the error
		"":                            "empty",
		"10.0.0.5-10.0.0.1":           "start",
		"10.0.0.1-2001:db8::1":        "family",
		"203.0.113.0/33":              "prefix",
		"example.com:0":               "port",
		"example.com:65536":           "port",
		"example.com:http":            "port",
		"example.com:":                "port",
		"com.au":                      "public suffix",
		"com":                         "public suffix",
		"domain:com.au":               "public suffix",
		"host:203.0.113.1":            "name",
		"domain:10.0.0.0/8":           "name",
		"exa mple.com":                "one target per line",
		"a.example.com,b.example.com": "one target per line",
		"https://www.example.com":     "URL",
		"-bad.example.com":            "name",
		"bad-.example.com":            "name",
		"10.0.0.1-10.0.0":             "name",
		"1.2.3":                       "name",
		"fe80::1%en0":                 "zone",
		"a..example.com":              "name",
		// A prefix applies only before a name, so this is the name "host" on
		// port 443, and .host is a gTLD.
		"host:443": "public suffix",
	}
	for in, want := range cases {
		_, err := Parse(in)
		if err == nil {
			t.Errorf("Parse(%q): expected error containing %q, got nil", in, want)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q): error %q doesn't mention %q", in, err, want)
		}
	}
}
