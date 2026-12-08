package scope

import (
	"net/netip"
	"testing"
)

// Special-purpose addresses are never where an enumerated public name's
// owner meant to send anyone.
func TestSpecialPurpose(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":              "loopback",
		"127.8.9.10":             "loopback",
		"::1":                    "loopback",
		"10.1.2.3":               "private",
		"172.16.0.1":             "private",
		"172.31.255.255":         "private",
		"192.168.1.1":            "private",
		"fd00::1":                "private",
		"169.254.169.254":        "link-local",
		"fe80::1":                "link-local",
		"100.64.0.1":             "shared (CGNAT)",
		"100.127.255.255":        "shared (CGNAT)",
		"0.0.0.0":                "unspecified",
		"::":                     "unspecified",
		"224.0.0.1":              "multicast",
		"ff02::1":                "multicast",
		"::ffff:127.0.0.1":       "loopback", // IPv4-mapped: judged as IPv4
		"::ffff:10.0.0.1":        "private",
		"::ffff:169.254.169.254": "link-local",
		"::ffff:100.64.0.1":      "shared (CGNAT)",
		"::ffff:0.0.0.0":         "unspecified",
		"172.32.0.1":             "",
		"100.128.0.1":            "",
		"8.8.8.8":                "",
		"::ffff:8.8.8.8":         "",
	}
	for in, want := range moreSpecialPurpose {
		cases[in] = want
	}
	for in, want := range cases {
		got, special := SpecialPurpose(netip.MustParseAddr(in))
		if got != want || special != (want != "") {
			t.Errorf("SpecialPurpose(%s) = %q, %v; want %q", in, got, special, want)
		}
	}
}

// The ranges set aside for something other than ordinary hosts, and IPv6
// forms that carry an IPv4 address inside them, which are judged by that
// address.
var moreSpecialPurpose = map[string]string{
	"0.1.2.3":                  "this-network",
	"0.255.255.255":            "this-network",
	"1.0.0.0":                  "",
	"192.0.0.1":                "protocol-assignment",
	"192.0.0.255":              "protocol-assignment",
	"192.0.1.1":                "",
	"192.0.2.1":                "documentation",
	"192.0.3.1":                "",
	"198.51.100.7":             "documentation",
	"203.0.113.5":              "documentation",
	"203.0.114.5":              "",
	"2001:db8::1":              "documentation",
	"2001:db9::1":              "",
	"3fff::1":                  "documentation",
	"2001:2::1":                "benchmarking",
	"2001:2:0:ffff::1":         "benchmarking",
	"2001:3::1":                "",
	"100::1":                   "discard-only",
	"100::ffff:ffff:ffff:ffff": "discard-only",
	"100:0:0:1::1":             "",
	"5f00::1":                  "SRv6 SID",
	"5f00:ffff::1":             "SRv6 SID",
	"5f01::1":                  "",
	"6000::1":                  "",
	"198.18.0.1":               "benchmarking",
	"198.19.255.255":           "benchmarking",
	"198.17.255.255":           "",
	"198.20.0.0":               "",
	"240.0.0.1":                "reserved",
	"255.255.255.255":          "reserved",
	"239.255.255.255":          "multicast",
	"223.255.255.255":          "",

	"::ffff:198.18.0.1": "benchmarking", // IPv4-mapped: judged as IPv4
	"::ffff:240.0.0.1":  "reserved",

	"64:ff9b::7f00:1":          "loopback (NAT64)",
	"64:ff9b::10.1.2.3":        "private (NAT64)",
	"64:ff9b::169.254.169.254": "link-local (NAT64)",
	"64:ff9b::0.0.0.0":         "unspecified (NAT64)",
	"64:ff9b::198.18.0.1":      "benchmarking (NAT64)",
	"64:ff9b::8.8.8.8":         "",
	"64:ff9b:1::7f00:1":        "local-use NAT64", // the whole prefix is for one network's own use
	"64:ff9b:1:ffff::8.8.8.8":  "local-use NAT64",
	"64:ff9b:2::7f00:1":        "",

	"2002:7f00:1::1":       "loopback (6to4)",
	"2002:a01:203::1":      "private (6to4)",
	"2002:6440:1::1":       "shared (CGNAT) (6to4)",
	"2002:e000:1::1":       "multicast (6to4)",
	"2002:808:808::1":      "",
	"2002:808:808::7f00:1": "", // only the address after 2002: counts

	"::7f00:1":          "loopback (IPv4-compatible)",
	"::10.1.2.3":        "private (IPv4-compatible)",
	"::0.0.0.2":         "this-network (IPv4-compatible)",
	"::255.255.255.255": "reserved (IPv4-compatible)",
	"::8.8.8.8":         "",
	"::1:8.8.8.8":       "", // not ::/96
}
