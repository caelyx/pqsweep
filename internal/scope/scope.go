// Package scope decides which IP addresses may be probed.
// Names derived from DNS are probed only when their address is in the set.
package scope

import (
	"fmt"
	"net/netip"

	"go4.org/netipx"

	"github.com/caelyx/pqsweep/internal/model"
)

// Set is the in-scope address set. The zero Set is empty and usable.
type Set struct {
	ips *netipx.IPSet
}

// Build makes the scope from the --scope entries plus every address target
// given directly. Scope entries must be bare addresses: a name
// or a :port in a scope entry is an error. Name targets in direct are
// ignored here; they are scanned as user-asserted.
func Build(entries, direct []model.Target) (Set, error) {
	var b netipx.IPSetBuilder
	for _, t := range entries {
		if t.Kind != model.KindAddrs {
			return Set{}, fmt.Errorf("%s: scope entries must be IP addresses, CIDRs or ranges", where(t))
		}
		if t.Port != 0 {
			return Set{}, fmt.Errorf("%s: scope entries can't have a port", where(t))
		}
		addPrefixes(&b, t)
	}
	for _, t := range direct {
		if t.Kind == model.KindAddrs {
			addPrefixes(&b, t)
		}
	}
	ips, err := b.IPSet()
	if err != nil {
		return Set{}, err
	}
	return Set{ips: ips}, nil
}

func addPrefixes(b *netipx.IPSetBuilder, t model.Target) {
	for _, p := range t.Prefixes {
		b.AddPrefix(p)
	}
}

func where(t model.Target) string {
	if t.Line > 0 {
		return fmt.Sprintf("scope entry %q (line %d)", t.Input, t.Line)
	}
	return fmt.Sprintf("scope entry %q", t.Input)
}

// Contains reports whether a is in scope. IPv4-mapped IPv6 addresses match
// their IPv4 form.
func (s Set) Contains(a netip.Addr) bool {
	return s.ips != nil && s.ips.Contains(a.Unmap())
}

// The IPv4 and IPv6 ranges set aside for something other than ordinary
// hosts that net/netip has no test of its own for.
var specialRanges = []struct {
	prefix netip.Prefix
	class  string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "this-network"},
	{netip.MustParsePrefix("100.64.0.0/10"), "shared (CGNAT)"},
	{netip.MustParsePrefix("192.0.0.0/24"), "protocol-assignment"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved"}, // includes the broadcast address
	{netip.MustParsePrefix("2001:db8::/32"), "documentation"},
	{netip.MustParsePrefix("3fff::/20"), "documentation"},
	{netip.MustParsePrefix("2001:2::/48"), "benchmarking"},       // RFC 5180
	{netip.MustParsePrefix("100::/64"), "discard-only"},          // RFC 6666: traffic sent there is dropped
	{netip.MustParsePrefix("5f00::/16"), "SRv6 SID"},             // RFC 9602: segment identifiers, not hosts
	{netip.MustParsePrefix("64:ff9b:1::/48"), "local-use NAT64"}, // translation inside one network; where its IPv4 address sits is that network's choice
}

// IPv6 forms that lead to the IPv4 address held in the four bytes from
// offset: these are judged by that address.
var embeddedIPv4 = []struct {
	prefix netip.Prefix
	offset int
	form   string
}{
	{netip.MustParsePrefix("64:ff9b::/96"), 12, "NAT64"},
	{netip.MustParsePrefix("2002::/16"), 2, "6to4"},
	{netip.MustParsePrefix("::/96"), 12, "IPv4-compatible"},
}

// SpecialPurpose reports whether a is an address that only means something
// on the scanning machine or its own network, or that no ordinary host
// has, and names its class: loopback, private (RFC 1918 and IPv6 unique
// local), link-local (which includes the 169.254.169.254 metadata address),
// shared (CGNAT), unspecified, multicast, this-network (0.0.0.0/8),
// protocol-assignment (192.0.0.0/24), documentation, benchmarking, reserved
// (240.0.0.0/4), local-use NAT64, discard-only (100::/64) or SRv6 SID
// (5f00::/16). A public name that resolves to one doesn't lead to its
// owner's system, so enumerated names aren't probed there unless the scope
// covers the address. IPv4-mapped IPv6 addresses are judged as their IPv4
// form; NAT64, 6to4 and IPv4-compatible addresses are judged by the IPv4
// address inside them, and the class names the form too: "loopback
// (NAT64)".
func SpecialPurpose(a netip.Addr) (class string, special bool) {
	a = a.Unmap()
	switch {
	case a.IsUnspecified():
		return "unspecified", true
	case a.IsLoopback():
		return "loopback", true
	case a.IsPrivate():
		return "private", true
	case a.IsLinkLocalUnicast():
		return "link-local", true
	case a.IsMulticast():
		return "multicast", true
	}
	for _, r := range specialRanges {
		if r.prefix.Contains(a) {
			return r.class, true
		}
	}
	for _, e := range embeddedIPv4 {
		if e.prefix.Contains(a) {
			b := a.As16()
			if class, special := SpecialPurpose(netip.AddrFrom4([4]byte(b[e.offset : e.offset+4]))); special {
				return class + " (" + e.form + ")", true
			}
			return "", false
		}
	}
	return "", false
}
