package model

import "net/netip"

// TargetKind says how a parsed target is handled.
type TargetKind int

const (
	// KindAddrs is a literal IP, CIDR or dash range: probed directly, no SNI.
	KindAddrs TargetKind = iota + 1
	// KindFQDN is a host name: resolved and probed with SNI, not enumerated.
	KindFQDN
	// KindDomain is a registrable domain: enumerated, and its apex probed.
	KindDomain
)

func (k TargetKind) String() string {
	switch k {
	case KindAddrs:
		return "addresses"
	case KindFQDN:
		return "fqdn"
	case KindDomain:
		return "domain"
	}
	return "unknown"
}

// Target is one parsed input line or argument.
type Target struct {
	Input    string         // the target as written, comments and whitespace removed
	Line     int            // 1-based line in the targets file; 0 for a command-line argument
	Kind     TargetKind     // how the target is handled
	Prefixes []netip.Prefix // KindAddrs only: canonical prefixes (a single IP is a /32 or /128)
	Name     string         // KindFQDN and KindDomain only: normalised A-label form
	Port     uint16         // explicit port; 0 means use --ports
}
