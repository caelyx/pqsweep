package assess

import "net/netip"

// Known block pages: certificates and addresses that DNS filters answer
// with in place of a blocked name's own. An address match is evidence that
// the DNS answer was a filter's. A certificate match isn't, on its own:
// any server can put that name in its certificate, and so exempt itself
// from assessment. It only names the filter of a shared-certificate group
// that is already suspect. The lists can only add evidence: a filter that
// isn't listed, or one that redirects a name to a server whose certificate
// covers that name, goes unnoticed. Add an entry only with a source that
// can be cited.

// blockPageCerts are block-page certificate subject common names, matched
// exactly. They label a suspect group; they never mark a name by
// themselves.
var blockPageCerts = map[string]string{
	// Served at 208.91.112.55 in place of filtered names: no SANs, an
	// ECDSA P-256 key, valid until 2036. Observed in a sweep through a
	// resolver applying FortiGuard DNS filtering; Fortinet's documents
	// (below) give the address, not the certificate.
	"Fortiguard SDNS Blocked Page": productFortiGuard,
}

// blockPageAddrs are block-page addresses.
var blockPageAddrs = map[netip.Addr]string{
	// Fortinet, FortiOS administration guide, "FortiGuard category-based
	// DNS domain filtering": redirect portal IP "Use FortiGuard Default
	// (208.91.112.55)".
	// https://docs.fortinet.com/document/fortigate/7.2.0/administration-guide/567703
	netip.MustParseAddr("208.91.112.55"): productFortiGuard,

	// Cisco, "Learn the Umbrella Block Page IP" (KB 224799): domain list
	// .104, command and control .105, content category or application
	// .106, malware .107, phishing .108, security integrations .110. No
	// .109 is listed there, so it isn't here.
	// https://www.cisco.com/c/en/us/support/docs/security/umbrella/224799-learn-the-umbrella-block-page-ip.html
	netip.MustParseAddr("146.112.61.104"): productUmbrella,
	netip.MustParseAddr("146.112.61.105"): productUmbrella,
	netip.MustParseAddr("146.112.61.106"): productUmbrella,
	netip.MustParseAddr("146.112.61.107"): productUmbrella,
	netip.MustParseAddr("146.112.61.108"): productUmbrella,
	netip.MustParseAddr("146.112.61.110"): productUmbrella,
}

const (
	productFortiGuard = "FortiGuard DNS filter"
	productUmbrella   = "Cisco Umbrella"
)

// BlockPageAddr reports whether a is a known block-page address, and whose.
// IPv4-mapped IPv6 forms (::ffff:146.112.61.104, which Umbrella answers
// AAAA queries with) match their IPv4 address.
func BlockPageAddr(a netip.Addr) (product string, ok bool) {
	product, ok = blockPageAddrs[a.Unmap()]
	return product, ok
}

// BlockPageCert reports whether a certificate subject common name is a
// known block page's, and whose. It is no evidence on its own: see
// blockPageCerts.
func BlockPageCert(subjectCN string) (product string, ok bool) {
	product, ok = blockPageCerts[subjectCN]
	return product, ok
}
