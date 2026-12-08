package probe

import (
	"crypto/x509"
	"strings"
)

// coversName reports whether c covers the host name name, as a browser
// would match it: the DNS subject alternative names, or the subject common
// name only when there are none. Go's VerifyHostname never falls back to
// the common name, and old self-signed and appliance certificates often
// have nothing else, so this is pqsweep's own. A wildcard is honoured only
// as the whole leftmost label, and covers exactly one label. Nothing is
// validated: this says whether the certificate names the host, not
// whether it would be trusted.
func coversName(c *x509.Certificate, name string) bool {
	patterns := c.DNSNames
	if len(patterns) == 0 {
		patterns = []string{c.Subject.CommonName}
	}
	host := normaliseName(name)
	for _, p := range patterns {
		if matchName(normaliseName(p), host) {
			return true
		}
	}
	return false
}

func normaliseName(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func matchName(pattern, host string) bool {
	if pattern == "" || host == "" {
		return false
	}
	if pattern == host {
		return true
	}
	rest, ok := strings.CutPrefix(pattern, "*.")
	if !ok || rest == "" || strings.Contains(rest, "*") {
		return false
	}
	_, hostRest, ok := strings.Cut(host, ".")
	return ok && hostRest == rest
}
