package model

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SafeText makes text that came from somewhere pqsweep doesn't control (a
// TLS peer, DNS, an external tool) safe to print on a terminal and to hand
// to whatever reads the outputs. It is the one sanitiser: every such
// string passes through it before it is stored in a record or logged.
//
// Characters that can drive or disguise a display are replaced by a
// visible escape, so the evidence stays readable: control characters
// (C0, DEL and C1), format characters (bidirectional controls, zero-width
// characters, the soft hyphen, the byte-order mark) and the line and
// paragraph separators. ASCII ones are written \x1b, others \u{202E}, and
// a byte that isn't valid UTF-8 as \xff. The result is valid UTF-8 and
// sanitising it again changes nothing. Printable text is returned as is.
func SafeText(s string) string {
	clean := true
	for _, r := range s { // invalid bytes decode as RuneError
		if r == utf8.RuneError || unsafeRune(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case !unsafeRune(r):
			b.WriteRune(r)
		case r < utf8.RuneSelf:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u{%X}`, r)
		}
		i += size
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// Sanitised returns r with SafeText applied to every field a peer, DNS or
// an external tool can fill: the error and its cause, the names, the CNAME
// chain, the certificate's subject, issuer and SANs, and everything the --openssl
// cross-check recorded. Inputs stay as the operator typed them. r itself
// isn't changed.
func (r Result) Sanitised() Result {
	safe := func(p *string) *string {
		if p == nil || SafeText(*p) == *p {
			return p
		}
		s := SafeText(*p)
		return &s
	}
	safeAll := func(ss []string) []string {
		if ss == nil {
			return nil
		}
		out := make([]string, len(ss))
		for i, s := range ss {
			out[i] = SafeText(s)
		}
		return out
	}
	r.FQDN, r.SNI, r.Error = safe(r.FQDN), safe(r.SNI), safe(r.Error)
	r.CNAMEChain = safeAll(r.CNAMEChain)
	r.Cause.Detail = SafeText(r.Cause.Detail)
	if r.Cert != nil {
		c := *r.Cert
		c.SubjectCN, c.SANs, c.IssuerCN = SafeText(c.SubjectCN), safeAll(c.SANs), SafeText(c.IssuerCN)
		r.Cert = &c
	}
	if r.OpenSSLChain != nil {
		c := *r.OpenSSLChain
		c.Error, c.Tool, c.ToolPath = safe(c.Error), SafeText(c.Tool), SafeText(c.ToolPath)
		if c.Certs != nil {
			certs := make([]ChainCert, len(c.Certs))
			for i, cc := range c.Certs {
				certs[i] = ChainCert{
					Subject: SafeText(cc.Subject), Issuer: SafeText(cc.Issuer),
					PublicKeyAlg: SafeText(cc.PublicKeyAlg), SignatureAlg: SafeText(cc.SignatureAlg),
					SHA256: SafeText(cc.SHA256),
				}
			}
			c.Certs = certs
		}
		r.OpenSSLChain = &c
	}
	return r
}
