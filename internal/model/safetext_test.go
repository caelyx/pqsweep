package model

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSafeText(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"plain ASCII", "www.example.com", "www.example.com"},
		{"printable non-ASCII is kept", "Max TLS 1.2 — café · 東京", "Max TLS 1.2 — café · 東京"},
		{"empty", "", ""},
		{"ESC and BEL", "a\x1b[31mb\x07", `a\x1b[31mb\x07`},
		{"CR, LF and tab", "one\r\ntwo\tthree", `one\x0d\x0atwo\x09three`},
		{"NUL", "a\x00b", `a\x00b`},
		{"DEL", "a\x7fb", `a\x7fb`},
		{"C1 CSI and OSC", "a\u009b2J\u009d0;t", `a\u{9B}2J\u{9D}0;t`},
		{"right-to-left override", "a\u202egnp.exe", `a\u{202E}gnp.exe`},
		{"bidi embeddings and isolates", "\u202a\u202b\u202c\u202d\u2066\u2067\u2068\u2069", `\u{202A}\u{202B}\u{202C}\u{202D}\u{2066}\u{2067}\u{2068}\u{2069}`},
		{"bidi marks", "\u200e\u200f\u061c", `\u{200E}\u{200F}\u{61C}`},
		{"zero-width characters", "a\u200b\u200c\u200d\u2060\ufeffb", `a\u{200B}\u{200C}\u{200D}\u{2060}\u{FEFF}b`},
		{"line and paragraph separators", "a\u2028b\u2029c", `a\u{2028}b\u{2029}c`},
		{"soft hyphen", "a\u00adb", `a\u{AD}b`},
		{"fillers that print as nothing", "pay\u3164pal\u115f\u1160\uffa0\u2800\u034f\u17b4\u17b5.example",
			`pay\u{3164}pal\u{115F}\u{1160}\u{FFA0}\u{2800}\u{34F}\u{17B4}\u{17B5}.example`},
		{"Hangul and braille that print are kept", "한글 \u1100\u1161 \u2801", "한글 \u1100\u1161 \u2801"},
		{"invalid UTF-8", "a\xff\xc3b", `a\xff\xc3b`},
		{"an orphan continuation byte", "\xa9 caf\xc3\xa9", `\xa9 café`},
		{"a formula stays a formula (CSV hardening is the writer's)", "=cmd|' /C calc'!A0", "=cmd|' /C calc'!A0"},
	} {
		got := SafeText(c.in)
		if got != c.want {
			t.Errorf("%s: SafeText(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("%s: result isn't valid UTF-8: %q", c.name, got)
		}
		if again := SafeText(got); again != got {
			t.Errorf("%s: not idempotent: %q then %q", c.name, got, again)
		}
	}
}

// Sanitised leaves nothing unsafe in the fields a peer, DNS, an external
// tool or the operator's targets can fill, and doesn't touch the caller's
// record.
func TestResultSanitised(t *testing.T) {
	bad := "x\x1b[2J\u202e\u009b\x7f\xff"
	strp := func(s string) *string { return &s }
	r := Result{
		Inputs:     []string{"as typed", bad},
		FQDN:       strp("www.example.com"),
		Error:      strp(bad),
		CNAMEChain: []string{bad},
		Cert:       &Cert{SubjectCN: bad, SANs: []string{"ok.test", bad}, IssuerCN: bad},
		OpenSSLChain: &OpenSSLChain{
			Error: strp(bad), Tool: bad, ToolPath: bad,
			Certs: []ChainCert{{Subject: bad, Issuer: bad, PublicKeyAlg: bad, SignatureAlg: bad, SHA256: bad}},
		},
	}
	s := r.Sanitised()
	oc := s.OpenSSLChain
	for name, got := range map[string]string{
		"inputs": s.Inputs[1],
		"error":  *s.Error, "cname_chain": s.CNAMEChain[0], "cert.subject_cn": s.Cert.SubjectCN,
		"cert.sans":                          strings.Join(s.Cert.SANs, ","),
		"cert.issuer_cn":                     s.Cert.IssuerCN,
		"openssl_chain.error":                *oc.Error,
		"openssl_chain.tool":                 oc.Tool,
		"openssl_chain.tool_path":            oc.ToolPath,
		"openssl_chain.certs.subject":        oc.Certs[0].Subject,
		"openssl_chain.certs.issuer":         oc.Certs[0].Issuer,
		"openssl_chain.certs.public_key_alg": oc.Certs[0].PublicKeyAlg,
		"openssl_chain.certs.signature_alg":  oc.Certs[0].SignatureAlg,
	} {
		if strings.ContainsAny(got, "\x1b\u202e\u009b\x7f") || !utf8.ValidString(got) || !strings.Contains(got, `\x1b[2J\u{202E}\u{9B}\x7f\xff`) {
			t.Errorf("%s = %q; want the unsafe characters as visible escapes", name, got)
		}
	}
	if s.Inputs[0] != "as typed" {
		t.Errorf("inputs[0] = %q; want a clean input as typed", s.Inputs[0])
	}
	if r.Inputs[1] != bad || *r.Error != bad || r.Cert.SubjectCN != bad || r.Cert.SANs[1] != bad || r.CNAMEChain[0] != bad ||
		*r.OpenSSLChain.Error != bad || r.OpenSSLChain.Certs[0].Subject != bad {
		t.Error("Sanitised changed the original record")
	}
	if clean := (Result{}).Sanitised(); clean.Inputs != nil || clean.Error != nil || clean.Cert != nil || clean.CNAMEChain != nil || clean.OpenSSLChain != nil {
		t.Errorf("an empty record gained values: %+v", clean)
	}
}
