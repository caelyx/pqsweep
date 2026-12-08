package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/caelyx/pqsweep/internal/model"
)

// certServer is a loopback TLS server presenting a certificate with the
// given subject and DNS names.
func certServer(t *testing.T, cn string, dnsNames []string) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, DNSNames: dnsNames,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); c.(*tls.Conn).Handshake(); io.Copy(io.Discard, c) }()
		}
	}()
	return ln.Addr().String()
}

func hasUnsafe(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}

// A server controls its certificate's subject and names; what it puts
// there must not reach a terminal, or a consumer of the JSON, as live
// control characters.
func TestHostileCertificateTextIsEscaped(t *testing.T) {
	cn := "a\u202egnp.exe\u009b2J\u009d0;pwned\x07\x1b[31m\x7f\u200b\nline2"
	addr := certServer(t, cn, []string{"ok.test", "x\x1b[2J\x7fy.test"})
	o := invoke(t, invocation{args: []string{"--format", "jsonl", addr}})
	if o.code != exitOK {
		t.Fatalf("exit %d, stderr %q", o.code, o.stderr)
	}
	if hasUnsafe(strings.TrimSuffix(o.stdout, "\n")) {
		t.Errorf("JSON Lines carries raw control or format characters: %q", o.stdout)
	}
	var r model.Result
	if err := json.Unmarshal([]byte(o.stdout), &r); err != nil || r.Cert == nil {
		t.Fatalf("record: %v\n%s", err, o.stdout)
	}
	if want := `a\u{202E}gnp.exe\u{9B}2J\u{9D}0;pwned\x07\x1b[31m\x7f\u{200B}\x0aline2`; r.Cert.SubjectCN != want {
		t.Errorf("subject_cn = %q, want %q", r.Cert.SubjectCN, want)
	}
	if want := `x\x1b[2J\x7fy.test`; len(r.Cert.SANs) != 2 || r.Cert.SANs[1] != want {
		t.Errorf("sans = %q, want the second to be %q", r.Cert.SANs, want)
	}
}

// A certificate with thousands of names doesn't make a record of
// hundreds of kilobytes: the names recorded are capped, and the list says
// so.
func TestCertificateNamesAreCapped(t *testing.T) {
	var names []string
	for i := range 250 {
		names = append(names, fmt.Sprintf("host%03d.example.test", i))
	}
	addr := certServer(t, "many.example.test", names)
	o := invoke(t, invocation{args: []string{"--format", "jsonl", addr}})
	var r model.Result
	if err := json.Unmarshal([]byte(o.stdout), &r); err != nil || r.Cert == nil {
		t.Fatalf("record: %v\n%s", err, o.stdout)
	}
	sans := r.Cert.SANs
	if len(sans) != 101 || sans[0] != "host000.example.test" || sans[99] != "host099.example.test" || sans[100] != "… (150 more not recorded)" {
		t.Errorf("sans: %d entries, ending %q; want the first 100 and a note of 150 more", len(sans), sans[max(0, len(sans)-2):])
	}
}

// What the operator typed is echoed in messages; a stray control
// character in it doesn't reach the terminal either.
func TestMessagesEscapeControlCharacters(t *testing.T) {
	o := invoke(t, invocation{args: []string{"--scope", "no-such\x1b[2Jfile\u202e", "127.0.0.1:1"}})
	if o.code != exitUsage || hasUnsafe(strings.ReplaceAll(o.stderr, "\n", "")) || !strings.Contains(o.stderr, `no-such\x1b[2Jfile\u{202E}`) {
		t.Errorf("exit %d, stderr %q; want a usage error naming the file with visible escapes", o.code, o.stderr)
	}
	// A warning goes through the log handler.
	o = invoke(t, invocation{args: []string{"--csv", t.TempDir() + "/x\x1b[2J.json", "--format", "jsonl", "127.0.0.1:1"}})
	if hasUnsafe(strings.ReplaceAll(o.stderr, "\n", "")) || !strings.Contains(o.stderr, `x\x1b[2J.json`) {
		t.Errorf("stderr %q; want the warning to name the file with visible escapes", o.stderr)
	}
}

// The table's notes name the --csv and -o files; a control character in a
// path doesn't reach the terminal that way either.
func TestTableNoteEscapesOutputPaths(t *testing.T) {
	addr := tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	csvPath := t.TempDir() + "/r\x1b]8;;https:evil.test\x07click\x1b]8;;\x07\x1b[2J.csv"
	o := invoke(t, invocation{args: []string{"--csv", csvPath, addr}, stdoutTTY: true, stdoutWidth: 60, env: map[string]string{"NO_COLOR": "1"}})
	if o.code != exitOK {
		t.Fatalf("exit %d, stderr %q", o.code, o.stderr)
	}
	if hasUnsafe(strings.ReplaceAll(o.stdout, "\n", "")) || !strings.Contains(o.stdout, `\x1b[2J.csv`) {
		t.Errorf("stdout %q; want the note to name the file with visible escapes", o.stdout)
	}
}
