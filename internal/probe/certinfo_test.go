package probe

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/caelyx/pqsweep/internal/model"
)

// certWith makes a self-signed certificate with these names.
func certWith(t *testing.T, cn, issuer string, sans []string) *x509.Certificate {
	t.Helper()
	key := newKey(t, kP256)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: issuer},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     sans,
	}
	parent := *tpl
	parent.Subject = pkix.Name{CommonName: issuer}
	der, err := x509.CreateCertificate(rand.Reader, tpl, &parent, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A certificate's names are recorded up to a length each, and in total,
// so one certificate can't make a record of hundreds of kilobytes.
func TestCertInfoBoundsTheNamesRecorded(t *testing.T) {
	long := strings.Repeat("a", 60000)
	c := certWith(t, "x", "y", []string{long + "1", long + "2", long + "3"})
	info := certInfo(c)
	b, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 4<<10 {
		t.Errorf("recorded certificate is %d bytes", len(b))
	}
	for _, n := range info.SANs {
		if len(n) > maxNameLen+len("…") || !strings.HasSuffix(n, "…") {
			t.Errorf("SAN of %d bytes (%q…), want at most %d and marked as cut", len(n), n[:min(len(n), 10)], maxNameLen)
		}
	}

	// The common names too, at a character boundary, so the cut doesn't
	// make invalid UTF-8 that would then be escaped.
	cn := "x" + strings.Repeat("é", 200) // a 2-byte character straddles the limit
	issuer := strings.Repeat("ü", 300)
	info = certInfo(certWith(t, cn, issuer, nil))
	for what, got := range map[string]string{"subject_cn": info.SubjectCN, "issuer_cn": info.IssuerCN} {
		if len(got) > maxNameLen+len("…") || !strings.HasSuffix(got, "…") || !utf8.ValidString(got) || model.SafeText(got) != got {
			t.Errorf("%s = %q (%d bytes), want valid UTF-8 cut to at most %d bytes and marked", what, got, len(got), maxNameLen)
		}
	}

	// No names is an empty list, not none.
	if info.SANs == nil {
		t.Error("sans = nil, want an empty list")
	}

	// Names short enough are kept as they are.
	info = certInfo(certWith(t, "www.example.com", "Example CA", []string{"www.example.com", "example.com"}))
	if info.SubjectCN != "www.example.com" || info.IssuerCN != "Example CA" || strings.Join(info.SANs, " ") != "www.example.com example.com" {
		t.Errorf("certInfo = %+v, want the names unchanged", info)
	}
}

// Past maxSANText of names, the rest are counted, as past maxSANs.
func TestCertInfoCountsNamesPastTheTextLimit(t *testing.T) {
	var sans []string
	for i := range 60 {
		sans = append(sans, fmt.Sprintf("%03d.%s.example", i, strings.Repeat("n", 230)))
	}
	info := certInfo(certWith(t, "x", "y", sans))
	total := 0
	for _, n := range info.SANs[:len(info.SANs)-1] {
		total += len(n)
	}
	kept := len(info.SANs) - 1
	if kept == 0 || total > maxSANText || info.SANs[kept] != fmt.Sprintf("… (%d more not recorded)", len(sans)-kept) {
		t.Errorf("kept %d names, %d bytes, ending %q; want at most %d bytes and a count of the rest", kept, total, info.SANs[kept], maxSANText)
	}
	if info.SANs[0] != sans[0] || info.SANs[kept-1] != sans[kept-1] {
		t.Error("the names kept aren't the first ones")
	}
}
