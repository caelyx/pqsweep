package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
)

const fakeOpenSSL = "OpenSSL 3.0.13 30 Jan 2024"

// crossChecked is r as the --openssl cross-check leaves it, reassessed.
func crossChecked(r model.Result, result model.OpenSSLResult, theirCA model.CAKeyFinding, certs ...model.ChainCert) model.Result {
	match := model.ServerCertSame
	if result == model.OpenSSLDifferentCert {
		match = model.ServerCertDifferent
	}
	oc := &model.OpenSSLChain{Result: result, Tool: fakeOpenSSL, ToolPath: "/usr/bin/openssl", Certs: certs}
	if result == model.OpenSSLFailed {
		msg := "openssl didn't finish within 8s"
		oc.Error = &msg
	} else {
		oc.ServerCert = &match
		oc.P256CA = &model.FindingPair{PQSweep: r.CertKeys.CA, OpenSSL: theirCA}
		oc.ServerKeyP256 = &model.KeyPair{PQSweep: model.No, OpenSSL: model.No}
	}
	r.OpenSSLChain = oc
	r.Probes++
	r.Assessment = assess.Assess(r)
	return r
}

var (
	leafCert  = model.ChainCert{Subject: "CN=www.example.com", Issuer: "CN=E7,O=Let's Encrypt,C=US", PublicKeyAlg: "ECDSA-P384", SignatureAlg: "ECDSA-SHA384", SHA256: "aa"}
	interCert = model.ChainCert{Subject: "CN=E7,O=Let's Encrypt,C=US", Issuer: "CN=ISRG Root X1,O=Internet Security Research Group,C=US", PublicKeyAlg: "ECDSA-P256", SignatureAlg: "SHA256-RSA", SHA256: "bb"}
	rsaLeaf   = model.ChainCert{Subject: "CN=api.example.com", Issuer: "CN=R11,O=Let's Encrypt,C=US", PublicKeyAlg: "RSA-2048", SignatureAlg: "SHA256-RSA", SHA256: "cc"}
)

// tableResultsCrossChecked is tableResults with --openssl: one of each
// outcome.
func tableResultsCrossChecked() []model.Result {
	rs := tableResults()
	for i, r := range rs {
		switch HostCell(r, false) {
		case "www.example.com":
			rs[i] = crossChecked(r, model.OpenSSLDisagrees, model.CAKeyNone, leafCert, interCert)
		case "api.example.com:8443":
			rs[i] = crossChecked(r, model.OpenSSLDifferentCert, model.CAKeyNone, rsaLeaf)
		case "legacy.example.com":
			rs[i] = crossChecked(r, model.OpenSSLFailed, model.CAKeyNone)
		case "203.0.113.9", "203.0.113.25", "[2001:db8::5]:8443":
			rs[i] = crossChecked(r, model.OpenSSLAgrees, r.CertKeys.CA, leafCert)
		}
	}
	return rs
}

func TestTableWithCrossCheckMatchesGolden(t *testing.T) {
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, TableOptions{OpenSSL: fakeOpenSSL}), tableResultsCrossChecked(), 41*time.Second)
	checkGolden(t, "table_openssl.golden", buf.String())
	if want := "\n" + assess.CrossCheckSummary(fakeOpenSSL, tableResultsCrossChecked()) + "\n" + assess.Caveat + "\n"; !strings.HasSuffix(buf.String(), want) {
		t.Errorf("the cross-check summary isn't just before the caveat:\n%s", buf.String())
	}
}

// Without --openssl, the table has no cross-check line.
func TestTableWithoutCrossCheckHasNoSummaryLine(t *testing.T) {
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, TableOptions{}), tableResults(), time.Second)
	if strings.Contains(buf.String(), "openssl") {
		t.Errorf("table mentions openssl:\n%s", buf.String())
	}
}

func TestCSVWithCrossCheckMatchesGolden(t *testing.T) {
	rs := csvResults()
	for i, r := range rs {
		switch r.IP {
		case "203.0.113.10":
			rs[i] = crossChecked(r, model.OpenSSLAgrees, r.CertKeys.CA, leafCert, interCert)
		case "203.0.113.25":
			rs[i] = crossChecked(r, model.OpenSSLFailed, model.CAKeyNone)
		}
	}
	var buf bytes.Buffer
	writeAll(t, NewCSV(&buf, CSVOptions{Order: OrderBest, OpenSSL: true}), rs, time.Second)
	checkGolden(t, "report_openssl.csv.golden", buf.String())
	head, _, _ := strings.Cut(buf.String(), "\r\n")
	if !strings.HasSuffix(head, ",server_key_p256,openssl_result,openssl_detail") {
		t.Errorf("header = %q", head)
	}
}

func TestOpenSSLDetail(t *testing.T) {
	msg := "openssl exited with status 1: =cmd"
	selfSigned := model.ChainCert{Subject: "CN=a", Issuer: "CN=a", PublicKeyAlg: "ECDSA-P384"}
	for name, c := range map[string]struct {
		oc   *model.OpenSSLChain
		want string
	}{
		"not run": {nil, ""},
		"failed":  {&model.OpenSSLChain{Result: model.OpenSSLFailed, Error: &msg}, msg},
		"chain": {&model.OpenSSLChain{Result: model.OpenSSLAgrees, Certs: []model.ChainCert{leafCert, interCert}},
			"CN=www.example.com (ECDSA-P384) > CN=E7,O=Let's Encrypt,C=US (ECDSA-P256); top issuer: CN=ISRG Root X1,O=Internet Security Research Group,C=US"},
		"one certificate": {&model.OpenSSLChain{Result: model.OpenSSLAgrees, Certs: []model.ChainCert{selfSigned}}, "CN=a (ECDSA-P384); top issuer: CN=a"},
	} {
		if got := opensslDetail(c.oc); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
