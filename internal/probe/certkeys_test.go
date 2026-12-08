package probe

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	fx "github.com/caelyx/pqsweep/internal/testutil/tlsfixture"
)

// Test chains for certKeys. Every certificate is made here, so each case
// says exactly which key signed what.

type keyKind int

const (
	kP256 keyKind = iota
	kP384
	kRSA
	kEd25519
)

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
	serial  atomic.Int64
)

func newKey(t *testing.T, k keyKind) crypto.Signer {
	t.Helper()
	switch k {
	case kP256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	case kP384:
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	case kRSA:
		rsaOnce.Do(func() { // RSA generation is slow; one key serves every test
			var err error
			if rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
				panic(err)
			}
		})
		return rsaKey
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// node is a certificate and the key it certifies.
type node struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// issue makes a certificate for a new key of kind k, named name, signed by
// parent (self-signed if parent is nil). isCA makes it a CA certificate.
func issue(t *testing.T, name string, k keyKind, parent *node, isCA bool) *node {
	t.Helper()
	key := newKey(t, k)
	return issueFor(t, name, key, parent, isCA)
}

func issueFor(t *testing.T, name string, key crypto.Signer, parent *node, isCA bool) *node {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tpl.DNSNames = []string{name}
	}
	signerCert, signerKey := tpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &node{c, key}
}

func served(ns ...*node) []*x509.Certificate {
	out := make([]*x509.Certificate, len(ns))
	for i, n := range ns {
		out[i] = n.cert
	}
	return out
}

func TestCertKeysFindsP256CAKeys(t *testing.T) {
	p384Root := issue(t, "P-384 root", kP384, nil, true)
	p256Root := issue(t, "P-256 root", kP256, nil, true)
	rsaRoot := issue(t, "RSA root", kRSA, nil, true)

	p256UnderP384 := issue(t, "P-256 issuing CA", kP256, p384Root, true)
	p384UnderP256 := issue(t, "P-384 issuing CA", kP384, p256Root, true)
	p384UnderP384 := issue(t, "P-384 issuing CA, P-384 root", kP384, p384Root, true)
	p256UnderRSA := issue(t, "P-256 issuing CA, RSA root", kP256, rsaRoot, true)
	rsaUnderRSA := issue(t, "RSA issuing CA", kRSA, rsaRoot, true)

	leafOf := func(parent *node) *node { return issue(t, "www.example.com", kP384, parent, false) }
	unrelatedP256CA := issue(t, "unrelated P-256 CA", kP256, p384Root, true)

	// A two-level intermediate: leaf ← P-384 CA ← P-256 CA ← P-384 root.
	p384UnderP256Int := issue(t, "P-384 CA under a P-256 intermediate", kP384, p256UnderP384, true)
	deepLeaf := leafOf(p384UnderP256Int)

	cases := []struct {
		name  string
		chain []*x509.Certificate
		want  model.CAKeyFinding
	}{
		{"empty chain", nil, model.CAKeyNone},
		{"issuing CA is P-256", served(leafOf(p256UnderP384), p256UnderP384), model.CAKeyIssuing},
		{"issuing CA is P-256 under an RSA root", served(leafOf(p256UnderRSA), p256UnderRSA), model.CAKeyIssuing},
		{"issuing CA P-384, unserved root P-256 (inferred)", served(leafOf(p384UnderP256), p384UnderP256), model.CAKeyRootInferred},
		{"issuing CA P-384, served root P-256", served(leafOf(p384UnderP256), p384UnderP256, p256Root), model.CAKeyHigher},
		{"P-384 throughout", served(leafOf(p384UnderP384), p384UnderP384), model.CAKeyNone},
		{"P-384 throughout, root served", served(leafOf(p384UnderP384), p384UnderP384, p384Root), model.CAKeyNone},
		{"RSA throughout", served(leafOf(rsaUnderRSA), rsaUnderRSA), model.CAKeyNone},
		{"P-256 CA higher in a served chain", served(deepLeaf, p384UnderP256Int, p256UnderP384), model.CAKeyHigher},
		{"misordered chain", served(deepLeaf, p256UnderP384, p384UnderP256Int), model.CAKeyHigher},
		{"unrelated extra P-256 CA is ignored", served(leafOf(p384UnderP384), unrelatedP256CA, p384UnderP384), model.CAKeyNone},
		{"leaf only, issuer P-256 (inferred)", served(leafOf(p256UnderP384)), model.CAKeyIssuingInferred},
		{"leaf only, issuer P-384", served(leafOf(p384UnderP384)), model.CAKeyNone},
		{"leaf only, issuer RSA", served(leafOf(rsaUnderRSA)), model.CAKeyNone},
		{"leaf signed directly by a served P-256 root", served(leafOf(p256Root), p256Root), model.CAKeyIssuing},
		{"leaf signed directly by an unserved P-256 root", served(leafOf(p256Root)), model.CAKeyIssuingInferred},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := certKeys(c.chain).CA; got != c.want {
				t.Errorf("CA = %v, want %v", got, c.want)
			}
		})
	}
}

// The strongest finding wins: an issuing P-256 CA under a P-256 root is
// still "issuing", not "higher".
func TestCertKeysReportsTheStrongestFinding(t *testing.T) {
	p256Root := issue(t, "P-256 root", kP256, nil, true)
	p256Int := issue(t, "P-256 issuing CA", kP256, p256Root, true)
	leaf := issue(t, "www.example.com", kP384, p256Int, false)
	for _, chain := range [][]*x509.Certificate{served(leaf, p256Int), served(leaf, p256Int, p256Root)} {
		if got := certKeys(chain).CA; got != model.CAKeyIssuing {
			t.Errorf("%d certificates: CA = %v, want %v", len(chain), got, model.CAKeyIssuing)
		}
	}
}

// The server's own key is reported separately, and a self-signed server
// certificate has no CA to judge.
func TestCertKeysServerKey(t *testing.T) {
	root := issue(t, "P-384 root", kP384, nil, true)
	p256Int := issue(t, "P-256 issuing CA", kP256, root, true)
	p384Int := issue(t, "P-384 issuing CA", kP384, root, true)
	cases := []struct {
		name     string
		chain    []*x509.Certificate
		wantCA   model.CAKeyFinding
		wantLeaf bool
	}{
		{"P-256 server key, P-384 CA", served(issue(t, "a", kP256, p384Int, false), p384Int), model.CAKeyNone, true},
		{"P-256 server key, P-256 CA", served(issue(t, "b", kP256, p256Int, false), p256Int), model.CAKeyIssuing, true},
		{"P-384 server key", served(issue(t, "c", kP384, p384Int, false), p384Int), model.CAKeyNone, false},
		{"RSA server key", served(issue(t, "d", kRSA, p384Int, false), p384Int), model.CAKeyNone, false},
		{"Ed25519 server key", served(issue(t, "e", kEd25519, p384Int, false), p384Int), model.CAKeyNone, false},
		{"self-signed P-256 server certificate", served(issue(t, "f", kP256, nil, false)), model.CAKeyNone, true},
		{"self-signed P-256 CA as the server certificate", served(issue(t, "g", kP256, nil, true)), model.CAKeyNone, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := certKeys(c.chain)
			if got.CA != c.wantCA || got.LeafP256 != c.wantLeaf {
				t.Errorf("got %+v, want CA %v, LeafP256 %v", got, c.wantCA, c.wantLeaf)
			}
		})
	}
}

// Two CAs that sign each other must not send the walk round for ever, and
// a certificate with a matching name but a different key isn't its issuer.
func TestCertKeysPathBuilding(t *testing.T) {
	aKey, bKey := newKey(t, kP384), newKey(t, kP384)
	a0 := issueFor(t, "CA A", aKey, nil, true)
	b0 := issueFor(t, "CA B", bKey, nil, true)
	aByB := issueFor(t, "CA A", aKey, b0, true)
	bByA := issueFor(t, "CA B", bKey, a0, true)
	leaf := issue(t, "www.example.com", kP384, a0, false)
	if got := certKeys(served(leaf, aByB, bByA)); got.CA != model.CAKeyNone {
		t.Errorf("cross-signed loop: CA = %v, want none", got.CA)
	}

	// The real issuer is P-384; an impostor with the same name has a
	// P-256 key. Only the one whose key verifies the leaf counts.
	root := issue(t, "P-384 root", kP384, nil, true)
	realCA := issue(t, "Issuing CA", kP384, root, true)
	impostor := issue(t, "Issuing CA", kP256, root, true)
	leaf2 := issue(t, "www.example.com", kP384, realCA, false)
	if got := certKeys(served(leaf2, impostor, realCA)); got.CA != model.CAKeyNone {
		t.Errorf("impostor with the issuer's name: CA = %v, want none", got.CA)
	}

	// A non-CA certificate with the issuer's name and key isn't an issuer.
	notCA := issueFor(t, "Issuing CA", impostor.key, root, false)
	leaf3 := issue(t, "www.example.com", kP384, impostor, false)
	if got := certKeys(served(leaf3, notCA)); got.CA != model.CAKeyIssuingInferred {
		t.Errorf("non-CA namesake: CA = %v, want %v (inferred from the leaf's signature)", got.CA, model.CAKeyIssuingInferred)
	}
}

// A CA served in two copies, self-signed and cross-signed (or cross-signed
// twice), gives the same finding whichever order they are sent in: every
// path up from the server certificate counts, and the strongest finding
// wins.
func TestCertKeysDoesNotDependOnTheOrderOfACAsCopies(t *testing.T) {
	p256Root := issue(t, "Old P-256 root", kP256, nil, true) // not served
	rsaRoot := issue(t, "RSA root", kRSA, nil, true)         // not served
	p256Served := issue(t, "Served P-256 root", kP256, nil, true)
	intKey := newKey(t, kP384)
	self := issueFor(t, "Issuing CA", intKey, nil, true)
	byP256 := issueFor(t, "Issuing CA", intKey, p256Root, true)
	byRSA := issueFor(t, "Issuing CA", intKey, rsaRoot, true)
	byServed := issueFor(t, "Issuing CA", intKey, p256Served, true)
	leaf := issue(t, "www.example.com", kP384, self, false)

	cases := []struct {
		name   string
		copies []*node
		want   model.CAKeyFinding
	}{
		{"self-signed and cross-signed by an unserved P-256 root", []*node{self, byP256}, model.CAKeyRootInferred},
		{"cross-signed by an unserved RSA root and an unserved P-256 root", []*node{byRSA, byP256}, model.CAKeyRootInferred},
		{"self-signed and cross-signed by an unserved RSA root", []*node{self, byRSA}, model.CAKeyNone},
		{"self-signed and cross-signed by a served P-256 root", []*node{self, byServed, p256Served}, model.CAKeyHigher},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fwd := served(append([]*node{leaf}, c.copies...)...)
			rev := []*x509.Certificate{leaf.cert}
			for i := len(c.copies) - 1; i >= 0; i-- {
				rev = append(rev, c.copies[i].cert)
			}
			for _, chain := range [][]*x509.Certificate{fwd, rev} {
				if got := certKeys(chain).CA; got != c.want {
					t.Errorf("served in order %v: CA = %v, want %v", names(chain), got, c.want)
				}
			}
		})
	}
}

func names(chain []*x509.Certificate) []string {
	var out []string
	for _, c := range chain {
		out = append(out, c.Subject.CommonName+" (by "+c.Issuer.CommonName+")")
	}
	return out
}

func sigDER(t *testing.T, r, s *big.Int) []byte {
	t.Helper()
	b, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestECDSASigFits256(t *testing.T) {
	pow := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
	minus1 := func(b *big.Int) *big.Int { return new(big.Int).Sub(b, big.NewInt(1)) }
	cases := []struct {
		name         string
		sig          []byte
		fits, parsed bool
	}{
		{"both small", sigDER(t, big.NewInt(5), big.NewInt(7)), true, true},
		{"both exactly 256 bits", sigDER(t, minus1(pow(256)), minus1(pow(256))), true, true},
		{"r 257 bits", sigDER(t, pow(256), big.NewInt(7)), false, true},
		{"s 257 bits", sigDER(t, big.NewInt(5), pow(256)), false, true},
		{"short r, long s (P-384-sized)", sigDER(t, big.NewInt(5), minus1(pow(384))), false, true},
		{"zero r", sigDER(t, big.NewInt(0), big.NewInt(7)), false, false},
		{"negative s", sigDER(t, big.NewInt(5), big.NewInt(-7)), false, false},
		{"garbage", []byte{0x01, 0x02, 0x03}, false, false},
		{"empty", nil, false, false},
		{"trailing data", append(sigDER(t, big.NewInt(5), big.NewInt(7)), 0x00), false, false},
	}
	for _, c := range cases {
		fits, parsed := ecdsaSigFits256(c.sig)
		if fits != c.fits || parsed != c.parsed {
			t.Errorf("%s: got fits %v parsed %v, want fits %v parsed %v", c.name, fits, parsed, c.fits, c.parsed)
		}
	}
}

// Real signatures: every P-256 signature fits in 256 bits, and no P-384
// signature does (the chance one would is about 2^-256).
func TestECDSASigFits256OnRealSignatures(t *testing.T) {
	digest := make([]byte, 32)
	for _, c := range []struct {
		curve elliptic.Curve
		want  bool
	}{{elliptic.P256(), true}, {elliptic.P384(), false}} {
		key, err := ecdsa.GenerateKey(c.curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for range 200 {
			sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
			if err != nil {
				t.Fatal(err)
			}
			if fits, parsed := ecdsaSigFits256(sig); !parsed || fits != c.want {
				t.Fatalf("%s signature: fits %v parsed %v, want fits %v", c.curve.Params().Name, fits, parsed, c.want)
			}
		}
	}
}

// The prober records what the served chain shows, from the same handshake
// as the recorded certificate.
func TestProbeRecordsCertKeys(t *testing.T) {
	cases := []struct {
		name     string
		cert     tls.Certificate
		wantCA   model.CAKeyFinding
		wantLeaf bool
	}{
		{"P-256 intermediate", fx.ChainCert(t, elliptic.P256(), elliptic.P384()), model.CAKeyIssuing, false},
		{"P-256 root, not served", fx.ChainCert(t, elliptic.P384(), elliptic.P256()), model.CAKeyRootInferred, false},
		{"P-384 throughout", fx.ChainCert(t, elliptic.P384(), elliptic.P384()), model.CAKeyNone, false},
		{"self-signed P-384 server certificate", fx.Cert(t), model.CAKeyNone, false},
		{"P-256 server key", p256ServerCert(t), model.CAKeyNone, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr := fx.GoServer(t, &tls.Config{Certificates: []tls.Certificate{c.cert}})
			r := probeAddr(t, addr)
			if r.CertKeys.CA != c.wantCA || r.CertKeys.LeafP256 != c.wantLeaf {
				t.Errorf("CertKeys = %+v, want CA %v, LeafP256 %v", r.CertKeys, c.wantCA, c.wantLeaf)
			}
		})
	}
}

// p256ServerCert is a self-signed server certificate with a P-256 key.
func p256ServerCert(t *testing.T) tls.Certificate {
	n := issue(t, fx.CN, kP256, nil, false)
	return tls.Certificate{Certificate: [][]byte{n.cert.Raw}, PrivateKey: n.key}
}

// A hostile server can send hundreds of CA certificates with one name.
// Path building must stay cheap: it runs on every endpoint, under the
// session's lock, outside any deadline.
func TestCertKeysBoundsTheWorkOnHostileChains(t *testing.T) {
	const n = 600 // about 150 KB, well inside crypto/tls's limit on a Certificate message
	pubs := make([]ed25519.PublicKey, n+1)
	privs := make([]ed25519.PrivateKey, n+1)
	for i := range pubs {
		var err error
		if pubs[i], privs[i], err = ed25519.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(pub ed25519.PublicKey, signer ed25519.PrivateKey, isCA bool) *x509.Certificate {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: "X"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: isCA}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// CA i has key i and is signed by key i+1; the leaf is signed by key 0.
	// Served last-first, so the right issuer is always the last candidate.
	chain := []*x509.Certificate{mk(pubs[n], privs[0], false)}
	for i := n - 1; i >= 0; i-- {
		chain = append(chain, mk(pubs[i], privs[i+1], true))
	}
	start := time.Now()
	certKeys(chain)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("certKeys took %v on %d same-named CAs; want it bounded", d, n)
	}
}

// resignSHA1 re-signs an RSA-signed certificate with SHA-1, as old CAs did
// (crypto/x509 no longer makes SHA-1 signatures).
func resignSHA1(t *testing.T, c *x509.Certificate, key *rsa.PrivateKey) *x509.Certificate {
	t.Helper()
	var cert struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &cert); err != nil {
		t.Fatal(err)
	}
	sha256RSA := []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b} // 1.2.840.113549.1.1.11
	sha1RSA := []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05}   // 1.2.840.113549.1.1.5, same length
	tbs := bytes.Replace(cert.TBS.FullBytes, sha256RSA, sha1RSA, 1)
	h := sha1.Sum(tbs)
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA1, h[:])
	if err != nil {
		t.Fatal(err)
	}
	cert.TBS = asn1.RawValue{FullBytes: tbs}
	cert.Alg.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	cert.Sig = asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}
	der, err := asn1.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	out, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if out.SignatureAlgorithm != x509.SHA1WithRSA {
		t.Fatalf("re-signed certificate has %v", out.SignatureAlgorithm)
	}
	return out
}

// crypto/x509 won't check a SHA-1 signature. The walk must still check it,
// or any CA with the issuer's name would pass for the issuer, in whatever
// order the server sent them.
func TestCertKeysChecksSHA1Signatures(t *testing.T) {
	p256Root := issue(t, "P-256 root", kP256, nil, true)
	realCA := issue(t, "Issuing CA", kRSA, p256Root, true)
	stale := issue(t, "Issuing CA", kP256, p256Root, true) // same name, P-256 key
	leaf := resignSHA1(t, issue(t, "www.example.com", kP384, realCA, false).cert, rsaKey)
	// The real path is leaf ← RSA CA ← served P-256 root: a P-256 key above
	// the issuing CA. The stale namesake must never be taken for the issuer.
	for _, chain := range [][]*x509.Certificate{
		{leaf, stale.cert, realCA.cert, p256Root.cert},
		{leaf, realCA.cert, stale.cert, p256Root.cert},
	} {
		if got := certKeys(chain).CA; got != model.CAKeyHigher {
			t.Errorf("CA = %v, want %v", got, model.CAKeyHigher)
		}
	}
}

// The inference holds whatever hash the P-256 key signed with.
func TestSignedByP256AnyHash(t *testing.T) {
	key := newKey(t, kP256)
	parent := issueFor(t, "P-256 CA", key, nil, true)
	for _, alg := range []x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512} {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: "c"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: alg}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent.cert, newKey(t, kP384).Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if c.SignatureAlgorithm != alg || !signedByP256(c) {
			t.Errorf("%v: signedByP256 = false", alg)
		}
	}
}

// zcrypto hands over raw certificates. If the server certificate can't be
// parsed there is no chain: the next one must not stand in for it.
func TestParseChain(t *testing.T) {
	root := issue(t, "P-384 root", kP384, nil, true)
	inter := issue(t, "P-256 CA", kP256, root, true)
	leaf := issue(t, "www.example.com", kP384, inter, false)
	bad := []byte{0x30, 0x03, 0x02, 0x01, 0x00}
	if got := parseChain([][]byte{bad, inter.cert.Raw}); got != nil {
		t.Errorf("unparsable server certificate: got %d certificates, want none", len(got))
	}
	got := parseChain([][]byte{leaf.cert.Raw, bad, inter.cert.Raw})
	if len(got) != 2 || !got[0].Equal(leaf.cert) || !got[1].Equal(inter.cert) {
		t.Errorf("got %d certificates, want the server certificate and the intermediate", len(got))
	}
	if parseChain(nil) != nil {
		t.Error("parseChain(nil) != nil")
	}
}

// A chain seen only through the zcrypto engine (a TLS 1.2 server that
// signs only with SHA-1) is checked like any other.
func TestProbeRecordsCertKeysFromZcrypto(t *testing.T) {
	r := probeAddr(t, fx.SHA1OnlyTLS12Server(t, fx.ChainCert(t, elliptic.P256(), elliptic.P384())))
	checkStatus(t, r, model.StatusOK)
	if r.TLS.ConfirmedBy["1.2"] != "zcrypto" || r.TLS.Versions["1.3"] != model.No {
		t.Fatalf("not a zcrypto-only endpoint: versions %v, confirmed by %v", r.TLS.Versions, r.TLS.ConfirmedBy)
	}
	if r.CertKeys.CA != model.CAKeyIssuing {
		t.Errorf("CertKeys = %+v, want CA %v", r.CertKeys, model.CAKeyIssuing)
	}
}

// The prober records the fingerprint of the server certificate it
// records, for the --openssl cross-check to compare with.
func TestProbeRecordsTheServerCertificateFingerprint(t *testing.T) {
	cert := fx.ChainCert(t, elliptic.P256(), elliptic.P384())
	addr := fx.GoServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	r := probeAddr(t, addr)
	sum := sha256.Sum256(cert.Certificate[0])
	if want := hex.EncodeToString(sum[:]); r.CertFingerprint() != want {
		t.Errorf("cert.sha256 = %q, want %q", r.CertFingerprint(), want)
	}
	if r.Cert.IssuerCN == "" || r.Cert.IssuerCN == r.Cert.SubjectCN {
		t.Errorf("cert.issuer_cn = %q; want the issuing CA's CN", r.Cert.IssuerCN)
	}
	if unreached := Blank(model.Endpoint{}, time.Now()); unreached.CertFingerprint() != "" {
		t.Errorf("a blank record has a fingerprint %q", unreached.CertFingerprint())
	}
}

// ChainKeys, MaxChainCerts and PublicKeyAlg are what the --openssl
// cross-check uses to read OpenSSL's copy of the chain: the same code as
// pqsweep's own reading, not a second implementation.
func TestChainKeysIsCertKeys(t *testing.T) {
	root := issue(t, "P-384 root", kP384, nil, true)
	p256Int := issue(t, "P-256 issuing CA", kP256, root, true)
	leaf := issue(t, "www.example.com", kP256, p256Int, false)
	chain := served(leaf, p256Int)
	if got, want := ChainKeys(chain), certKeys(chain); got != want {
		t.Errorf("ChainKeys = %+v, certKeys = %+v", got, want)
	}
	if MaxChainCerts != maxChainCerts {
		t.Errorf("MaxChainCerts = %d, want %d", MaxChainCerts, maxChainCerts)
	}
	if got := PublicKeyAlg(leaf.cert); got != "ECDSA-P256" {
		t.Errorf("PublicKeyAlg = %q", got)
	}
}
