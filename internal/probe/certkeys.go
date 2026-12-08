package probe

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	_ "crypto/md5" // registers MD5 for old signatures
	"crypto/rsa"
	_ "crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"

	"github.com/caelyx/pqsweep/internal/model"
)

// certKeys looks for ECDSA P-256 keys in a served chain, server
// certificate first: on the CAs, which Chrome plans to stop trusting, and
// on the server certificate itself. Nothing is validated and nothing is
// fetched: it reads the keys of the CA certificates the server sent, and
// infers the curve of a key it didn't send (usually the root's) from that
// key's signature.
//
// Paths are built from the server certificate up, by name and signature,
// so certificates sent out of order are put in order and ones that aren't
// on a path are ignored. A CA can be sent in more than one copy, such as
// self-signed and cross-signed by an older root: every path is followed,
// and the strongest finding on any of them is reported, so the order the
// copies were sent in doesn't matter.
func certKeys(chain []*x509.Certificate) model.CertKeys {
	var ck model.CertKeys
	if len(chain) == 0 {
		return ck
	}
	// A real chain has a handful of certificates. A hostile one can have
	// hundreds with one name, and finding issuers costs up to one
	// signature check per pair: only the first few are looked at.
	chain = chain[:min(len(chain), maxChainCerts)]
	leaf := chain[0]
	ck.LeafP256 = isP256(leaf.PublicKey)
	if selfSigned(leaf) {
		return ck // no CA: it isn't trusted by default anyway
	}
	note := func(f model.CAKeyFinding) { ck.CA = max(ck.CA, f) }
	// A breadth-first walk over the served certificates that are on some
	// path up from the server certificate (index 0), each visited once at
	// its least depth, which gives its strongest finding. A self-signed CA
	// ends a path.
	depth := make([]int, len(chain)) // 0: not reached (the server certificate is never revisited)
	queue := []int{0}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		cur := chain[c]
		issuers := issuersOf(chain, cur)
		if len(issuers) == 0 {
			// cur's issuer wasn't served. Its key signed cur.
			if signedByP256(cur) {
				if depth[c] == 0 {
					note(model.CAKeyIssuingInferred)
				} else {
					note(model.CAKeyRootInferred)
				}
			}
			continue
		}
		for _, i := range issuers {
			if depth[i] != 0 {
				continue
			}
			depth[i] = depth[c] + 1
			ca := chain[i]
			if isP256(ca.PublicKey) {
				if depth[i] == 1 {
					note(model.CAKeyIssuing)
				} else {
					note(model.CAKeyHigher)
				}
			}
			if !selfSigned(ca) {
				queue = append(queue, i)
			}
		}
	}
	return ck
}

// ChainKeys is certKeys, for the --openssl cross-check: OpenSSL's copy of
// the served chain is read by the same code as pqsweep's own.
func ChainKeys(chain []*x509.Certificate) model.CertKeys { return certKeys(chain) }

// MaxChainCerts is maxChainCerts, for the --openssl cross-check, which
// reads no more of OpenSSL's copy of the chain than certKeys looks at.
const MaxChainCerts = maxChainCerts

// maxChainCerts is the most served certificates certKeys looks at,
// server certificate included. Each certificate's issuers are looked for
// once, so this bounds the work to 240 signature checks (one per ordered
// pair of certificates with matching names) and 16 self-signature checks.
// Leaving later certificates out can't make a finding stronger: a path
// then stops early, and what is inferred from the last signature it
// reached is still about the key that made that signature.
const maxChainCerts = 16

// issuersOf returns the indexes of the certificates in chain, other than
// the server certificate, that issued c: CA certificates whose subject is
// c's issuer and whose key verifies c's signature.
func issuersOf(chain []*x509.Certificate, c *x509.Certificate) []int {
	var out []int
	for i, cand := range chain[1:] {
		if cand == c || !bytes.Equal(cand.RawSubject, c.RawIssuer) {
			continue
		}
		// CheckSignatureFrom also refuses a parent that isn't a CA.
		if verified(c, cand.PublicKey, c.CheckSignatureFrom(cand)) {
			out = append(out, i+1)
		}
	}
	return out
}

// selfSigned reports whether c names itself as its issuer and its own key
// verifies its signature.
func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) &&
		verified(c, c.PublicKey, c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature))
}

// verified reports whether pub made c's signature, given the result of
// crypto/x509's check. crypto/x509 declines SHA-1 and MD5 signatures
// without looking at them; old chains still have them, so those are
// checked here. Without that, any CA with the right name would pass for
// the issuer.
func verified(c *x509.Certificate, pub any, err error) bool {
	if err == nil {
		return true
	}
	var insecure x509.InsecureAlgorithmError
	if !errors.As(err, &insecure) {
		return false
	}
	var h crypto.Hash
	switch c.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		h = crypto.SHA1
	case x509.MD5WithRSA:
		h = crypto.MD5
	default:
		return false
	}
	d := h.New()
	d.Write(c.RawTBSCertificate)
	digest := d.Sum(nil)
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return c.SignatureAlgorithm != x509.ECDSAWithSHA1 && rsa.VerifyPKCS1v15(k, h, digest, c.Signature) == nil
	case *ecdsa.PublicKey:
		return c.SignatureAlgorithm == x509.ECDSAWithSHA1 && ecdsa.VerifyASN1(k, digest, c.Signature)
	}
	return false
}

func isP256(pub any) bool {
	k, ok := pub.(*ecdsa.PublicKey)
	return ok && k.Curve != nil && k.Curve.Params().Name == "P-256"
}

// signedByP256 reports whether c's signature shows it was made with an
// ECDSA P-256 key.
func signedByP256(c *x509.Certificate) bool {
	switch c.SignatureAlgorithm {
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		fits, ok := ecdsaSigFits256(c.Signature)
		return ok && fits
	}
	return false
}

// ecdsaSigFits256 decodes a DER ECDSA signature and reports whether both r
// and s fit in 256 bits. Both are below the order of the signer's curve,
// so a P-256 signature always fits. For a P-384 (or P-521) signer, r and s
// are close to uniform below a 384-bit (521-bit) order, and the chance
// that both fit is about 2^-256: a signature that fits was made with a
// 256-bit curve, which in the web PKI means P-256. parsed is false if sig
// isn't a well-formed signature with positive r and s.
func ecdsaSigFits256(sig []byte) (fits, parsed bool) {
	var v struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig, &v)
	if err != nil || len(rest) > 0 || v.R == nil || v.S == nil || v.R.Sign() <= 0 || v.S.Sign() <= 0 {
		return false, false
	}
	return v.R.BitLen() <= 256 && v.S.BitLen() <= 256, true
}
