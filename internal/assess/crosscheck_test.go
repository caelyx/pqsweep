package assess

import (
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

func checked(result model.OpenSSLResult, ownCA, theirCA model.CAKeyFinding, ownKey, theirKey model.TriState, leafAlg string) *model.OpenSSLChain {
	match := model.ServerCertSame
	if result == model.OpenSSLDifferentCert {
		match = model.ServerCertDifferent
	}
	return &model.OpenSSLChain{
		Result:        result,
		ServerCert:    &match,
		P256CA:        &model.FindingPair{PQSweep: ownCA, OpenSSL: theirCA},
		ServerKeyP256: &model.KeyPair{PQSweep: ownKey, OpenSSL: theirKey},
		Certs:         []model.ChainCert{{Subject: "CN=a", PublicKeyAlg: leafAlg}},
	}
}

// A note is added only when openssl disagrees or was sent another
// certificate; it never changes the verdict or the notes before it.
func TestCrossCheckNotes(t *testing.T) {
	failedMsg := "openssl didn't finish within 8s"
	failed := &model.OpenSSLChain{Result: model.OpenSSLFailed, Error: &failedMsg}
	cases := []struct {
		name string
		oc   *model.OpenSSLChain
		want string // appended to the reason without the cross-check
	}{
		{"not run", nil, ""},
		{"agrees", checked(model.OpenSSLAgrees, model.CAKeyIssuing, model.CAKeyIssuing, model.No, model.No, "ECDSA-P384"), ""},
		{"failed", failed, ""},
		{"openssl finds none", checked(model.OpenSSLDisagrees, model.CAKeyIssuing, model.CAKeyNone, model.No, model.No, "ECDSA-P384"),
			" · openssl cross-check disagrees: in the chain openssl was sent, no CA's key is ECDSA P-256"},
		{"openssl finds the issuing CA's", checked(model.OpenSSLDisagrees, model.CAKeyNone, model.CAKeyIssuing, model.No, model.No, "ECDSA-P384"),
			" · openssl cross-check disagrees: in the chain openssl was sent, the issuing CA's key is ECDSA P-256"},
		{"inferred issuing", checked(model.OpenSSLDisagrees, model.CAKeyNone, model.CAKeyIssuingInferred, model.No, model.No, "ECDSA-P384"),
			" · openssl cross-check disagrees: in the chain openssl was sent, the issuing CA's key looks ECDSA P-256 (inferred)"},
		{"higher", checked(model.OpenSSLDisagrees, model.CAKeyNone, model.CAKeyHigher, model.No, model.No, "ECDSA-P384"),
			" · openssl cross-check disagrees: in the chain openssl was sent, a higher CA's key is ECDSA P-256"},
		{"inferred root", checked(model.OpenSSLDisagrees, model.CAKeyNone, model.CAKeyRootInferred, model.No, model.No, "ECDSA-P384"),
			" · openssl cross-check disagrees: in the chain openssl was sent, the root's key looks ECDSA P-256 (inferred)"},
		{"server key only", checked(model.OpenSSLDisagrees, model.CAKeyNone, model.CAKeyNone, model.No, model.Yes, "ECDSA-P256"),
			" · openssl cross-check disagrees: in the chain openssl was sent, the server key is ECDSA P-256"},
		{"both", checked(model.OpenSSLDisagrees, model.CAKeyIssuing, model.CAKeyNone, model.Yes, model.No, "ECDSA-P384"),
			" · openssl cross-check disagrees: in the chain openssl was sent, no CA's key is ECDSA P-256, and the server key isn't ECDSA P-256"},
		{"another certificate", checked(model.OpenSSLDifferentCert, model.CAKeyIssuing, model.CAKeyNone, model.No, model.No, "RSA-2048"),
			" · openssl cross-check: openssl was sent a different server certificate (RSA-2048), so it can't confirm this chain"},
		{"pqsweep recorded none", checked(model.OpenSSLDifferentCert, model.CAKeyNone, model.CAKeyNone, model.NotTested, model.No, "RSA-2048"),
			" · openssl cross-check: pqsweep recorded no server certificate to compare with openssl's (RSA-2048)"},
	}
	good := spec{defaultGroup: "X25519MLKEM768", groups: map[string]model.TriState{"X25519MLKEM768": yes}, classical: yes, v13: yes, v12: yes}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := build(good)
			r.CertKeys = model.CertKeys{CA: model.CAKeyIssuing}
			want := Assess(r)
			r.OpenSSLChain = c.oc
			got := Assess(r)
			if got.Tier != want.Tier || got.TierRank != want.TierRank || !equalClass(got.Classification, want.Classification) || got.Cause != want.Cause {
				t.Errorf("the cross-check changed the verdict: %+v, want %+v", got, want)
			}
			if got.Reason != want.Reason+c.want {
				t.Errorf("reason = %q\nwant     %q", got.Reason, want.Reason+c.want)
			}
			r.Assessment = got
			if HasP256CA(r) != true {
				t.Error("the cross-check changed HasP256CA")
			}
		})
	}
}

// As with the P-256 notes, an endpoint that wasn't assessed gets no
// cross-check note.
func TestCrossCheckNoteNotOnUnassessedEndpoints(t *testing.T) {
	r := build(spec{defaultGroup: "X25519", groups: map[string]model.TriState{"SecP256r1MLKEM768": inc}, classical: yes, v13: yes})
	r.OpenSSLChain = checked(model.OpenSSLDifferentCert, model.CAKeyNone, model.CAKeyNone, model.No, model.No, "RSA-2048")
	if a := Assess(r); a.Tier != model.TierNotAssessed || strings.Contains(a.Reason, "openssl") {
		t.Errorf("tier %s, reason %q", a.Tier, a.Reason)
	}
}

// The README's recipe finds the CA notes by "CA key": no cross-check note
// may say it.
func TestCrossCheckNotesDontSayCAKey(t *testing.T) {
	for f := range caKeyNote {
		for _, own := range []model.CAKeyFinding{model.CAKeyNone, model.CAKeyIssuing} {
			oc := checked(model.OpenSSLDisagrees, own, f, model.Yes, model.No, "RSA-2048")
			if n := crossCheckNote(oc); strings.Contains(n, "CA key") {
				t.Errorf("note %q says \"CA key\"", n)
			}
		}
	}
	if n := crossCheckNote(checked(model.OpenSSLDisagrees, model.CAKeyIssuing, model.CAKeyNone, model.No, model.No, "x")); strings.Contains(n, "CA key") {
		t.Errorf("note %q says \"CA key\"", n)
	}
}

func TestCrossCheckSummary(t *testing.T) {
	assessed := func(oc *model.OpenSSLChain, tier model.Tier) model.Result {
		return model.Result{Status: model.StatusOK, OpenSSLChain: oc, Assessment: model.Assessment{Tier: tier}}
	}
	agree := checked(model.OpenSSLAgrees, 0, 0, model.No, model.No, "x")
	rs := []model.Result{
		assessed(agree, model.TierGood), assessed(agree, model.TierUpgrade),
		assessed(checked(model.OpenSSLDisagrees, 0, model.CAKeyIssuing, model.No, model.No, "x"), model.TierGood),
		assessed(checked(model.OpenSSLDifferentCert, 0, 0, model.No, model.No, "x"), model.TierReconfigure),
		assessed(&model.OpenSSLChain{Result: model.OpenSSLFailed}, model.TierGood),
		assessed(agree, model.TierNotAssessed), // not assessed: not counted
		{Status: model.StatusTimeout, Assessment: model.Assessment{Tier: model.TierNotAssessed}},
	}
	want := "openssl cross-check of the served chains, using LibreSSL 3.3.6: 2 agree · 1 disagrees · 1 was sent a different server certificate · 1 failed (details: openssl_chain in JSON Lines; openssl_result and openssl_detail in the CSV)"
	if got := CrossCheckSummary("LibreSSL 3.3.6", rs); got != want {
		t.Errorf("summary = %q\nwant      %q", got, want)
	}
	one := []model.Result{assessed(checked(model.OpenSSLDisagrees, 0, 0, model.No, model.No, "x"), model.TierGood)}
	if got := CrossCheckSummary("v", one); !strings.Contains(got, "0 agree · 1 disagrees · 0 were sent a different server certificate · 0 failed") {
		t.Errorf("summary = %q", got)
	}
	two := []model.Result{assessed(agree, model.TierGood), assessed(&model.OpenSSLChain{Result: model.OpenSSLFailed}, model.TierGood)}
	if got := CrossCheckSummary("v", two); !strings.Contains(got, "1 agrees · 0 disagree ·") {
		t.Errorf("summary = %q", got)
	}
}
