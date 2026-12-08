package probe

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
	fx "github.com/caelyx/pqsweep/internal/testutil/tlsfixture"

	"crypto/tls"
)

func TestCoversName(t *testing.T) {
	cases := []struct {
		name string
		cn   string
		sans []string
		sni  string
		want bool
	}{
		{"exact SAN", "", []string{"www.example.com"}, "www.example.com", true},
		{"SAN case and trailing dot", "", []string{"WWW.Example.COM."}, "www.example.com", true},
		{"other SAN", "", []string{"shop.example.com"}, "www.example.com", false},
		{"wildcard covers one label", "", []string{"*.example.com"}, "www.example.com", true},
		{"wildcard covers no more than one label", "", []string{"*.example.com"}, "a.b.example.com", false},
		{"wildcard doesn't cover the apex", "", []string{"*.example.com"}, "example.com", false},
		{"partial-label wildcard isn't honoured", "", []string{"w*.example.com"}, "www.example.com", false},
		{"wildcard only in the leftmost label", "", []string{"www.*.com"}, "www.example.com", false},
		// Lenient: a CA shouldn't issue *.com, but if one is served it isn't
		// taken as evidence of interception.
		{"a wildcard over a bare suffix still counts", "", []string{"*.com"}, "example.com", true},
		{"CN used when there are no SANs", "www.example.com", nil, "www.example.com", true},
		{"CN wildcard when there are no SANs", "*.example.com", nil, "www.example.com", true},
		{"CN ignored when there are SANs", "www.example.com", []string{"shop.example.com"}, "www.example.com", false},
		{"block page: no SANs, CN isn't a name", "Fortiguard SDNS Blocked Page", nil, "www.example.com", false},
		{"localhost default", "localhost.localdomain", nil, "www.example.com", false},
		{"IDN A-label", "", []string{"xn--bcher-kva.example"}, "xn--bcher-kva.example", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cert := &x509.Certificate{Subject: pkix.Name{CommonName: c.cn}, DNSNames: c.sans}
			if got := coversName(cert, c.sni); got != c.want {
				t.Errorf("coversName(CN %q, SANs %v, %q) = %v, want %v", c.cn, c.sans, c.sni, got, c.want)
			}
		})
	}
}

// The prober records coverage for an endpoint probed with SNI, and null
// for one probed without.
func TestProbeRecordsWhetherTheCertificateCoversTheName(t *testing.T) {
	cert := fx.Cert(t) // its names are the fixture's; "elsewhere.test" isn't one
	addr := fx.GoServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for sni, want := range map[string]*model.TriState{
		leaf.DNSNames[0]: ptrTri(model.Yes),
		"elsewhere.test": ptrTri(model.No),
		"":               nil,
	} {
		r := New(testOptions()).Probe(context.Background(), endpoint(t, addr, sni))
		if r.Cert == nil {
			t.Fatalf("%q: no certificate recorded", sni)
		}
		got := r.Cert.CoversName
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("SNI %q: covers_name = %v, want %v", sni, deref(got), deref(want))
		}
	}
}

func ptrTri(t model.TriState) *model.TriState { return &t }

func deref(t *model.TriState) any {
	if t == nil {
		return nil
	}
	return *t
}
