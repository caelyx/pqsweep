package assess_test

// End to end: each kind of server the tool must tell apart, through the
// real prober and Assess, checked against the verdict it should get.

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	ztls "github.com/zmap/zcrypto/tls"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
	fx "github.com/caelyx/pqsweep/internal/testutil/tlsfixture"
)

func verdictOf(t *testing.T, addr string) model.Assessment {
	t.Helper()
	a, _ := verdictWith(t, addr, false)
	return a
}

// verdictWith probes addr (in quick mode if asked) and returns the verdict
// and the number of handshakes.
func verdictWith(t *testing.T, addr string, quick bool) (model.Assessment, int) {
	t.Helper()
	ap := netip.MustParseAddrPort(addr)
	// 2 s, as in the probe tests: pure ML-KEM handshakes under -race on a
	// busy CI runner can exceed a few hundred milliseconds.
	p := probe.New(probe.Options{ConnectTimeout: time.Second, HandshakeTimeout: 2 * time.Second, Quick: quick})
	r := p.Probe(context.Background(), model.Endpoint{IP: ap.Addr(), Port: ap.Port()})
	return assess.Assess(r), r.Probes
}

// preferClassical supports X25519MLKEM768 but picks X25519 when it is offered.
func preferClassical(t *testing.T) string {
	cert := fx.Cert(t)
	return fx.GoServer(t, &tls.Config{GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
		for _, g := range chi.SupportedCurves {
			if g == tls.X25519 {
				cfg.CurvePreferences = []tls.CurveID{tls.X25519}
			}
		}
		return cfg, nil
	}})
}

func TestSpecFixturesGetTheirSpecifiedVerdicts(t *testing.T) {
	all := func() []uint16 {
		var ids []uint16
		for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			ids = append(ids, cs.ID)
		}
		return ids
	}
	cases := []struct {
		name   string
		addr   func(t *testing.T) string
		class  model.Classification // "" means none
		tier   model.Tier
		reason string // substring
	}{
		{"all three hybrids (Go default)", func(t *testing.T) string { return fx.GoServer(t, &tls.Config{}) },
			model.ClassPQPreferred, model.TierGood, "PQ preferred (X25519MLKEM768)"},
		{"TLS 1.3 + X25519MLKEM768 only", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
		}, model.ClassPQOnly, model.TierGood, "PQ only (X25519MLKEM768)"},
		{"TLS 1.3, classical only", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
		}, model.ClassTLS13NoPQ, model.TierUpgrade, "TLS 1.3 without PQ groups"},
		{"SecP256r1MLKEM768 + X25519", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519}})
		}, model.ClassPQAvailable, model.TierReconfigure, "get X25519"},
		{"server preferring classical", preferClassical, model.ClassPQAvailable, model.TierReconfigure, "PQ supported (X25519MLKEM768)"},
		{"TLS 1.3, MLKEM1024 only", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.MLKEM1024}})
		}, model.ClassPQOnly, model.TierGood, "browser-like clients can't connect"},
		{"zcrypto, MLKEM512 only", func(t *testing.T) string { return fx.ZServer(t, ztls.MLKEM512) },
			model.ClassPQOnly, model.TierGood, "PQ only (MLKEM512)"},
		{"zcrypto, MLKEM768 only", func(t *testing.T) string { return fx.ZServer(t, ztls.MLKEM768) },
			model.ClassPQOnly, model.TierGood, "PQ only (MLKEM768)"},
		{"two PQ groups, classical preferred", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519}})
		}, model.ClassPQAvailable, model.TierReconfigure, "PQ supported (SecP256r1MLKEM768"},
		{"TLS 1.2 only", func(t *testing.T) string { return fx.GoServer(t, &tls.Config{MaxVersion: tls.VersionTLS12}) },
			model.ClassNoTLS13, model.TierUpgrade, "Max TLS 1.2"},
		{"TLS 1.0-1.2", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: all()})
		}, model.ClassNoTLS13, model.TierUpgrade, "TLS 1.0/1.1 enabled"},
		{"mTLS required", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{ClientAuth: tls.RequireAnyClientCert})
		}, model.ClassPQPreferred, model.TierGood, "client certificate required"},
		{"mTLS required, TLS 1.2 only", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{ClientAuth: tls.RequireAnyClientCert, MaxVersion: tls.VersionTLS12})
		}, model.ClassNoTLS13, model.TierUpgrade, "client certificate required"},
		{"mTLS optional", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{ClientAuth: tls.RequestClientCert})
		}, model.ClassPQPreferred, model.TierGood, "PQ preferred (X25519MLKEM768); classical also accepted"},
		// The zcrypto V-fallback confirms TLS 1.2 where crypto/tls is refused.
		{"TLS 1.0-1.2, SHA-1 signatures only", func(t *testing.T) string { return fx.SHA1OnlyServer(t) },
			model.ClassNoTLS13, model.TierUpgrade, "Max TLS 1.2"},
		// Known limitation: no probe offers finite-field DHE
		// suites, so a DHE-only server is not assessed rather than red.
		{"TLS 1.2, DHE suites only (known limitation)", func(t *testing.T) string { return fx.DHEOnlyServer(t) },
			"", model.TierNotAssessed, "handshake failed: received TLS alert"},
		{"plain TCP, not TLS", func(t *testing.T) string {
			return fx.RawServer(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n")) })
		}, "", model.TierNotAssessed, "no TLS"},
		{"closed port", func(t *testing.T) string { return fx.ClosedPort(t) }, "", model.TierNotAssessed, "closed"},
		{"middlebox dropping large ClientHellos", func(t *testing.T) string {
			return fx.SizeLimitProxy(t, fx.GoServer(t, &tls.Config{}), 1024)
		}, "", model.TierUpgrade, "large ClientHello dropped"},
		{"every handshake refused", func(t *testing.T) string {
			return fx.GoServer(t, &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				return nil, errors.New("refused")
			}})
		}, "", model.TierNotAssessed, "handshake failed"},
	}
	for _, c := range cases {
		t.Run(c.name+" (quick)", func(t *testing.T) {
			// --quick gives the same tier and classification with no more
			// handshakes. Its reason may name fewer PQ
			// groups (only those it confirmed) and may lack the TLS 1.0/1.1
			// note (those versions may not be tested).
			addr := c.addr(t)
			full, fullProbes := verdictWith(t, addr, false)
			quick, quickProbes := verdictWith(t, addr, true)
			strip := func(s string) string {
				return groupList.ReplaceAllString(strings.ReplaceAll(s, " · TLS 1.0/1.1 enabled", ""), "(…)")
			}
			if quick.Tier != full.Tier || classString(quick.Classification) != classString(full.Classification) || strip(quick.Reason) != strip(full.Reason) {
				t.Errorf("quick %s %q %q != full %s %q %q", quick.Tier, classString(quick.Classification), quick.Reason,
					full.Tier, classString(full.Classification), full.Reason)
			}
			if quickProbes > fullProbes {
				t.Errorf("quick used %d handshakes, full %d", quickProbes, fullProbes)
			}
		})
		t.Run(c.name, func(t *testing.T) {
			a := verdictOf(t, c.addr(t))
			var class model.Classification
			if a.Classification != nil {
				class = *a.Classification
			}
			if class != c.class || a.Tier != c.tier || !strings.Contains(a.Reason, c.reason) {
				t.Errorf("got %q %s %q; want %q %s containing %q", class, a.Tier, a.Reason, c.class, c.tier, c.reason)
			}
		})
	}
}

// A path that closes every connection after the first with no TLS alert (a
// load balancer, rate limiter or busy device): what the first connection
// proved stands, and nothing is read from the rest. Before, these read as
// PQ_ONLY and TLS13_NO_PQ/UPGRADE.
func TestConnectionsClosedWithoutAnAlertAreNotReadAsNo(t *testing.T) {
	goDefault := func(t *testing.T) string { return fx.GoServer(t, &tls.Config{}) }
	for _, c := range []struct {
		name   string
		server func(t *testing.T) string
		act    fx.Action
		class  model.Classification
		tier   model.Tier
		reason string
	}{
		{"Go default, reset", goDefault, fx.Reset, model.ClassPQPreferred, model.TierGood, "PQ preferred (X25519MLKEM768); classical acceptance inconclusive"},
		{"Go default, clean close", goDefault, fx.Close, model.ClassPQPreferred, model.TierGood, "PQ preferred (X25519MLKEM768); classical acceptance inconclusive"},
		{"classical preferred, reset", preferClassical, fx.Reset, "", model.TierNotAssessed, "inconclusive: some PQ probes didn't complete"},
	} {
		for _, quick := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s (quick %v)", c.name, quick), func(t *testing.T) {
				addr := fx.Front(t, c.server(t), func(n, _ int) fx.Action {
					if n == 1 {
						return fx.Forward
					}
					return c.act
				})
				a, _ := verdictWith(t, addr, quick)
				if classString(a.Classification) != string(c.class) || a.Tier != c.tier || a.Reason != c.reason {
					t.Errorf("got %q %s %q; want %q %s %q", classString(a.Classification), a.Tier, a.Reason, c.class, c.tier, c.reason)
				}
			})
		}
	}
}

// One failed first connection is not large-ClientHello intolerance: the
// browser-like handshake is retried once, and the verdict is the server's
// own. Before, this was UPGRADE, "large
// ClientHello dropped".
func TestOneFailedFirstConnectionDoesNotMeanUpgrade(t *testing.T) {
	for _, quick := range []bool{false, true} {
		addr := fx.Front(t, fx.GoServer(t, &tls.Config{}), func(n, _ int) fx.Action {
			if n == 1 {
				return fx.Reset
			}
			return fx.Forward
		})
		a, _ := verdictWith(t, addr, quick)
		if classString(a.Classification) != string(model.ClassPQPreferred) || a.Tier != model.TierGood ||
			a.Reason != "PQ preferred (X25519MLKEM768); classical also accepted" {
			t.Errorf("quick %v: got %q %s %q", quick, classString(a.Classification), a.Tier, a.Reason)
		}
	}
}

// groupList matches a parenthesised list of group names in a reason.
var groupList = regexp.MustCompile(`\(([A-Za-z0-9]+(, )?)+\)`)

func classString(c *model.Classification) string {
	if c == nil {
		return ""
	}
	return string(*c)
}

// End to end for the connect-timeout cause: the reason follows the kind of
// failure the prober recorded, not the wording of the dialler's error.
func TestConnectTimeoutReasonDoesNotDependOnErrorWording(t *testing.T) {
	p := probe.New(probe.Options{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, slowDial{} }})
	r := p.Probe(context.Background(), model.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Port: 1})
	if a := assess.Assess(r); a.Reason != "timeout: no TCP connection" {
		t.Errorf("reason = %q (error %q), want the TCP timeout", a.Reason, *r.Error)
	}
}

type slowDial struct{}

func (slowDial) Error() string   { return "no answer from the far end" }
func (slowDial) Timeout() bool   { return true }
func (slowDial) Temporary() bool { return true }

// A served chain with an ECDSA P-256 CA key gets the note, and the
// verdict is still about key exchange.
func TestP256CAChainGetsTheNoteAndKeepsItsVerdict(t *testing.T) {
	cases := []struct {
		name string
		cert tls.Certificate
		note string // "" means no P-256 note at all
	}{
		{"P-256 intermediate", fx.ChainCert(t, elliptic.P256(), elliptic.P384()), "issuing CA key is ECDSA P-256: Chrome plans to distrust it from 15 Mar 2027 — get a replacement certificate from a CA without a P-256 key"},
		{"P-256 root, not served", fx.ChainCert(t, elliptic.P384(), elliptic.P256()), "root CA key looks ECDSA P-256 (inferred): Chrome may distrust from 15 Mar 2027"},
		{"P-384 throughout", fx.ChainCert(t, elliptic.P384(), elliptic.P384()), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := verdictOf(t, fx.GoServer(t, &tls.Config{Certificates: []tls.Certificate{c.cert}}))
			if a.Tier != model.TierGood || !strings.HasPrefix(a.Reason, "PQ preferred (X25519MLKEM768)") {
				t.Errorf("verdict %s %q; want GOOD, PQ preferred", a.Tier, a.Reason)
			}
			if c.note == "" && strings.Contains(a.Reason, "P-256") {
				t.Errorf("reason %q; want no P-256 note", a.Reason)
			}
			if c.note != "" && !strings.HasSuffix(a.Reason, " · "+c.note) {
				t.Errorf("reason %q; want it to end with %q", a.Reason, c.note)
			}
		})
	}
}
