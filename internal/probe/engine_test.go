package probe

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	ztls "github.com/zmap/zcrypto/tls"
)

// try makes one attempt through e against addr.
func try(t *testing.T, e engine, addr string, a attempt, timeout time.Duration) outcome {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	return e.handshake(context.Background(), conn, a)
}

func tls13(groups ...tls.CurveID) attempt {
	return attempt{minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, groups: groups}
}

func TestStdEngineReportsVersionGroupAndCertificate(t *testing.T) {
	addr := goServer(t, &tls.Config{})
	o := try(t, engineFor(EngineStd), addr, tls13(tls.X25519MLKEM768), 2*time.Second)
	if !o.ok || o.version != tls.VersionTLS13 || o.group != tls.X25519MLKEM768 {
		t.Fatalf("outcome = %+v, want ok TLS 1.3 X25519MLKEM768", o)
	}
	if len(o.certs) == 0 || o.certs[0].Subject.CommonName != fixtureCN {
		t.Errorf("certs = %v, want the fixture certificate", o.certs)
	}
	if o.certRequested {
		t.Error("certRequested = true without a CertificateRequest")
	}
}

func TestEnginesReportReceivedAlertCodes(t *testing.T) {
	cases := []struct {
		name   string
		engine Engine
		addr   string
		a      attempt
		alert  uint8
	}{
		{"std group mismatch", EngineStd, goServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}),
			tls13(tls.SecP256r1MLKEM768), alertHandshakeFailure},
		{"std version mismatch", EngineStd, goServer(t, &tls.Config{MaxVersion: tls.VersionTLS12}),
			tls13(tls.X25519), alertProtocolVersion},
		{"zcrypto group mismatch", EngineZcrypto, zServer(t, ztls.MLKEM512),
			tls13(groupMLKEM768), alertHandshakeFailure},
	}
	for _, c := range cases {
		o := try(t, engineFor(c.engine), c.addr, c.a, 2*time.Second)
		if o.ok || o.fail != failAlert || o.alert != c.alert {
			t.Errorf("%s: outcome = %+v, want alert %d", c.name, o, c.alert)
		}
	}
}

func TestStdEngineClassifiesNonTLSTimeoutAndClosed(t *testing.T) {
	sshBanner := rawServer(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n")) })
	silent := rawServer(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	hangUp := rawServer(t, func(c net.Conn) { c.Read(make([]byte, 1)) })
	reset := sizeLimitProxy(t, goServer(t, &tls.Config{}), 100)

	cases := []struct {
		name string
		addr string
		want failKind
	}{
		{"non-TLS", sshBanner, failNotTLS},
		{"silent", silent, failTimeout},
		{"hang-up", hangUp, failClosed},
		{"reset", reset, failClosed},
	}
	for _, c := range cases {
		o := try(t, engineFor(EngineStd), c.addr, attempt{minVersion: tls.VersionTLS10, maxVersion: tls.VersionTLS13}, 300*time.Millisecond)
		if o.ok || o.fail != c.want {
			t.Errorf("%s: fail = %v (err %v), want %v", c.name, o.fail, o.err, c.want)
		}
	}
}

func TestStdEngineDetectsClientCertificateRequests(t *testing.T) {
	read := 250 * time.Millisecond

	// TLS 1.3, required: the handshake completes; the refusal arrives after.
	addr := goServer(t, &tls.Config{ClientAuth: tls.RequireAnyClientCert})
	o := try(t, engineFor(EngineStd), addr, attempt{minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, mtlsRead: read}, 2*time.Second)
	if !o.ok || !o.certRequested || !o.postAlertSeen || o.postAlert != alertCertificateRequired {
		t.Errorf("TLS 1.3 required: outcome = %+v, want ok, requested, post-alert 116", o)
	}

	// TLS 1.3, optional: no refusal follows.
	addr = goServer(t, &tls.Config{ClientAuth: tls.RequestClientCert})
	o = try(t, engineFor(EngineStd), addr, attempt{minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, mtlsRead: read}, 2*time.Second)
	if !o.ok || !o.certRequested || o.postAlertSeen {
		t.Errorf("TLS 1.3 optional: outcome = %+v, want ok, requested, no post-alert", o)
	}

	// TLS 1.2, required: the handshake fails, but the version was accepted.
	addr = goServer(t, &tls.Config{ClientAuth: tls.RequireAnyClientCert, MaxVersion: tls.VersionTLS12})
	o = try(t, engineFor(EngineStd), addr, attempt{minVersion: tls.VersionTLS12, maxVersion: tls.VersionTLS12}, 2*time.Second)
	if o.ok || !o.certRequested || o.fail != failAlert || o.version != tls.VersionTLS12 || !o.accepted() {
		t.Errorf("TLS 1.2 required: outcome = %+v, want failed-but-accepted TLS 1.2", o)
	}

	// Without mtlsRead, no post-handshake read happens.
	addr = goServer(t, &tls.Config{ClientAuth: tls.RequireAnyClientCert})
	o = try(t, engineFor(EngineStd), addr, tls13(), 2*time.Second)
	if !o.ok || o.postAlertSeen {
		t.Errorf("no mtlsRead: outcome = %+v, want ok without post-read", o)
	}
}

func TestEveryProbeGroupHandshakesThroughItsEngine(t *testing.T) {
	for _, g := range PQGroups() {
		if !g.Probe {
			continue
		}
		t.Run(g.Name, func(t *testing.T) {
			var addr string
			switch g.Engine {
			case EngineStd:
				addr = goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g.ID}})
			case EngineZcrypto:
				addr = zServer(t, ztls.CurveID(g.ID))
			default:
				t.Fatalf("unknown engine %q", g.Engine)
			}
			o := try(t, engineFor(g.Engine), addr, tls13(g.ID), 2*time.Second)
			if !o.ok || o.group != g.ID || o.version != tls.VersionTLS13 {
				t.Errorf("outcome = %+v (err %v), want ok with group %s", o, o.err, g.Name)
			}
			// And a server without the group refuses it.
			other := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
			if o := try(t, engineFor(g.Engine), other, tls13(g.ID), 2*time.Second); o.ok || o.fail != failAlert {
				t.Errorf("against an X25519-only server: outcome = %+v, want an alert", o)
			}
		})
	}
}

func TestRegistryCoversAllSixPQGroupsAndTheOffers(t *testing.T) {
	names := map[string]bool{}
	for _, g := range Groups {
		if names[g.Name] {
			t.Errorf("duplicate group name %q", g.Name)
		}
		names[g.Name] = true
	}
	var pq []string
	for _, g := range PQGroups() {
		pq = append(pq, g.Name)
	}
	if len(pq) != 6 {
		t.Errorf("PQ groups = %v, want the 3 hybrids and 3 pure ML-KEM groups", pq)
	}
	for _, offer := range [][]tls.CurveID{BrowserLikeOffer, ClassicalOffer, FallbackOffer} {
		for _, id := range offer {
			if _, ok := GroupByID(id); !ok {
				t.Errorf("offer group %v isn't in the registry", id)
			}
		}
	}
	if g, _ := GroupByID(tls.CurveP256); g.Name != "P-256" {
		t.Errorf("P-256 name = %q", g.Name)
	}
}
