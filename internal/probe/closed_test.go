package probe

// A connection closed after the TCP handshake with no TLS alert says
// nothing about what the server supports: a load balancer, rate limiter or
// busy device on the path does the same.

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/tlsfixture"
)

// afterFirst forwards the first n connections and does act with the rest.
func afterFirst(n int, act tlsfixture.Action) func(int, int) tlsfixture.Action {
	return func(i, _ int) tlsfixture.Action {
		if i <= n {
			return tlsfixture.Forward
		}
		return act
	}
}

func TestCloseWithoutAlertOnFollowUpProbesIsInconclusive(t *testing.T) {
	for name, act := range map[string]tlsfixture.Action{"reset": tlsfixture.Reset, "clean close": tlsfixture.Close} {
		t.Run(name, func(t *testing.T) {
			// TLS 1.0-1.3 with the hybrids: truth is PQ preferred, legacy enabled.
			server := goServer(t, &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: allCipherSuites()})
			r := probeAddr(t, front(t, server, afterFirst(1, act)))

			checkStatus(t, r, model.StatusOK)
			if str(r.PQ.DefaultGroup) != "X25519MLKEM768" {
				t.Errorf("default_group = %s", str(r.PQ.DefaultGroup))
			}
			want := map[string]model.TriState{}
			for _, g := range PQGroups() {
				want[g.Name] = inc
			}
			want["X25519MLKEM768"] = yes
			checkMap(t, "groups", r.PQ.Groups, want)
			checkMap(t, "versions", r.TLS.Versions, versions(yes, inc, inc, inc))
			checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, inc)
			checkTri(t, "legacy_tls", r.Flags.LegacyTLS, inc)
			// The record says why.
			wantErr := "inconclusive probes: connection closed or reset without a TLS alert (" +
				"SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024, classical, TLS 1.2, TLS 1.1, TLS 1.0)"
			if str(r.Error) != wantErr {
				t.Errorf("error = %q\n      want %q", str(r.Error), wantErr)
			}
		})
	}
}

// One closed connection at the end must not turn "TLS 1.0: yes" into "no".
func TestSingleCloseOnALegacyProbeIsInconclusive(t *testing.T) {
	server := goServer(t, &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: allCipherSuites()})
	r := probeAddr(t, front(t, server, afterFirst(8, tlsfixture.Reset))) // P1, 5 groups, V1.2, V1.1, then V1.0
	checkStatus(t, r, model.StatusOK)
	checkMap(t, "versions", r.TLS.Versions, versions(yes, yes, yes, inc))
	checkTri(t, "legacy_tls", r.Flags.LegacyTLS, yes)
	if !strings.HasSuffix(str(r.Error), "without a TLS alert (TLS 1.0)") {
		t.Errorf("error = %q", str(r.Error))
	}
}

// An explicit TLS alert is still a "no", and a clean scan has no error.
func TestAlertOnFollowUpProbesIsStillNo(t *testing.T) {
	r := probeAddr(t, goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}))
	checkMap(t, "groups", r.PQ.Groups, pqGroups(map[string]model.TriState{"X25519MLKEM768": yes}))
	checkMap(t, "versions", r.TLS.Versions, versions(yes, no, no, no))
	checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, no)
	if r.Error != nil {
		t.Errorf("error = %q, want nil", *r.Error)
	}
}

// Timeouts were already inconclusive; the record now says so too.
func TestTimedOutFollowUpProbesAreNamed(t *testing.T) {
	o := testOptions()
	o.HandshakeTimeout = time.Second // long enough for the real handshakes under -race
	r := probeWith(t, o, front(t, goServer(t, &tls.Config{}), afterFirst(8, tlsfixture.Hang)))
	checkStatus(t, r, model.StatusOK)
	checkMap(t, "versions", r.TLS.Versions, versions(yes, yes, no, inc))
	if str(r.Error) != "inconclusive probes: timed out (TLS 1.0)" {
		t.Errorf("error = %q", str(r.Error))
	}
}

// "PQ only" needs every classical door seen shut: the classical
// TLS 1.3 probe refused and TLS 1.2, 1.1 and 1.0 refused. If a version
// probe was inconclusive, so is classical acceptance.
func TestClassicalAcceptanceNeedsEveryVersionProbeToSayNo(t *testing.T) {
	for _, quick := range []bool{false, true} {
		first := 7 // P1, 5 groups, then V1.2, V1.1, V1.0, then C
		if quick {
			first = 2 // P1, then V1.2, V1.1, V1.0, then C
		}
		o := testOptions()
		o.Quick = quick
		server := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
		r := probeWith(t, o, front(t, server, func(n, _ int) tlsfixture.Action {
			if n == first+1 { // V1.1
				return tlsfixture.Reset
			}
			return tlsfixture.Forward
		}))
		checkStatus(t, r, model.StatusOK)
		checkMap(t, "versions", r.TLS.Versions, versions(yes, no, inc, no))
		checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, inc)
		if want := "inconclusive probes: connection closed or reset without a TLS alert (TLS 1.1)"; str(r.Error) != want {
			t.Errorf("quick %v: error = %q, want %q", quick, str(r.Error), want)
		}
	}
}

// alertFront is front (tlsfixture.Front) with one more action: for the
// n-th connection, a non-zero alert(n) answers its ClientHello with that
// TLS alert instead of forwarding it.
func alertFront(t *testing.T, upstream string, alert func(n int) uint8) string {
	t.Helper()
	var mu sync.Mutex
	n := 0
	return rawServer(t, func(c net.Conn) {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		mu.Lock()
		n++
		code := alert(n)
		mu.Unlock()
		if code != 0 {
			c.Write([]byte{21, 3, 3, 0, 2, 2, code})
			return
		}
		up, err := net.Dial("tcp", upstream)
		if err != nil {
			return
		}
		defer up.Close()
		up.Write(append(hdr, body...))
		go io.Copy(up, c)
		io.Copy(c, up)
	})
}

const alertInternalError uint8 = 80

// An accepted classical-only fallback (P1b) proves classical key exchange
// is accepted, whatever the browser-like retry negotiated and whatever the
// classical probe would have said.
func TestFallbackAcceptanceProvesClassicalAcceptance(t *testing.T) {
	for name, later := range map[string]uint8{"reset": 0, "internal_error": alertInternalError} {
		t.Run(name, func(t *testing.T) {
			server := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13})
			var addr string
			if later == 0 {
				addr = front(t, server, func(n, _ int) tlsfixture.Action {
					if n == 1 || n >= 12 {
						return tlsfixture.Reset
					}
					return tlsfixture.Forward
				})
			} else {
				first := front(t, server, func(n, _ int) tlsfixture.Action {
					if n == 1 {
						return tlsfixture.Reset
					}
					return tlsfixture.Forward
				})
				addr = alertFront(t, first, func(n int) uint8 {
					if n >= 12 {
						return later
					}
					return 0
				})
			}
			r := probeAddr(t, addr)
			checkStatus(t, r, model.StatusOK)
			if str(r.PQ.DefaultGroup) != "X25519MLKEM768" {
				t.Errorf("default_group = %s, want X25519MLKEM768 from the retried browser-like handshake", str(r.PQ.DefaultGroup))
			}
			checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, yes)
			if r.Probes != 11 { // P1, P1b, P1 again, 5 groups, 3 versions; no classical probe
				t.Errorf("probes = %d, want 11", r.Probes)
			}

			// With --quick nothing more is needed: the maximum version and
			// classical acceptance are both known.
			o := testOptions()
			o.Quick = true
			r = probeWith(t, o, front(t, server, func(n, _ int) tlsfixture.Action {
				if n == 1 {
					return tlsfixture.Reset
				}
				return tlsfixture.Forward
			}))
			checkTri(t, "quick: classical_accepted", r.PQ.ClassicalAccepted, yes)
			if r.Probes != 3 { // P1, P1b, P1 again
				t.Errorf("quick: probes = %d, want 3", r.Probes)
			}
		})
	}
}

// "PQ only" needs every classical door seen shut by a refusal: the alerts
// RFC 8446 has a server send when it can't agree parameters or a version.
// Any other alert, on the classical probe or on a version probe, leaves
// classical acceptance inconclusive.
func TestClassicalRefusalNeedsARefusalAlert(t *testing.T) {
	cases := []struct {
		name  string
		alert func(n int) uint8 // P1, 5 groups, then V1.2, V1.1, V1.0, then C
		v     map[string]model.TriState
	}{
		{"classical probe", func(n int) uint8 {
			if n == 10 {
				return alertInternalError
			}
			return 0
		}, versions(yes, no, no, no)},
		{"version probes", func(n int) uint8 {
			if n >= 7 && n <= 9 {
				return alertInternalError
			}
			return 0
		}, versions(yes, no, no, no)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			server := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
			r := probeAddr(t, alertFront(t, server, c.alert))
			checkStatus(t, r, model.StatusOK)
			checkMap(t, "versions", r.TLS.Versions, c.v)
			checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, inc)
			if want := "inconclusive probes: " + causeOddAlert + " (classical)"; str(r.Error) != want {
				t.Errorf("error = %q, want %q", str(r.Error), want)
			}
		})
	}
}
