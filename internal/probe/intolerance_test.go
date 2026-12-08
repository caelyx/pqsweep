package probe

// Large-ClientHello intolerance is only concluded when the record supports
// it: the browser-like handshake fails again on a retry, and no larger
// ClientHello was answered.

import (
	"crypto/tls"
	"sync"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/tlsfixture"
)

// One reset, clean close or dropped first connection is not intolerance.
func TestOneFailedFirstConnectionIsNotIntolerance(t *testing.T) {
	for name, act := range map[string]tlsfixture.Action{"reset": tlsfixture.Reset, "clean close": tlsfixture.Close, "dropped": tlsfixture.Hang} {
		t.Run(name, func(t *testing.T) {
			o := testOptions()
			o.HandshakeTimeout = time.Second // long enough for the real handshakes under -race
			r := probeWith(t, o, front(t, goServer(t, &tls.Config{}), func(n, _ int) tlsfixture.Action {
				if n == 1 {
					return act
				}
				return tlsfixture.Forward
			}))
			checkStatus(t, r, model.StatusOK)
			checkTri(t, "intolerance", r.Flags.LargeClientHelloIntolerance, no)
			if str(r.PQ.DefaultGroup) != "X25519MLKEM768" {
				t.Errorf("default_group = %s, want X25519MLKEM768 from the retried browser-like handshake", str(r.PQ.DefaultGroup))
			}
			checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, yes)
			if r.Probes != 11 { // P1, P1b, P1 again, 5 groups, 3 versions
				t.Errorf("probes = %d, want 11", r.Probes)
			}
			if r.Error != nil {
				t.Errorf("error = %q, want nil", *r.Error)
			}
		})
	}
}

// A path that really drops large ClientHellos fails the retry too: one
// extra connection, same conclusion.
func TestIntoleranceIsConfirmedByARetry(t *testing.T) {
	r := probeAddr(t, sizeLimitProxy(t, goServer(t, &tls.Config{}), 1024))
	checkStatus(t, r, model.StatusOK)
	checkTri(t, "intolerance", r.Flags.LargeClientHelloIntolerance, yes)
	if r.PQ.DefaultGroup != nil {
		t.Errorf("default_group = %s, want nil", *r.PQ.DefaultGroup)
	}
	if r.Probes != 12 { // P1, P1b, P1 again, 6 groups, 3 versions (P1b proved classical)
		t.Errorf("probes = %d, want 12", r.Probes)
	}
}

// A TLS 1.2 server behind a path that drops large ClientHellos: the PQ
// groups are "no" without being probed (TLS 1.3 is ruled out), so nothing
// larger than the browser-like ClientHello was answered, and the
// conclusion stands.
func TestUnprobedGroupsDoNotWithdrawIntolerance(t *testing.T) {
	r := probeAddr(t, sizeLimitProxy(t, goServer(t, &tls.Config{MaxVersion: tls.VersionTLS12}), 1024))
	checkStatus(t, r, model.StatusOK)
	checkMap(t, "groups", r.PQ.Groups, pqGroups(nil))
	checkTri(t, "intolerance", r.Flags.LargeClientHelloIntolerance, yes)
	if r.Error != nil {
		t.Errorf("error = %q, want nil", *r.Error)
	}
}

// The browser-like handshake fails twice and the classical one succeeds,
// but ClientHellos larger than the browser-like one are answered: size
// isn't the cause, so intolerance is inconclusive and the record says the
// browser-like result is unknown.
func TestLargerHelloAnsweredMeansIntoleranceIsInconclusive(t *testing.T) {
	first := 0
	r := probeAddr(t, front(t, goServer(t, &tls.Config{}), func(n, size int) tlsfixture.Action {
		if n == 1 {
			first = size
		}
		if size == first { // only the browser-like ClientHello
			return tlsfixture.Reset
		}
		return tlsfixture.Forward
	}))
	checkStatus(t, r, model.StatusOK)
	checkTri(t, "intolerance", r.Flags.LargeClientHelloIntolerance, inc)
	checkTri(t, "SecP384r1MLKEM1024", r.PQ.Groups["SecP384r1MLKEM1024"], yes)
	if r.PQ.DefaultGroup != nil {
		t.Errorf("default_group = %s, want nil", *r.PQ.DefaultGroup)
	}
	if want := "inconclusive probes: connection closed or reset without a TLS alert (browser-like offer)"; str(r.Error) != want {
		t.Errorf("error = %q, want %q", str(r.Error), want)
	}
}

// The registry's ClientHello sizes must match what the engines send: a
// group counts as "larger than the browser-like offer" exactly when its
// probe's ClientHello is larger than P1's on the wire.
func TestRegistryKnowsWhichProbesAreLargerThanTheBrowserLikeOffer(t *testing.T) {
	var mu sync.Mutex
	var sizes []int
	// Classical only, so P1 succeeds and all six PQ groups are probed in order.
	server := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	r := probeAddr(t, front(t, server, func(_, size int) tlsfixture.Action {
		mu.Lock()
		sizes = append(sizes, size)
		mu.Unlock()
		return tlsfixture.Forward
	}))
	checkStatus(t, r, model.StatusOK)
	pq := PQGroups()
	if len(sizes) < 1+len(pq) {
		t.Fatalf("saw %d ClientHellos, want P1 and %d group probes", len(sizes), len(pq))
	}
	for i, g := range pq {
		if got, want := g.largerThanBrowserLike(), sizes[1+i] > sizes[0]; got != want {
			t.Errorf("%s: largerThanBrowserLike = %v, but its ClientHello is %d bytes and P1's is %d", g.Name, got, sizes[1+i], sizes[0])
		}
	}
}
