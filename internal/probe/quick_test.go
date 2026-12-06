package probe

import (
	"crypto/tls"
	"testing"

	ztls "github.com/zmap/zcrypto/tls"

	"github.com/caelyx/pqsweep/internal/model"
)

// --quick stops probing once the verdict is certain.
func TestQuickUsesFewestHandshakes(t *testing.T) {
	quick := testOptions()
	quick.Quick = true
	cases := []struct {
		name   string
		addr   func(t *testing.T) string
		probes int
	}{
		// P1 got PQ; TLS 1.2 proves classical is accepted.
		{"PQ preferred", func(t *testing.T) string { return goServer(t, &tls.Config{}) }, 2},
		// Proving "PQ only" needs every classical door shut: 1.2, 1.1, 1.0, C.
		{"PQ only", func(t *testing.T) string {
			return goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
		}, 5},
		// The server chose TLS 1.2: PQ is impossible, nothing else is needed.
		{"TLS 1.2 only", func(t *testing.T) string { return goServer(t, &tls.Config{MaxVersion: tls.VersionTLS12}) }, 1},
		// P1 got classical; groups are tried until the first yes.
		{"PQ available", func(t *testing.T) string {
			return goServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519}})
		}, 3},
		// No PQ at all: P1 plus all six PQ groups have to be tried.
		{"TLS 1.3, classical only", func(t *testing.T) string {
			return goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
		}, 7},
		// P1 alerted; the zcrypto group is found, then classical is checked.
		{"MLKEM512 only", func(t *testing.T) string { return zServer(t, ztls.MLKEM512) }, 9},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := probeWith(t, quick, c.addr(t))
			checkStatus(t, r, model.StatusOK)
			if r.Probes != c.probes {
				t.Errorf("quick probes = %d, want %d", r.Probes, c.probes)
			}
		})
	}
}

// In quick mode, groups that weren't needed stay not_tested.
func TestQuickLeavesUnneededGroupsUntested(t *testing.T) {
	quick := testOptions()
	quick.Quick = true
	r := probeWith(t, quick, goServer(t, &tls.Config{}))
	checkTri(t, "X25519MLKEM768", r.PQ.Groups["X25519MLKEM768"], yes)
	checkTri(t, "SecP256r1MLKEM768", r.PQ.Groups["SecP256r1MLKEM768"], nt)
	checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, yes)
}
