package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

// The demo listens only on loopback, serves TLS on every live address, and
// lists one closed port per round.
func TestStartServesTLSOnLoopbackOnly(t *testing.T) {
	addrs, stop, err := start(2, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if want := 2 * (len(kinds) + 1); len(addrs) != want {
		t.Fatalf("%d addresses, want %d", len(addrs), want)
	}
	served, closed := 0, 0
	for _, a := range addrs {
		ap, err := netip.ParseAddrPort(a)
		if err != nil || ap.Addr() != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("address %q is not on 127.0.0.1", a)
		}
		c, err := net.DialTimeout("tcp", a, time.Second)
		if err != nil {
			closed++
			continue
		}
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) // the demo's own self-signed certificate
		tc.SetDeadline(time.Now().Add(2 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Errorf("%s: %v", a, err)
		}
		tc.Close()
		served++
	}
	if served != 2*len(kinds) || closed != 2 {
		t.Errorf("served %d, closed %d", served, closed)
	}
}

// Each kind gets the verdict demo/README.md promises.
func TestKindsGetTheVerdictsTheReadmeLists(t *testing.T) {
	want := []struct {
		tier   model.Tier
		reason string
	}{
		{model.TierGood, "PQ preferred"},
		{model.TierReconfigure, "PQ supported"},
		{model.TierUpgrade, "Max TLS 1.2"},
		{model.TierGood, "PQ only"},
		{model.TierUpgrade, "TLS 1.3 without PQ"},
	}
	if len(want) != len(kinds) {
		t.Fatalf("%d kinds, %d expected verdicts", len(kinds), len(want))
	}
	addrs, stop, err := start(1, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	p := probe.New(probe.Options{ConnectTimeout: time.Second, HandshakeTimeout: 2 * time.Second})
	for i, w := range want {
		ap := netip.MustParseAddrPort(addrs[i])
		a := assess.Assess(p.Probe(context.Background(), model.Endpoint{IP: ap.Addr(), Port: ap.Port()}))
		if a.Tier != w.tier || !strings.HasPrefix(a.Reason, w.reason) {
			t.Errorf("kind %d: %s %q, want %s %q…", i, a.Tier, a.Reason, w.tier, w.reason)
		}
	}
}

// A closed port stays closed: no server started later in the same run is
// given a port the demo has already listed as closed. Enough rounds that a
// reused port is all but certain if the ports are released too early.
func TestClosedPortsAreNotHandedToLaterServers(t *testing.T) {
	const rounds = 300
	addrs, stop, err := start(rounds, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	seen := map[string]int{}
	for i, a := range addrs {
		if j, dup := seen[a]; dup {
			t.Errorf("address %s is listed twice (entries %d and %d)", a, j, i)
		}
		seen[a] = i
	}
	// Every round still ends with its closed port.
	for i := len(kinds); i < len(addrs); i += len(kinds) + 1 {
		if c, err := net.DialTimeout("tcp", addrs[i], time.Second); err == nil {
			c.Close()
			t.Errorf("entry %d (%s) should be a closed port, but something is listening", i, addrs[i])
		}
	}
}
