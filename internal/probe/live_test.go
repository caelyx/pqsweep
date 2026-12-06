//go:build live

package probe

// A live smoke test against real endpoints. It never runs in CI or by
// default, and it names no host of its own: you supply the endpoints, and
// they must be ones you are authorised to probe.
//
//	PQSWEEP_LIVE_HOSTS=host1:443,host2:8443 go test -tags live -run TestLive ./internal/probe/
//
// It checks only that each endpoint can be assessed, and logs what it saw.
// What any particular host supports is that host's business and changes over
// time, so nothing about it is pinned here.

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
)

const liveHostsEnv = "PQSWEEP_LIVE_HOSTS"

func TestLive(t *testing.T) {
	targets, err := parseLiveTargets(os.Getenv(liveHostsEnv))
	if err != nil {
		t.Fatalf("%s: %v", liveHostsEnv, err)
	}
	if len(targets) == 0 {
		t.Skipf("%s isn't set; set it to a comma-separated list of host:port endpoints you are authorised to probe", liveHostsEnv)
	}
	p := New(Options{})
	for _, target := range targets {
		t.Run(target.host, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			// An address is probed as given, with no SNI; a name is resolved
			// with the system resolver and sent as the SNI.
			ep := model.Endpoint{Port: target.port}
			if ip, err := netip.ParseAddr(target.host); err == nil {
				ep.IP = ip.Unmap()
			} else {
				ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", target.host)
				if err != nil || len(ips) == 0 {
					t.Fatalf("resolve %s: %v", target.host, err)
				}
				ep.IP, ep.SNI = ips[0].Unmap(), target.host
			}
			r := p.Probe(ctx, ep)
			if r.Status != model.StatusOK {
				t.Fatalf("status %q, want %q", r.Status, model.StatusOK)
			}
			group := "none"
			if r.PQ.DefaultGroup != nil {
				group = *r.PQ.DefaultGroup
			}
			t.Logf("default group %s; TLS 1.3 %s", group, r.TLS.Versions["1.3"])
		})
	}
}
