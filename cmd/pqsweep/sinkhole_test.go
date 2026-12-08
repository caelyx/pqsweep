package main

import (
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

// A DNS filter that blocks a name by answering 0.0.0.0 (Pi-hole, AdGuard,
// NextDNS, 1.1.1.2): the name is intercepted and never probed, so a
// service on this machine isn't reported as the name's.
func TestSinkholeAnswerIsInterceptedNotProbed(t *testing.T) {
	local := certServer(t, "local-only-service", []string{"local-only-service"})
	port := strings.Split(local, ":")[1]
	dns := fakedns.Start(t, fakedns.Zone{"ads.example.test": {A: []string{"0.0.0.0"}}})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "-p", port, "--fail-on", "intercepted", "ads.example.test"}})
	if o.code != exitFailOn || strings.Contains(o.stdout, "local-only-service") {
		t.Fatalf("exit %d, want %d, and the local service not probed; stdout %s; stderr %s", o.code, exitFailOn, o.stdout, o.stderr)
	}
	r := records(t, o.stdout)["ads.example.test"]
	if r.Status != model.StatusIntercepted || r.Probes != 0 || r.Assessment.Tier != model.TierNotAssessed {
		t.Errorf("record: %s, %d probes, %s, %q", r.Status, r.Probes, r.Assessment.Tier, r.Assessment.Reason)
	}
}

// The same when it is --verify-dns's second resolver that answers
// 0.0.0.0: that answer doesn't replace the block page's, and this machine
// isn't probed in the name's place.
func TestVerifyDNSSinkholeAnswerIsNotProbed(t *testing.T) {
	local := certServer(t, "local-only-service", []string{"local-only-service"})
	port := strings.Split(local, ":")[1]
	first := fakedns.Start(t, fakedns.Zone{"blocked.example.test": {A: []string{"208.91.112.55"}}}) // FortiGuard's block page
	second := fakedns.Start(t, fakedns.Zone{"blocked.example.test": {A: []string{"0.0.0.0"}}})
	resolvers := writeFile(t, "resolvers.txt", first.Addr+"\n", 0o600)
	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "--verify-dns", second.Addr, "-p", port, "blocked.example.test"}})
	if strings.Contains(o.stdout, "local-only-service") {
		t.Fatalf("--verify-dns's answer 0.0.0.0 was probed on this machine; stdout %s", o.stdout)
	}
	r := records(t, o.stdout)["blocked.example.test"]
	if r.Status != model.StatusIntercepted || r.Probes != 0 || r.IP == "0.0.0.0" {
		t.Errorf("record: %s at %s, %d probes, %q", r.Status, r.IP, r.Probes, r.Assessment.Reason)
	}
}
