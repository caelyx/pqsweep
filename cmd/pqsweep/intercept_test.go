package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/pipeline"
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

// filteredNames is n names a filtering resolver points at 127.0.0.1, as a
// zone, and as the targets file that lists them.
func filteredNames(t *testing.T, n int) (fakedns.Zone, []string) {
	zone := fakedns.Zone{}
	var names []string
	for i := range n {
		name := fmt.Sprintf("n%03d.example.test", i)
		zone[name] = fakedns.Records{A: []string{"127.0.0.1"}}
		names = append(names, name)
	}
	return zone, names
}

// The incident's shape through the whole tool: many names at one address,
// served one certificate that covers none of them. Every record, in every
// output, is intercepted; none was first written with a verdict.
func TestIncidentShapeEndToEnd(t *testing.T) {
	addr := certServer(t, "Portal", nil) // no SANs, and its CN isn't a name
	port := strings.Split(addr, ":")[1]
	good := certServer(t, "good.example.test", []string{"good.example.test"})
	goodPort := strings.Split(good, ":")[1]
	zone, names := filteredNames(t, 25)
	zone["good.example.test"] = fakedns.Records{A: []string{"127.0.0.1"}}
	dns := fakedns.Start(t, zone)
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	targets := writeFile(t, "targets.txt", strings.Join(names, "\n")+"\ngood.example.test:"+goodPort+"\n", 0o600)
	csvPath := writeFile(t, "out.csv", "", 0o600)

	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "-p", port, "-f", targets, "--csv", csvPath, "--fail-on", "intercepted"}})
	if o.code != exitFailOn {
		t.Fatalf("exit %d, want %d (--fail-on intercepted); stderr %s", o.code, exitFailOn, o.stderr)
	}
	lines := strings.Split(strings.TrimSpace(o.stdout), "\n")
	if len(lines) != 26 {
		t.Fatalf("%d JSON Lines records, want 26 (each endpoint once)", len(lines))
	}
	rs := records(t, o.stdout)
	for _, n := range names {
		r := rs[n]
		if r.Status != model.StatusIntercepted || r.Assessment.Tier != model.TierNotAssessed ||
			!strings.HasPrefix(r.Assessment.Reason, `intercepted: 25 names at this address got one certificate ("Portal") that covers none of them`) {
			t.Fatalf("%s: %s %s %q", n, r.Status, r.Assessment.Tier, r.Assessment.Reason)
		}
		if r.Cert == nil || r.Cert.CoversName == nil || *r.Cert.CoversName != model.No || r.DNS == nil || r.DNS.Resolver != dns.Addr {
			t.Fatalf("%s: cert %+v, dns %+v", n, r.Cert, r.DNS)
		}
	}
	if g := rs["good.example.test"]; g.Assessment.Tier != model.TierGood || strings.Contains(g.Assessment.Reason, "cover") {
		t.Errorf("good.example.test: %s %q", g.Assessment.Tier, g.Assessment.Reason)
	}
	// The CSV agrees with the JSON Lines.
	fh, err := os.Open(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	rows, err := csv.NewReader(fh).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.TrimPrefix(h, "\ufeff")] = i
	}
	intercepted := 0
	for _, row := range rows[1:] {
		if row[col["status"]] == "intercepted" && row[col["tier"]] == "NOT_ASSESSED" && row[col["covers_name"]] == "no" && row[col["resolver"]] == dns.Addr {
			intercepted++
		}
	}
	if intercepted != 25 {
		t.Errorf("%d intercepted CSV rows, want 25", intercepted)
	}
}

// Every endpoint intercepted is still "nothing could be assessed".
func TestAllInterceptedExitsNothingAssessed(t *testing.T) {
	addr := certServer(t, "Portal", nil)
	port := strings.Split(addr, ":")[1]
	zone, names := filteredNames(t, pipeline.SuspectGroupMin)
	dns := fakedns.Start(t, zone)
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	o := invoke(t, invocation{args: append([]string{"--resolvers", resolvers, "-p", port, "--format", "table"}, names...)})
	if o.code != exitNothingAssessed {
		t.Fatalf("exit %d, want %d; stderr %s", o.code, exitNothingAssessed, o.stderr)
	}
	want := fmt.Sprintf("%d endpoints at 127.0.0.1:%s share one certificate that covers none of their names (not assessed: possible DNS block page)", pipeline.SuspectGroupMin, port)
	if !strings.Contains(o.stdout, want) {
		t.Errorf("table lacks %q:\n%s", want, o.stdout)
	}
}

// --fail-on intercepted is met even when every endpoint was intercepted: a
// met condition (2) takes precedence over nothing assessed (4).
func TestAllInterceptedWithFailOnInterceptedExitsFailOn(t *testing.T) {
	addr := certServer(t, "Portal", nil)
	port := strings.Split(addr, ":")[1]
	zone, names := filteredNames(t, pipeline.SuspectGroupMin)
	dns := fakedns.Start(t, zone)
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	o := invoke(t, invocation{args: append([]string{"--resolvers", resolvers, "-p", port, "--fail-on", "intercepted"}, names...)})
	if o.code != exitFailOn {
		t.Fatalf("exit %d, want %d; stderr %s", o.code, exitFailOn, o.stderr)
	}
	// It still says nothing could be assessed.
	if !strings.Contains(o.stderr, "no endpoint could be assessed") {
		t.Errorf("stderr %q", o.stderr)
	}
}

// The same group at an address inside --scope keeps its verdicts, with the
// note.
func TestSuspectGroupInsideScopeEndToEnd(t *testing.T) {
	addr := certServer(t, "Portal", nil)
	port := strings.Split(addr, ":")[1]
	zone, names := filteredNames(t, pipeline.SuspectGroupMin)
	dns := fakedns.Start(t, zone)
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.1\n", 0o600)
	o := invoke(t, invocation{args: append([]string{"--resolvers", resolvers, "--scope", scopeFile, "-p", port}, names...)})
	if o.code != exitOK {
		t.Fatalf("exit %d; stderr %s", o.code, o.stderr)
	}
	for n, r := range records(t, o.stdout) {
		if r.Assessment.Tier != model.TierGood || !strings.Contains(r.Assessment.Reason, "· certificate doesn't cover this name") {
			t.Fatalf("%s: %s %q", n, r.Assessment.Tier, r.Assessment.Reason)
		}
	}
}

// A resolver that answers names that can't exist: names resolving to its
// answer are intercepted and not probed, and the operator is told.
func TestResolverThatAnswersEverythingEndToEnd(t *testing.T) {
	dns := fakedns.Start(t, fakedns.Zone{"*": {A: []string{"127.0.0.1"}}})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "-p", "1", "www.example.test"}})
	if o.code != exitNothingAssessed {
		t.Fatalf("exit %d; stderr %s", o.code, o.stderr)
	}
	r := records(t, o.stdout)["www.example.test"]
	if r.Status != model.StatusIntercepted || r.Probes != 0 ||
		!strings.Contains(r.Assessment.Reason, "for a made-up name that can't exist, so it wasn't probed") {
		t.Errorf("record: %s, %d probes, %q", r.Status, r.Probes, r.Assessment.Reason)
	}
	if !strings.Contains(o.stderr, "it answers names that don't exist") {
		t.Errorf("stderr lacks the warning:\n%s", o.stderr)
	}
}

// certServerAt is certServer on a chosen address.
func certServerAt(t *testing.T, addr, cn string, sans []string) error {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: cn}, DNSNames: sans,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	ln, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})
	if err != nil {
		return err
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); c.(*tls.Conn).Handshake(); io.Copy(io.Discard, c) }()
		}
	}()
	return nil
}

// certServerElsewhere is certServer on the given port of an IPv4 address
// of this machine other than 127.0.0.1, which it returns: 127.0.0.2 where
// the loopback interface has it (Linux), or else another interface's
// address (macOS's lo0 has only 127.0.0.1). With none, the test is
// skipped, except in CI, where it fails.
func certServerElsewhere(t *testing.T, port, cn string, sans []string) string {
	t.Helper()
	candidates := []string{"127.0.0.2"}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				candidates = append(candidates, n.IP.String())
			}
		}
	}
	var errs []string
	for _, ip := range candidates {
		err := certServerAt(t, net.JoinHostPort(ip, port), cn, sans)
		if err == nil {
			return ip
		}
		errs = append(errs, err.Error())
	}
	if os.Getenv("CI") != "" {
		t.Fatalf("no IPv4 address other than 127.0.0.1 to listen on: %s", strings.Join(errs, "; "))
	}
	t.Skipf("no IPv4 address other than 127.0.0.1 to listen on: %s", strings.Join(errs, "; "))
	return ""
}

// --verify-dns with a clean resolver: names it says don't exist are
// nxdomain; names it gives an address are probed there.
func TestVerifyDNSEndToEnd(t *testing.T) {
	addr := certServer(t, "Portal", nil)
	port := strings.Split(addr, ":")[1]
	zone, names := filteredNames(t, 25)
	real := names[20:]
	elsewhere := certServerElsewhere(t, port, "real", real)
	clean := fakedns.Zone{}
	for _, n := range real {
		clean[n] = fakedns.Records{A: []string{elsewhere}}
	}
	dns, verify := fakedns.Start(t, zone), fakedns.Start(t, clean)
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)

	o := invoke(t, invocation{args: append([]string{"--resolvers", resolvers, "--verify-dns", verify.Addr, "-p", port}, names...)})
	if o.code != exitOK {
		t.Fatalf("exit %d; stderr %s", o.code, o.stderr)
	}
	if n := len(strings.Split(strings.TrimSpace(o.stdout), "\n")); n != 25 {
		t.Fatalf("%d records, want 25", n)
	}
	for name, r := range records(t, o.stdout) {
		if r.DNS == nil || r.DNS.Resolver != "verify-dns "+verify.Addr || len(r.DNS.ConfiguredAnswer) != 1 || r.DNS.ConfiguredAnswer[0] != "127.0.0.1" {
			t.Fatalf("%s: dns %+v", name, r.DNS)
		}
		if slices.Contains(real, name) {
			if r.Status != model.StatusOK || r.IP != elsewhere || r.Assessment.Tier != model.TierGood ||
				!strings.Contains(r.Assessment.Reason, "address from "+verify.Addr+" via --verify-dns (the configured resolver answered 127.0.0.1)") {
				t.Errorf("%s: %s at %s, %s %q", name, r.Status, r.IP, r.Assessment.Tier, r.Assessment.Reason)
			}
			continue
		}
		if r.Status != model.StatusNXDomain || r.IP != "" ||
			r.Assessment.Reason != "NXDOMAIN: the configured resolver answered 127.0.0.1 (probably a block page); --verify-dns "+verify.Addr+" says no such host" {
			t.Errorf("%s: %s %q", name, r.Status, r.Assessment.Reason)
		}
	}
}

// The probes after --verify-dns count towards --max-hosts too. A name
// whose new answer doesn't fit in what the first round left is not probed:
// it stays intercepted, says why, and the run still finishes.
func TestVerifyDNSSecondRoundKeepsToMaxHosts(t *testing.T) {
	addr := certServer(t, "Portal", nil)
	port := strings.Split(addr, ":")[1]
	zone, names := filteredNames(t, pipeline.SuspectGroupMin)
	moved := names[:2] // each answered 127.0.0.2 by the second resolver; the rest don't exist there
	clean := fakedns.Zone{}
	for _, n := range moved {
		clean[n] = fakedns.Records{A: []string{"127.0.0.2"}}
	}
	dns, verify := fakedns.Start(t, zone), fakedns.Start(t, clean)
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	args := []string{"--resolvers", resolvers, "--verify-dns", verify.Addr, "-p", port}

	// The first round is 10 endpoints, so --max-hosts 11 leaves room for
	// one of the two names.
	o := invoke(t, invocation{args: append(append([]string{"--max-hosts", "11"}, args...), names...)})
	if o.code != exitNothingAssessed {
		t.Fatalf("exit %d; stderr %s", o.code, o.stderr)
	}
	rs := records(t, o.stdout)
	if len(rs) != len(names) || strings.Count(strings.TrimSpace(o.stdout), "\n")+1 != len(names) {
		t.Fatalf("%d records, want %d (each name once):\n%s", len(rs), len(names), o.stdout)
	}
	probed, kept := 0, 0
	for _, n := range moved {
		switch r := rs[n]; {
		case r.IP == "127.0.0.2" && r.Status != model.StatusIntercepted:
			probed++
		case r.Status == model.StatusIntercepted && r.IP == "127.0.0.1" &&
			strings.Contains(r.Assessment.Reason, "--verify-dns: "+verify.Addr+" answered 127.0.0.2, not probed: over --max-hosts 11"):
			kept++
		default:
			t.Errorf("%s: %s at %s, %q", n, r.Status, r.IP, r.Assessment.Reason)
		}
	}
	if probed != 1 || kept != 1 {
		t.Errorf("%d names probed at their new address and %d kept intercepted, want 1 and 1", probed, kept)
	}
	if !strings.Contains(o.stderr, "--verify-dns: 1 name left intercepted, because probing the second resolver's answer would go over --max-hosts 11") {
		t.Errorf("stderr lacks the warning:\n%s", o.stderr)
	}

	// --force lifts the limit for the second round as for the first.
	o = invoke(t, invocation{args: append(append([]string{"--max-hosts", "10", "--force"}, args...), names...)})
	rs = records(t, o.stdout)
	for _, n := range moved {
		if r := rs[n]; r.IP != "127.0.0.2" || r.Status == model.StatusIntercepted {
			t.Errorf("--force: %s: %s at %s, %q", n, r.Status, r.IP, r.Assessment.Reason)
		}
	}
}

func TestVerifyDNSRejectsANonAddress(t *testing.T) {
	o := invoke(t, invocation{args: []string{"--verify-dns", "dns.example", "www.example.test"}})
	if o.code != exitUsage || !strings.Contains(o.stderr, "--verify-dns") {
		t.Errorf("exit %d, stderr %s", o.code, o.stderr)
	}
}
