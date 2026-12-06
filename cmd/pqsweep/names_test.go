package main

import (
	"crypto/tls"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

func writeFile(t *testing.T, name, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeSubfinderOnPath puts a fake subfinder first on PATH for this test and
// returns its directory.
func fakeSubfinderOnPath(t *testing.T, hosts ...string) string {
	t.Helper()
	var lines []string
	for _, h := range hosts {
		lines = append(lines, `{"host":"`+h+`","source":"crtsh"}`)
	}
	out := writeFile(t, "out.jsonl", strings.Join(lines, "\n")+"\n", 0o600)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "subfinder"), []byte("#!/bin/sh\ncat '"+out+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

func records(t *testing.T, stdout string) map[string]model.Result {
	t.Helper()
	m := map[string]model.Result{}
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		var r model.Result
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("bad JSONL line %q: %v", line, err)
		}
		m[*r.FQDN] = r
	}
	return m
}

func TestFQDNResolvedThroughResolversFile(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	port := strings.Split(addr, ":")[1]
	dns := fakedns.Start(t, fakedns.Zone{"www.example.test": {A: []string{"127.0.0.1"}}})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)

	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "-p", port, "www.example.test"}})
	if o.code != 0 {
		t.Fatalf("exit %d, stderr %s", o.code, o.stderr)
	}
	r := records(t, o.stdout)["www.example.test"]
	if r.Assessment.Tier != model.TierGood || r.SNI == nil || *r.SNI != "www.example.test" || r.Scope != model.ScopeAsserted || r.IP != "127.0.0.1" {
		t.Errorf("record = %+v", r)
	}
}

func TestDomainEnumerationWithScope(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	port := strings.Split(addr, ":")[1]
	dns := fakedns.Start(t, fakedns.Zone{
		"example.test":     {A: []string{"127.0.0.1"}},
		"www.example.test": {A: []string{"127.0.0.1"}},
		"ext.example.test": {A: []string{"192.0.2.10"}}, // TEST-NET: out of scope, never contacted
	})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	fakeSubfinderOnPath(t, "www.example.test", "ext.example.test", "gone.example.test")

	o := invoke(t, invocation{
		args: []string{"--resolvers", resolvers, "--scope", scopeFile, "-p", port, "domain:example.test"},
		env:  map[string]string{"HOME": t.TempDir()}, // no subfinder API keys
	})
	if o.code != 0 {
		t.Fatalf("exit %d, stderr %s", o.code, o.stderr)
	}
	if !strings.Contains(o.stderr, "authorised") || !strings.Contains(o.stderr, "keyless") {
		t.Errorf("stderr lacks the authorisation banner or keyless note:\n%s", o.stderr)
	}
	rs := records(t, o.stdout)
	want := map[string]struct {
		status model.Status
		scope  model.Scope
		tier   model.Tier
	}{
		"example.test":      {model.StatusOK, model.ScopeAsserted, model.TierGood},
		"www.example.test":  {model.StatusOK, model.ScopeIn, model.TierGood},
		"ext.example.test":  {model.StatusSkippedOutOfScope, model.ScopeOut, model.TierNotAssessed},
		"gone.example.test": {model.StatusNXDomain, model.ScopeUnknown, model.TierNotAssessed},
	}
	if len(rs) != len(want) {
		t.Errorf("records for %d names, want %d: %v", len(rs), len(want), o.stdout)
	}
	for host, w := range want {
		r := rs[host]
		if r.Status != w.status || r.Scope != w.scope || r.Assessment.Tier != w.tier {
			t.Errorf("%s: status %q scope %q tier %q; want %+v", host, r.Status, r.Scope, r.Assessment.Tier, w)
		}
	}
	if ext := rs["ext.example.test"]; ext.Probes != 0 || netip.MustParseAddr(ext.IP) != netip.MustParseAddr("192.0.2.10") {
		t.Errorf("the out-of-scope name was probed: %+v", ext)
	}
}

func TestEnumerationGuardRail(t *testing.T) {
	fakeSubfinderOnPath(t)
	o := invoke(t, invocation{args: []string{"domain:example.test"}})
	if o.code != 1 || !strings.Contains(o.stderr, "--scope") || !strings.Contains(o.stderr, "--include-out-of-scope") {
		t.Errorf("exit %d, stderr %q", o.code, o.stderr)
	}
}

func TestMissingSubfinderIsAUsageError(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	o := invoke(t, invocation{args: []string{"--scope", scopeFile, "domain:example.test"}})
	if o.code != 1 || !strings.Contains(o.stderr, "subfinder") || !strings.Contains(o.stderr, "--no-enum") {
		t.Errorf("exit %d, stderr %q", o.code, o.stderr)
	}
}

func TestBadScopeFileIsAUsageError(t *testing.T) {
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\nwww.example.com\n", 0o600)
	o := invoke(t, invocation{args: []string{"--scope", scopeFile, "--no-enum", "127.0.0.1"}})
	if o.code != 1 || !strings.Contains(o.stderr, "line 2") {
		t.Errorf("exit %d, stderr %q", o.code, o.stderr)
	}
}

// When enumerating, the table leaves out unassessed enumerated names; the
// CSV keeps them; --show-unassessed shows them.
func TestEnumerationTableHidesUnassessedFinds(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	port := strings.Split(addr, ":")[1]
	dns := fakedns.Start(t, fakedns.Zone{
		"example.test":     {A: []string{"127.0.0.1"}},
		"www.example.test": {A: []string{"127.0.0.1"}},
		"ext.example.test": {A: []string{"192.0.2.10"}}, // out of scope: never contacted
	})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	fakeSubfinderOnPath(t, "www.example.test", "ext.example.test", "gone.example.test")
	csvPath := filepath.Join(t.TempDir(), "out.csv")
	args := []string{"--format", "table", "--colour", "never", "--resolvers", resolvers, "--scope", scopeFile,
		"--csv", csvPath, "-p", port, "domain:example.test"}

	o := invoke(t, invocation{args: args})
	if o.code != 0 {
		t.Fatalf("exit %d, stderr %s", o.code, o.stderr)
	}
	if strings.Contains(o.stdout, "ext.example.test") || strings.Contains(o.stdout, "gone.example.test") {
		t.Errorf("unassessed enumerated names should be hidden:\n%s", o.stdout)
	}
	if !strings.Contains(o.stdout, "www.example.test") || !strings.Contains(o.stdout, "2 NOT_ASSESSED (1 NXDOMAIN, 1 out of scope)") {
		t.Errorf("table:\n%s", o.stdout)
	}
	if b, _ := os.ReadFile(csvPath); !strings.Contains(string(b), "gone.example.test") || !strings.Contains(string(b), "ext.example.test") {
		t.Errorf("CSV must keep every record:\n%s", b)
	}

	o = invoke(t, invocation{args: append([]string{"--show-unassessed"}, args...)})
	if !strings.Contains(o.stdout, "gone.example.test") || !strings.Contains(o.stdout, "ext.example.test") {
		t.Errorf("--show-unassessed table:\n%s", o.stdout)
	}
}
