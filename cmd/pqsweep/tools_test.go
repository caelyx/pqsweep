package main

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

// toolOnPath puts an executable script called name first on PATH.
func toolOnPath(t *testing.T, name, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestActiveEnumerationWithDNSX(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	port := strings.Split(addr, ":")[1]
	dns := fakedns.Start(t, fakedns.Zone{
		"example.test":     {A: []string{"127.0.0.1"}},
		"dev.example.test": {A: []string{"127.0.0.1"}},
	})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	words := writeFile(t, "words.txt", "dev\nstaging\n", 0o600)
	fakeSubfinderOnPath(t)
	toolOnPath(t, "dnsx", `echo '{"host":"dev.example.test","a":["127.0.0.1"]}'`+"\n")

	o := invoke(t, invocation{args: []string{"--active", "--wordlist", words, "--resolvers", resolvers,
		"--scope", scopeFile, "-p", port, "domain:example.test"}})
	if o.code != 0 {
		t.Fatalf("exit %d, stderr %s", o.code, o.stderr)
	}
	r := records(t, o.stdout)["dev.example.test"]
	if r.Source != "dnsx" || r.Scope != model.ScopeIn || r.Assessment.Tier != model.TierGood {
		t.Errorf("dnsx-found record = %+v", r)
	}
}

func TestActiveFlagErrors(t *testing.T) {
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	words := writeFile(t, "words.txt", "dev\n", 0o600)
	fakeDir := fakeSubfinderOnPath(t)
	cases := map[string][]string{
		"--active without --wordlist": {"--active", "--scope", scopeFile, "domain:example.test"},
		"--wordlist without --active": {"--wordlist", words, "--scope", scopeFile, "domain:example.test"},
		"--active with --no-enum":     {"--active", "--wordlist", words, "--no-enum", "domain:example.test"},
		"dnsx missing":                {"--active", "--wordlist", words, "--scope", scopeFile, "domain:example.test"},
	}
	for name, args := range cases {
		if name == "dnsx missing" {
			// Only the fake subfinder: never the real tools on this machine.
			t.Setenv("PATH", fakeDir+string(os.PathListSeparator)+"/bin:/usr/bin")
		}
		o := invoke(t, invocation{args: args})
		if o.code != 1 || o.stderr == "" {
			t.Errorf("%s: exit %d, stderr %q", name, o.code, o.stderr)
		}
		if name == "dnsx missing" && !strings.Contains(o.stderr, "dnsx") {
			t.Errorf("%s: stderr %q should name dnsx", name, o.stderr)
		}
	}
}

func TestPrescanWithNaabu(t *testing.T) {
	open := tlsServer(t, &tls.Config{})
	closed := silentServer(t) // listening, but naabu (fake) says closed: must not be probed
	openPort := strings.Split(open, ":")[1]
	toolOnPath(t, "naabu", `echo '{"ip":"127.0.0.1","port":`+openPort+`}'`+"\n")

	o := invoke(t, invocation{args: []string{"--prescan", "naabu", open, closed}})
	if o.code != 0 {
		t.Fatalf("exit %d, stderr %s", o.code, o.stderr)
	}
	var good, shut int
	for _, line := range strings.Split(strings.TrimSpace(o.stdout), "\n") {
		switch {
		case strings.Contains(line, `"tier":"GOOD"`):
			good++
		case strings.Contains(line, `"status":"closed"`) && strings.Contains(line, `"probes":0`):
			shut++
		}
	}
	if good != 1 || shut != 1 {
		t.Errorf("good %d, closed %d; stdout:\n%s", good, shut, o.stdout)
	}
}

func TestPrescanFlagErrors(t *testing.T) {
	if o := invoke(t, invocation{args: []string{"--prescan", "nmap", "127.0.0.1"}}); o.code != 1 {
		t.Errorf("--prescan nmap: exit %d", o.code)
	}
	t.Setenv("PATH", t.TempDir())
	if o := invoke(t, invocation{args: []string{"--prescan", "naabu", "127.0.0.1"}}); o.code != 1 || !strings.Contains(o.stderr, "naabu") {
		t.Errorf("naabu missing: exit %d, stderr %q", o.code, o.stderr)
	}
}

func TestLargeSweepSuggestsPrescan(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // nothing is dispatched
	o := invoke(t, invocation{ctx: ctx, args: []string{"127.0.0.0/19"}})
	if !strings.Contains(o.stderr, "--prescan") {
		t.Errorf("no prescan tip for 8,192 addresses: %q", o.stderr)
	}
	if strings.TrimSpace(o.stdout) != "" {
		t.Errorf("probes ran: %q", o.stdout)
	}
}
