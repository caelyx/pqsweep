package main

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

// --max-hosts counts name targets and enumerated names.
func TestMaxHostsCountsNames(t *testing.T) {
	o := invoke(t, invocation{args: []string{"h1.example.test", "h2.example.test", "-p", "18440-18449", "--max-hosts", "5"}})
	if o.code != 1 || !strings.Contains(o.stderr, "--max-hosts 5") || o.stdout != "" {
		t.Errorf("typed names: exit %d, stderr %q, stdout %q", o.code, o.stderr, o.stdout)
	}

	dns := fakedns.Start(t, fakedns.Zone{
		"example.test":   {A: []string{"127.0.0.1"}},
		"a.example.test": {A: []string{"127.0.0.1"}},
		"b.example.test": {A: []string{"127.0.0.1"}},
		"c.example.test": {A: []string{"192.0.2.10"}}, // out of scope: not counted
	})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	fakeSubfinderOnPath(t, "a.example.test", "b.example.test", "c.example.test")
	args := []string{"--resolvers", resolvers, "--scope", scopeFile, "domain:example.test:" + strings.Split(closedLoopbackPort(t), ":")[1]}

	o = invoke(t, invocation{args: append([]string{"--max-hosts", "2"}, args...)})
	if o.code != 1 || !strings.Contains(o.stderr, "3 endpoints") || !strings.Contains(o.stderr, "--max-hosts 2") || o.stdout != "" {
		t.Errorf("enumerated names over the limit: exit %d, stderr %q, stdout %q", o.code, o.stderr, o.stdout)
	}
	if o = invoke(t, invocation{args: append([]string{"--max-hosts", "3"}, args...)}); strings.Contains(o.stderr, "--max-hosts") {
		t.Errorf("3 probed endpoints with --max-hosts 3: stderr %q", o.stderr)
	}
	if o = invoke(t, invocation{args: append([]string{"--max-hosts", "2", "--force"}, args...)}); strings.Contains(o.stderr, "--max-hosts") {
		t.Errorf("--force: stderr %q", o.stderr)
	}
}

// A name the enumerator returns from outside the domain is dropped with a
// warning: never resolved, never probed.
func TestEnumeratedNamesOutsideTheDomainAreDropped(t *testing.T) {
	dns := fakedns.Start(t, fakedns.Zone{
		"example.test":      {A: []string{"127.0.0.1"}},
		"evil-example.test": {A: []string{"127.0.0.1"}},
	})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	fakeSubfinderOnPath(t, "evil-example.test")
	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "--scope", scopeFile,
		"domain:example.test:" + strings.Split(closedLoopbackPort(t), ":")[1]}})
	if strings.Contains(o.stdout, "evil-example.test") || !strings.Contains(o.stdout, `"fqdn":"example.test"`) {
		t.Errorf("stdout has a record for the dropped name (or none for the apex):\n%.300s", o.stdout)
	}
	if !strings.Contains(o.stderr, "warning: dropped 1 of subfinder") || !strings.Contains(o.stderr, "evil-example.test") {
		t.Errorf("stderr = %q; want a warning naming the dropped name", o.stderr)
	}
}

// dnsx treats a --wordlist path that isn't a file as a literal word and
// queries it, so pqsweep checks the file first.
func TestWordlistMustBeAReadableFile(t *testing.T) {
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	fakeSubfinderOnPath(t)
	ran := filepath.Join(t.TempDir(), "ran")
	toolOnPath(t, "dnsx", "touch '"+ran+"'\n")
	for name, path := range map[string]string{"missing": filepath.Join(t.TempDir(), "words.txt"), "a directory": t.TempDir()} {
		o := invoke(t, invocation{args: []string{"--active", "--wordlist", path, "--scope", scopeFile, "domain:example.test"}})
		if o.code != 1 || !strings.Contains(o.stderr, "--wordlist "+path) {
			t.Errorf("%s: exit %d, stderr %q", name, o.code, o.stderr)
		}
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("dnsx was run with a wordlist that isn't a file")
	}
}

// Without --resolvers, dnsx is given the system's resolvers rather than
// left to its built-in public list.
func TestDNSXGetsTheSystemResolvers(t *testing.T) {
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	words := writeFile(t, "words.txt", "dev\n", 0o600)
	fakeSubfinderOnPath(t)
	argsFile := filepath.Join(t.TempDir(), "args")
	// The fake fails, so the run stops before pqsweep resolves anything
	// with the real system resolver.
	// dnsx is given the resolvers in a file: the fake keeps a copy.
	toolOnPath(t, "dnsx", `while [ $# -gt 0 ]; do if [ "$1" = -r ]; then cat "$2" > '`+argsFile+`'; fi; shift; done`+"\nexit 1\n")
	args := []string{"--active", "--wordlist", words, "--scope", scopeFile, "domain:example.test"}

	old := resolvConfPath
	t.Cleanup(func() { resolvConfPath = old })
	resolvConfPath = writeFile(t, "resolv.conf", "nameserver 127.0.0.1\nnameserver ::1\n", 0o600)
	o := invoke(t, invocation{args: args})
	got, _ := os.ReadFile(argsFile)
	if o.code != 3 || string(got) != "127.0.0.1:53\n[::1]:53\n" {
		t.Errorf("exit %d, dnsx resolvers %q, stderr %q", o.code, got, o.stderr)
	}

	// No usable resolver: a usage error that says what to do, and no run.
	os.Remove(argsFile)
	for _, conf := range []string{writeFile(t, "resolv.conf", "search example\n", 0o600), filepath.Join(t.TempDir(), "missing")} {
		resolvConfPath = conf
		o = invoke(t, invocation{args: args})
		if _, err := os.Stat(argsFile); o.code != 1 || !strings.Contains(o.stderr, "--resolvers") || err == nil {
			t.Errorf("%s: exit %d, stderr %q, dnsx ran: %v", conf, o.code, o.stderr, err == nil)
		}
	}
}

// 2001:db8::1:443 is an address, not address:port; say so.
func TestAmbiguousIPv6TargetIsWarnedAbout(t *testing.T) {
	o := invokeCancelled(t, []string{"::1:443"})
	if !strings.Contains(o.stderr, `warning: target "::1:443" is read as the IPv6 address ::1:443`) || !strings.Contains(o.stderr, "[::1]:443") {
		t.Errorf("stderr = %q", o.stderr)
	}
}

// A zero or negative timeout was silently replaced by the default.
func TestNonPositiveTimeoutsAreUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"--timeout", "0", "127.0.0.1"}, {"--timeout", "-5s", "127.0.0.1"},
		{"--connect-timeout", "0s", "127.0.0.1"}, {"--connect-timeout", "-1ms", "127.0.0.1"},
		{"--rate", "NaN", "127.0.0.1"}, {"--rate", "+Inf", "127.0.0.1"},
	} {
		// run directly: invoke() adds its own timeouts first.
		var stdout, stderr strings.Builder
		code := run(t.Context(), args, strings.NewReader(""), &stdout, &stderr, func(string) string { return "" }, terminals{})
		if code != 1 || !strings.Contains(stderr.String(), args[0]+" must be ") || stdout.String() != "" {
			t.Errorf("%v: exit %d, stderr %q, stdout %q", args, code, stderr.String(), stdout.String())
		}
	}
}

// A --rate too large for naabu's and dnsx's integer rates (it overflowed
// int above about 9.2e18, giving them a negative rate) is a usage error.
func TestRateAboveTheMaximumIsAUsageError(t *testing.T) {
	for _, rate := range []string{"1000001", "9.3e18", "1e300"} {
		var stdout, stderr strings.Builder
		code := run(t.Context(), []string{"--rate", rate, "127.0.0.1"}, strings.NewReader(""), &stdout, &stderr, func(string) string { return "" }, terminals{})
		if code != exitUsage || !strings.Contains(stderr.String(), "--rate must be at most 1000000") {
			t.Errorf("--rate %s: exit %d, stderr %q", rate, code, stderr.String())
		}
	}
	// The maximum itself is accepted.
	if o := invokeCancelled(t, []string{"--rate", "1000000", "127.0.0.1"}); o.code == exitUsage {
		t.Errorf("--rate 1000000: exit %d, stderr %q", o.code, o.stderr)
	}
}

// Two outputs on one file interleave into a file that is neither CSV nor
// JSON Lines.
func TestOutputsOnTheSameFileAreAUsageError(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	existing := filepath.Join(dir, "existing.out")
	os.WriteFile(existing, []byte("keep me\n"), 0o600)
	link := filepath.Join(dir, "link.out")
	if err := os.Symlink(existing, link); err != nil {
		t.Fatal(err)
	}
	for name, paths := range map[string][2]string{
		"the same path":             {filepath.Join(dir, "new.out"), filepath.Join(dir, "new.out")},
		"relative and absolute":     {"new.out", filepath.Join(dir, "sub", "..", "new.out")},
		"a symlink to the other":    {existing, link},
		"the same file, dot prefix": {"./existing.out", "existing.out"},
	} {
		o := invokeCancelled(t, []string{"--jsonl", paths[0], "--csv", paths[1], "127.0.0.1"})
		if o.code != 1 || !strings.Contains(o.stderr, "--jsonl") || !strings.Contains(o.stderr, "--csv") || !strings.Contains(o.stderr, "same file") {
			t.Errorf("%s: exit %d, stderr %q", name, o.code, o.stderr)
		}
	}
	if b, _ := os.ReadFile(existing); string(b) != "keep me\n" {
		t.Errorf("the file was truncated before the error: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "new.out")); err == nil {
		t.Error("an output file was created before the error")
	}

	// A file output that is standard output itself.
	redirected, err := os.Create(filepath.Join(dir, "stdout.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer redirected.Close()
	o := invoke(t, invocation{ctx: cancelled(), stdoutW: redirected, args: []string{"--csv", "stdout.txt", "127.0.0.1"}})
	if o.code != 1 || !strings.Contains(o.stderr, "--csv") || !strings.Contains(o.stderr, "standard output") {
		t.Errorf("--csv on standard output's file: exit %d, stderr %q", o.code, o.stderr)
	}

	// The null device can take any number of outputs.
	if o := invokeCancelled(t, []string{"--jsonl", os.DevNull, "--csv", os.DevNull, "127.0.0.1"}); o.code == 1 {
		t.Errorf("both on %s: exit %d, stderr %q", os.DevNull, o.code, o.stderr)
	}
	// Different files are fine.
	if o := invokeCancelled(t, []string{"--jsonl", "a.jsonl", "--csv", "a.csv", "127.0.0.1"}); o.code == 1 {
		t.Errorf("different files: exit %d, stderr %q", o.code, o.stderr)
	}
}

func cancelled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// A failed output stops the run; the table that is still written says an
// error did it, and an interrupt during enumeration still says interrupted.
func TestSummaryNamesWhatStoppedTheRun(t *testing.T) {
	var targets []string
	for range 3 {
		targets = append(targets, tlsServer(t, &tls.Config{}))
	}
	// --jsonl to a full device fails on its first write; the table goes on.
	if _, err := os.Stat("/dev/full"); err == nil {
		o := invoke(t, invocation{args: append([]string{"--format", "table", "--jsonl", "/dev/full", "-c", "1"}, targets...)})
		if o.code != 3 || !strings.Contains(o.stdout, "Summary (stopped early by an error, partial)") {
			t.Errorf("failed output: exit %d, stdout %q, stderr %q", o.code, o.stdout, o.stderr)
		}
	}

	toolOnPath(t, "subfinder", "sleep 30\n")
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	o := invoke(t, invocation{ctx: ctx, args: []string{"--format", "table", "--scope", scopeFile, "domain:example.test"}})
	if o.code != 3 || !strings.Contains(o.stdout, "Summary (interrupted, partial)") {
		t.Errorf("interrupted enumeration: exit %d, stdout %q, stderr %q", o.code, o.stdout, o.stderr)
	}
}

// The second Ctrl-C costs the table and the CSV; the prompt that invites
// it says so, and status 130 is documented.
func TestSecondCtrlCIsExplained(t *testing.T) {
	silent := silentServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	o := invoke(t, invocation{ctx: ctx, args: []string{"--timeout", "500ms", silent}})
	if !strings.Contains(o.stderr, "press Ctrl-C again to stop now") || !strings.Contains(o.stderr, "discards the table and CSV") || !strings.Contains(o.stderr, "JSON Lines already written") {
		t.Errorf("stderr %q; want the prompt to say what a second Ctrl-C loses", o.stderr)
	}
	help := invoke(t, invocation{args: []string{"--help"}}).stdout
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"--help": help, "README": string(readme)} {
		if !strings.Contains(text, "130") || !strings.Contains(text, "second Ctrl-C") {
			t.Errorf("%s doesn't document exit status 130 for a second Ctrl-C", name)
		}
	}
}
