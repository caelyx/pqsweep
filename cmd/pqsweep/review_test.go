package main

// End-to-end regression tests. All endpoints are loopback servers started
// by the tests.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

func TestNothingAssessedExits4(t *testing.T) {
	o := invoke(t, invocation{args: []string{closedLoopbackPort(t)}})
	if o.code != 4 || !strings.Contains(o.stderr, "no endpoint could be assessed") {
		t.Errorf("exit %d, stderr %q; want 4 with an explanation", o.code, o.stderr)
	}
	// One assessable endpoint among failures is a normal run.
	good := tlsServer(t, &tls.Config{})
	if o := invoke(t, invocation{args: []string{good, closedLoopbackPort(t)}}); o.code != 0 {
		t.Errorf("mixed run: exit %d, want 0 (stderr %s)", o.code, o.stderr)
	}
}

func closedLoopbackPort(t *testing.T) string {
	t.Helper()
	ln, err := netListen()
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// brokenPipe fails every write, like stdout after '| head' exits.
type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) { return 0, syscall.EPIPE }

// A failing stdout stops the run, but the file outputs are still written.
func TestStdoutFailureStopsTheRunAndKeepsFileOutputs(t *testing.T) {
	var targets []string
	for range 3 {
		targets = append(targets, tlsServer(t, &tls.Config{}))
	}
	csvPath := filepath.Join(t.TempDir(), "out.csv")
	o := invoke(t, invocation{stdoutW: brokenPipe{}, args: append([]string{"--format", "jsonl", "--csv", csvPath, "-c", "1"}, targets...)})
	if o.code != 3 || !strings.Contains(o.stderr, "standard output") {
		t.Errorf("exit %d, stderr %q; want 3 naming standard output", o.code, o.stderr)
	}
	b, _ := os.ReadFile(csvPath)
	if !strings.Contains(string(b), "tier_rank,tier") {
		t.Errorf("CSV not written: %q", b)
	}
}

func TestInterruptSaysWhatIsHappening(t *testing.T) {
	silent := silentServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	o := invoke(t, invocation{ctx: ctx, args: []string{"--timeout", "500ms", silent}})
	if !strings.Contains(o.stderr, "press Ctrl-C again to stop now") {
		t.Errorf("stderr %q; want immediate interrupt feedback", o.stderr)
	}
}

// invokeInterrupted runs pqsweep and interrupts it after a moment, as a
// Ctrl-C would. It fails the test if pqsweep doesn't then stop promptly.
func invokeInterrupted(t *testing.T, inv invocation) outcome {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inv.ctx = ctx
	time.AfterFunc(300*time.Millisecond, cancel)
	done := make(chan outcome, 1)
	go func() { done <- invoke(t, inv) }()
	select {
	case o := <-done:
		return o
	case <-time.After(3 * time.Second):
		t.Fatal("still running 3 s after Ctrl-C")
	}
	return outcome{}
}

// Ctrl-C while targets are read from standard input stops the run at
// once, and says so.
func TestInterruptWhileReadingTargets(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close() // lets a reader that is still waiting finish
	o := invokeInterrupted(t, invocation{args: []string{"-f", "-"}, stdinR: pr, stdinTTY: true})
	if o.code != exitAborted || o.stdout != "" {
		t.Errorf("exit %d, stdout %q; want %d and nothing", o.code, o.stdout, exitAborted)
	}
	notice := strings.Index(o.stderr, "interrupted: stopping")
	if last := strings.Index(o.stderr, "interrupted before any endpoint was probed"); notice < 0 || last < notice {
		t.Errorf("stderr %q; want the notice, then that nothing was probed", o.stderr)
	}
}

// Ctrl-C while names are resolved stops the run at once: the notice comes
// first, nothing is probed, and the output files keep an earlier run's
// results.
func TestInterruptWhilePlanning(t *testing.T) {
	_, silent := fakedns.Listen(t) // takes queries and never answers them
	resolvers := writeFile(t, "resolvers.txt", silent.LocalAddr().String()+"\n", 0o600)
	dir := t.TempDir()
	jsonl, csvPath := filepath.Join(dir, "out.jsonl"), filepath.Join(dir, "out.csv")
	const precious = "precious results\n"
	for _, p := range []string{jsonl, csvPath} {
		if err := os.WriteFile(p, []byte(precious), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o := invokeInterrupted(t, invocation{args: []string{"--resolvers", resolvers, "--jsonl", jsonl, "--csv", csvPath, "www.example.test"}})
	if o.code != exitAborted {
		t.Errorf("exit %d, want %d; stderr %q", o.code, exitAborted, o.stderr)
	}
	notice := strings.Index(o.stderr, "interrupted: stopping")
	if last := strings.Index(o.stderr, "interrupted before any endpoint was probed"); notice < 0 || last < notice || strings.Contains(o.stderr, "finishing the probes") {
		t.Errorf("stderr %q; want the notice, then that nothing was probed", o.stderr)
	}
	for _, p := range []string{jsonl, csvPath} {
		if b, _ := os.ReadFile(p); string(b) != precious {
			t.Errorf("%s after a run interrupted while planning = %q, want it untouched", filepath.Base(p), b)
		}
	}
}

func TestFatalErrorsStillFlushOutputs(t *testing.T) {
	// A failing (fake) subfinder aborts with exit 3, after flushing
	// standard output. Nothing was planned, so the CSV file is left as it
	// was (see TestRunEndedBeforeThePlanKeepsExistingOutputFiles).
	toolOnPath(t, "subfinder", "echo boom >&2; exit 2\n")
	csvPath := filepath.Join(t.TempDir(), "out.csv")
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	o := invoke(t, invocation{args: []string{"--scope", scopeFile, "--csv", csvPath, "--format", "table", "domain:example.test"}})
	b, _ := os.ReadFile(csvPath)
	if o.code != 3 || len(b) != 0 || !strings.Contains(o.stdout, "Summary") {
		t.Errorf("exit %d; csv %q; stdout %q", o.code, b, o.stdout)
	}
	// Nobody interrupted it: the summary says what did happen.
	if !strings.Contains(o.stdout, "Summary (stopped early by an error, partial)") || strings.Contains(o.stdout, "interrupted") {
		t.Errorf("stdout %q; want a summary saying an error stopped the run", o.stdout)
	}
}

func TestVerboseExplainsEachUnassessedEndpoint(t *testing.T) {
	good := tlsServer(t, &tls.Config{})
	closed := closedLoopbackPort(t)
	o := invoke(t, invocation{args: []string{"-v", good, closed}})
	if !strings.Contains(o.stderr, "pqsweep: "+closed+": ") || !strings.Contains(o.stderr, "connection refused") {
		t.Errorf("-v stderr %q", o.stderr)
	}
	if o := invoke(t, invocation{args: []string{good, closed}}); strings.Contains(o.stderr, "connection refused") {
		t.Errorf("explanations without -v: %q", o.stderr)
	}
}

func TestMissingToolsAreReportedBeforeAnyWork(t *testing.T) {
	t.Setenv("PATH", "/bin:/usr/bin")
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	o := invoke(t, invocation{args: []string{"--scope", scopeFile, "domain:example.test"}})
	if o.code != 1 || strings.Contains(o.stderr, "enumerating") || !strings.Contains(o.stderr, "subfinder isn't installed") {
		t.Errorf("exit %d, stderr %q", o.code, o.stderr)
	}
	o = invoke(t, invocation{args: []string{"--prescan", "naabu", "127.0.0.1"}})
	if o.code != 1 || !strings.Contains(o.stderr, "naabu isn't installed") {
		t.Errorf("naabu: exit %d, stderr %q", o.code, o.stderr)
	}
}

func TestOutputFileExtensionMismatchIsWarned(t *testing.T) {
	good := tlsServer(t, &tls.Config{})
	o := invoke(t, invocation{args: []string{"-o", filepath.Join(t.TempDir(), "results.csv"), good}})
	if !strings.Contains(o.stderr, "--csv") {
		t.Errorf("stderr %q; want a hint that -o writes JSON Lines and --csv writes CSV", o.stderr)
	}
}

func TestHelpFitsEightyColumnsAndExplainsTheOutput(t *testing.T) {
	o := invoke(t, invocation{args: []string{"--help"}})
	for i, line := range strings.Split(o.stdout, "\n") {
		if n := len([]rune(line)); n > 80 {
			t.Errorf("help line %d is %d columns: %q", i+1, n, line)
		}
	}
	for _, want := range []string{"--ports LIST", "--file FILE", "--timeout DUR", "Verdicts (", "Examples:", "Exit status:", "4    nothing could be assessed"} {
		if !strings.Contains(o.stdout, want) {
			t.Errorf("help lacks %q", want)
		}
	}
}

func TestFileErrorsNameTheFlagAndFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.txt")
	for flag, args := range map[string][]string{
		"--file":      {"-f", missing},
		"--scope":     {"--scope", missing, "127.0.0.1"},
		"--resolvers": {"--resolvers", missing, "127.0.0.1"},
	} {
		o := invoke(t, invocation{args: args})
		if o.code != 1 || !strings.Contains(o.stderr, flag+" "+missing) {
			t.Errorf("%s: exit %d, stderr %q", flag, o.code, o.stderr)
		}
	}
}

func TestInvalidTargetsNameTheFileAndAreTallied(t *testing.T) {
	good := tlsServer(t, &tls.Config{})
	file := writeFile(t, "targets.txt", good+"\nhttps://www.example.com/\nbad target\n", 0o600)
	o := invoke(t, invocation{args: []string{"-f", file}})
	if !strings.Contains(o.stderr, file+" line 2") || !strings.Contains(o.stderr, "looks like a URL") ||
		!strings.Contains(o.stderr, "2 invalid targets skipped") {
		t.Errorf("stderr %q", o.stderr)
	}
}

func TestFirstRunHints(t *testing.T) {
	if o := invoke(t, invocation{}); !strings.Contains(o.stderr, "e.g. pqsweep www.example.com") {
		t.Errorf("no-targets stderr %q", o.stderr)
	}
	good := tlsServer(t, &tls.Config{})
	o := invoke(t, invocation{args: []string{"-f", "-"}, stdin: good + "\n", stdinTTY: true})
	if !strings.Contains(o.stderr, "reading targets from standard input") {
		t.Errorf("stdin-TTY stderr %q", o.stderr)
	}
}

func TestPrescanTipNamesTheSweepSize(t *testing.T) {
	// Interrupted once the tip is given: nothing is dispatched.
	o := invoke(t, invocation{cancelOn: "tip:", args: []string{"--max-hosts", "100000", "127.0.0.0/19"}})
	if !strings.Contains(o.stderr, "this sweep has 8,192 endpoints") || !strings.Contains(o.stderr, "naabu (https://") {
		t.Errorf("stderr %q", o.stderr)
	}
}

func TestClampConcurrencyToTheFileLimit(t *testing.T) {
	cases := []struct{ c, limit, want int }{{100, 1024, 100}, {500, 256, 192}, {10, 40, 1}}
	for _, c := range cases {
		if got, _ := clampConcurrency(c.c, 1, uint64(c.limit)); got != c.want {
			t.Errorf("clampConcurrency(%d, %d) = %d, want %d", c.c, c.limit, got, c.want)
		}
	}
}

var _ = errors.New

// invokeCancelled runs with an already-cancelled context: nothing is dispatched.
func invokeCancelled(t *testing.T, args []string) outcome {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return invoke(t, invocation{ctx: ctx, args: args})
}
