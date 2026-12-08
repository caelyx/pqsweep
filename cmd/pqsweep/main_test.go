package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
	"github.com/caelyx/pqsweep/internal/testutil/vt"
)

// tlsServer starts a loopback TLS server and returns "127.0.0.1:port".
func tlsServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // not P-256: no server-key note in reasons
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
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
	return ln.Addr().String()
}

func silentServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(io.Discard, c) }()
		}
	}()
	return ln.Addr().String()
}

type invocation struct {
	args        []string
	stdin       string
	stdinR      io.Reader // replaces stdin, e.g. one that never ends
	env         map[string]string
	stdoutTTY   bool
	stdoutWidth int // the terminal's width in columns, if stdoutTTY
	stderrTTY   bool
	stdinTTY    bool
	ctx         context.Context
	stdoutW     io.Writer // replaces the captured stdout, e.g. one that fails
	cancelOn    string    // interrupt the run as soon as stderr has this
}

// cancelWriter interrupts the run once what is written to it contains a
// string.
type cancelWriter struct {
	w      io.Writer
	on     string
	cancel context.CancelFunc
}

func (c cancelWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), c.on) {
		c.cancel()
	}
	return c.w.Write(p)
}

type outcome struct {
	code           int
	stdout, stderr string
}

func invoke(t *testing.T, inv invocation) outcome {
	t.Helper()
	ctx := inv.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	var stdout, stderr bytes.Buffer
	var out io.Writer = &stdout
	if inv.stdoutW != nil {
		out = inv.stdoutW
	}
	var errW io.Writer = &stderr
	if inv.cancelOn != "" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		errW = cancelWriter{&stderr, inv.cancelOn, cancel}
	}
	var in io.Reader = strings.NewReader(inv.stdin)
	if inv.stdinR != nil {
		in = inv.stdinR
	}
	env := func(k string) string { return inv.env[k] }
	args := append([]string{"--connect-timeout", "1s", "--timeout", "2s"}, inv.args...)
	code := run(ctx, args, in, out, errW, env,
		terminals{stdout: inv.stdoutTTY, stderr: inv.stderrTTY, stdin: inv.stdinTTY, width: func() int { return inv.stdoutWidth }})
	return outcome{code, stdout.String(), stderr.String()}
}

func TestTableOnATerminal(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	o := invoke(t, invocation{args: []string{addr}, stdoutTTY: true, env: map[string]string{"NO_COLOR": "1"}})
	if o.code != 0 {
		t.Fatalf("exit %d, stderr %s", o.code, o.stderr)
	}
	if !strings.Contains(o.stdout, "HOST") || !strings.Contains(o.stdout, "GOOD         PQ preferred (X25519MLKEM768)") ||
		!strings.Contains(o.stdout, "Summary: 1 GOOD") || strings.Contains(o.stdout, "\x1b[") {
		t.Errorf("stdout:\n%s", o.stdout)
	}
}

func TestJSONLWhenPiped(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	o := invoke(t, invocation{args: []string{addr}})
	if o.code != 0 {
		t.Fatalf("exit %d, stderr %s", o.code, o.stderr)
	}
	var r model.Result
	var raw map[string]any
	line := strings.TrimSpace(o.stdout)
	if err := json.Unmarshal([]byte(line), &raw); err != nil || raw["schema"] != model.SchemaVersion {
		t.Fatalf("stdout isn't one JSON record: %q", o.stdout)
	}
	json.Unmarshal([]byte(line), &r)
	if r.Assessment.Tier != model.TierGood || len(r.Inputs) != 1 || r.Inputs[0] != addr || r.Tool.Version == "" || r.Tool.Go == "" {
		t.Errorf("record = %+v", r)
	}
}

func TestFileOutputsAndColour(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	dir := t.TempDir()
	jsonl, csvPath := filepath.Join(dir, "out.jsonl"), filepath.Join(dir, "out.csv")
	// --color is accepted as an alias of --colour.
	o := invoke(t, invocation{args: []string{"-o", jsonl, "--csv", csvPath, "--format", "table", "--color", "always", addr}})
	if o.code != 0 {
		t.Fatalf("exit %d, stderr %s", o.code, o.stderr)
	}
	if !strings.Contains(o.stdout, "\x1b[32m") {
		t.Errorf("expected green on stdout with --color always:\n%q", o.stdout)
	}
	j, _ := os.ReadFile(jsonl)
	c, _ := os.ReadFile(csvPath)
	if strings.Count(string(j), "\n") != 1 || !strings.Contains(string(c), "tier_rank,tier,host") || !strings.Contains(string(c), ",GOOD,") {
		t.Errorf("jsonl %q\ncsv %q", j, c)
	}
}

func TestFailOnSetsExitCode2(t *testing.T) {
	tls12 := tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	good := tlsServer(t, &tls.Config{})
	if o := invoke(t, invocation{args: []string{"--fail-on", "red", tls12}}); o.code != 2 {
		t.Errorf("red endpoint with --fail-on red: exit %d, want 2 (stderr %s)", o.code, o.stderr)
	}
	if o := invoke(t, invocation{args: []string{"--fail-on", "amber,red", good}}); o.code != 0 {
		t.Errorf("good endpoint with --fail-on amber,red: exit %d, want 0", o.code)
	}
}

func TestTargetsFromStdinWithBadLines(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	stdin := "# targets\n" + addr + "\n10.0.0.5-10.0.0.1\n"
	o := invoke(t, invocation{args: []string{"-f", "-"}, stdin: stdin})
	if o.code != 0 || !strings.Contains(o.stderr, "line 3") || strings.Count(o.stdout, "\n") != 1 {
		t.Errorf("exit %d\nstdout %s\nstderr %s", o.code, o.stdout, o.stderr)
	}
	// --strict turns a bad line into a usage error, before any probing.
	o = invoke(t, invocation{args: []string{"--strict", "-f", "-"}, stdin: stdin})
	if o.code != 1 || o.stdout != "" {
		t.Errorf("--strict: exit %d, stdout %q", o.code, o.stdout)
	}
}

func TestUsageErrorsExit1(t *testing.T) {
	cases := map[string][]string{
		"no targets":      {},
		"bad format":      {"--format", "xml", "127.0.0.1"},
		"bad ports":       {"-p", "0", "127.0.0.1"},
		"bad fail-on":     {"--fail-on", "green", "127.0.0.1"},
		"bad colour":      {"--colour", "sometimes", "127.0.0.1"},
		"bad sort":        {"--sort", "random", "127.0.0.1"},
		"unknown flag":    {"--frobnicate", "127.0.0.1"},
		"bad target":      {"10.0.0.5-10.0.0.1"},
		"too many hosts":  {"--max-hosts", "100", "10.0.0.0/24"},
		"missing file":    {"-f", "/nonexistent/targets.txt"},
		"bad output path": {"--csv", "/nonexistent/dir/out.csv", "127.0.0.1"},
	}
	for name, args := range cases {
		o := invoke(t, invocation{args: args})
		if o.code != 1 || o.stderr == "" {
			t.Errorf("%s: exit %d, stderr %q; want 1 with a message", name, o.code, o.stderr)
		}
	}
}

func TestVersion(t *testing.T) {
	o := invoke(t, invocation{args: []string{"--version"}})
	if o.code != 0 || !strings.HasPrefix(o.stdout, "pqsweep ") || !strings.Contains(o.stdout, "go1.") {
		t.Errorf("exit %d, stdout %q", o.code, o.stdout)
	}
}

func TestHelpIsAustralianEnglish(t *testing.T) {
	o := invoke(t, invocation{args: []string{"--help"}})
	if o.code != 0 {
		t.Errorf("--help: exit %d", o.code)
	}
	help := o.stdout + o.stderr
	if !strings.Contains(help, "--colour") || strings.Contains(help, "--color ") || strings.Contains(help, " color") {
		t.Errorf("help should spell colour the Australian way:\n%s", help)
	}
	if strings.Contains(help, "[=true|false]") {
		t.Errorf("boolean flags should read as plain switches:\n%s", help)
	}
}

func TestInterruptFlushesPartialResultsAndExits3(t *testing.T) {
	silent := silentServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	o := invoke(t, invocation{ctx: ctx, args: []string{"--timeout", "500ms", "--format", "table", silent}})
	if o.code != 3 {
		t.Errorf("exit %d, want 3 (stderr %s)", o.code, o.stderr)
	}
	if !strings.Contains(o.stdout, "Summary (interrupted, partial):") || !strings.Contains(o.stdout, "NOT_ASSESSED") {
		t.Errorf("partial results not flushed:\n%s", o.stdout)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

func TestLiveViewOnlyWhenStderrIsATerminal(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	// Table on a terminal: the live view runs on stderr and is erased.
	o := invoke(t, invocation{args: []string{addr}, stdoutTTY: true, stderrTTY: true, env: map[string]string{"NO_COLOR": "1"}})
	// Redraws are batched, so a quick run may end before "1/1" is drawn.
	if o.code != 0 || !strings.Contains(o.stderr, "/1  elapsed") || len(vt.Render(o.stderr)) != 0 ||
		!strings.Contains(o.stdout, "Summary: 1 GOOD") {
		t.Errorf("exit %d\nstderr %q\nscreen %q\nstdout %s", o.code, o.stderr, vt.Render(o.stderr), o.stdout)
	}
	// Output redirected: still shown on the terminal's stderr.
	if o := invoke(t, invocation{args: []string{addr}, stderrTTY: true}); !strings.Contains(o.stderr, "/1  elapsed") {
		t.Errorf("redirected: %q", o.stderr)
	}
	for name, inv := range map[string]invocation{
		"stderr not a terminal":           {args: []string{addr}},
		"-q":                              {args: []string{"-q", addr}, stderrTTY: true},
		"--no-progress":                   {args: []string{"--no-progress", addr}, stderrTTY: true},
		"TERM=dumb":                       {args: []string{addr}, stderrTTY: true, env: map[string]string{"TERM": "dumb"}},
		"JSON Lines streaming to the tty": {args: []string{"--format", "jsonl", addr}, stdoutTTY: true, stderrTTY: true},
	} {
		if o := invoke(t, inv); strings.Contains(o.stderr, "\x1b[") || strings.Contains(o.stderr, "elapsed") {
			t.Errorf("%s: live view shown: %q", name, o.stderr)
		}
	}
}

// The stages before probing show what's happening.
func TestLiveViewShowsTheEarlyStages(t *testing.T) {
	dns := fakedns.Start(t, fakedns.Zone{"example.test": {A: []string{"127.0.0.1"}}})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	fakeSubfinderOnPath(t, "gone.example.test")
	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "--scope", scopeFile,
		"-p", strings.Split(closedLoopbackPort(t), ":")[1], "domain:example.test"}, stderrTTY: true})
	for _, want := range []string{"enumerating subdomains of example.test", "resolving 2 names", "/2  elapsed"} {
		if !strings.Contains(o.stderr, want) {
			t.Errorf("no %q in %q", want, o.stderr)
		}
	}
	// Warnings stay on screen; the live view doesn't.
	if screen := vt.Render(o.stderr); len(screen) == 0 || !strings.Contains(screen[0], "enumerating subdomains of example.test with subfinder") {
		t.Errorf("screen %q", screen)
	}
}
