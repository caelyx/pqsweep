package discover

// Regression tests for name resolution and the external-tool adapters.

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

func script(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestToolOutputWithOverlongLinesIsNotTruncated(t *testing.T) {
	// The long lines are valid records: an unreadable line fails the run
	// (TestUnparseableToolOutputFailsTheRun).
	pad := `","pad":"` + strings.Repeat("x", 70*1024) + `"}`
	out := writeTemp(t, `{"host":"a.example.com"}`+"\n"+`{"host":"long.example.com`+pad+"\n"+`{"host":"b.example.com"}`+"\n")
	path := script(t, "subfinder", "cat '"+out+"'\n")
	names, err := Subfinder{Path: path}.Enumerate(context.Background(), "example.com")
	if err != nil || len(names) != 3 {
		t.Errorf("names = %v, err = %v; want all three names, one on a 70 KB line", names, err)
	}

	naabuOut := writeTemp(t, `{"ip":"10.0.0.1","port":443,"host":"h`+pad+"\n"+`{"ip":"10.0.0.2","port":443}`+"\n")
	naabu := script(t, "naabu", "cat '"+naabuOut+"'\n")
	ap := netip.MustParseAddrPort
	open, err := Naabu{Path: naabu}.Open(context.Background(), []netip.AddrPort{ap("10.0.0.1:443"), ap("10.0.0.2:443")})
	if err != nil || len(open) != 2 {
		t.Errorf("open = %v, err = %v; the endpoints on and after the long line must count", open, err)
	}
}

// A line is read up to maxLineLen: a longer one counts as unreadable, and
// the rest of the tool's output is still read, so the tool isn't left
// blocked writing it.
func TestToolOutputLineLengthIsCapped(t *testing.T) {
	done := filepath.Join(t.TempDir(), "done")
	path := script(t, "subfinder", `echo '{"host":"a.example.com"}'
printf '{"host":"long.example.com","pad":"'; head -c `+strconv.Itoa(2*maxLineLen)+` /dev/zero | tr '\0' x; echo '"}'
echo '{"host":"b.example.com"}'
head -c `+strconv.Itoa(4*maxLineLen)+` /dev/zero | tr '\0' '\n'
touch '`+done+`'
`)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	names, err := Subfinder{Path: path}.Enumerate(ctx, "example.com")
	if err == nil || !strings.Contains(err.Error(), "printed 1 line that pqsweep couldn't read") || !strings.Contains(err.Error(), `{"host":"long.example.com","pad":"xxx`) {
		t.Errorf("names %v, err %v; want an error for the one overlong line, quoting its start", names, err)
	}
	if _, err := os.Stat(done); err != nil {
		t.Errorf("subfinder didn't get to the end of its output: %v", err)
	}
}

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A tool whose child keeps stdout open must not outlive cancellation.
func TestCancelledToolStopsWithItsChildren(t *testing.T) {
	path := script(t, "subfinder", "sleep 30 &\nsleep 30\n")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Subfinder{Path: path}.Enumerate(ctx, "example.com")
	if err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("returned after %v with err %v; want a prompt error", time.Since(start), err)
	}
}

func TestNaabuRateIsRoundedUp(t *testing.T) {
	for _, c := range []struct {
		rate float64
		want string // "" means no -rate flag
	}{{0.5, "1"}, {199.2, "200"}, {0, ""}} {
		path, argsFile, _ := fakeTool(t, "naabu", "")
		Naabu{Path: path, Rate: c.rate}.Open(context.Background(), []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:443")})
		args := lines(t, argsFile)
		i := slices.Index(args, "-rate")
		got := ""
		if i >= 0 {
			got = args[i+1]
		}
		if got != c.want {
			t.Errorf("--rate %v: naabu -rate %q, want %q", c.rate, got, c.want)
		}
	}
}

func TestToolErrorsReadNaturally(t *testing.T) {
	missing := Subfinder{Path: filepath.Join(t.TempDir(), "subfinder")}
	_, err := missing.Enumerate(context.Background(), "example.com")
	if !errors.Is(err, ErrNotInstalled) || !strings.HasPrefix(err.Error(), "subfinder isn't installed or isn't on PATH;") {
		t.Errorf("missing tool error = %q", err)
	}
	if err := missing.Available(); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("Available() = %v, want ErrNotInstalled", err)
	}
	if err := (DNSX{Path: filepath.Join(t.TempDir(), "dnsx")}).Available(); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("DNSX.Available() = %v", err)
	}
	if err := (Naabu{Path: filepath.Join(t.TempDir(), "naabu")}).Available(); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("Naabu.Available() = %v", err)
	}
	quiet := script(t, "subfinder", "exit 3\n")
	if _, err := (Subfinder{Path: quiet}).Enumerate(context.Background(), "example.com"); err == nil || strings.HasSuffix(err.Error(), ": ") {
		t.Errorf("failure without stderr = %q", err)
	}
}

// blackholeDNS accepts queries and never answers.
func blackholeDNS(t *testing.T) string {
	ln, pc := fakedns.Listen(t)
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	return pc.LocalAddr().String()
}

func TestLookupsAreBoundedAndNameTheQuery(t *testing.T) {
	r := NewResolver([]string{blackholeDNS(t)}, false, 4)
	r.Timeout = 300 * time.Millisecond
	start := time.Now()
	l := r.Resolve(context.Background(), "slow.example.test")
	if l.Status != model.StatusDNSError || time.Since(start) > 2*time.Second {
		t.Errorf("status %q after %v; want dns_error within the lookup timeout", l.Status, time.Since(start))
	}
	if l.Detail != "timed out" {
		t.Errorf("detail = %q, want \"timed out\"", l.Detail)
	}
	if l.Err == nil || strings.Contains(l.Err.Error(), " on ") || !strings.Contains(l.Err.Error(), "slow.example.test") {
		t.Errorf("error = %v; want the name, not the system resolver's address", l.Err)
	}
}

func TestSubfinderKeyless(t *testing.T) {
	home := t.TempDir()
	env := func(k string) string { return map[string]string{"HOME": home}[k] }
	if !SubfinderKeyless("darwin", env) {
		t.Error("no config at all: want keyless")
	}
	dir := filepath.Join(home, "Library", "Application Support", "subfinder")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "provider-config.yaml"), []byte("shodan: [abc]\n"), 0o600)
	if SubfinderKeyless("darwin", env) {
		t.Error("a configured key: want not keyless")
	}
}
