package discover

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

// fakeTool writes an executable that records its arguments (one per line),
// copies the file after any -list flag, and prints output.
func fakeTool(t *testing.T, name, output string) (path, argsFile, listCopy string) {
	t.Helper()
	dir := t.TempDir()
	argsFile, listCopy = filepath.Join(dir, "args"), filepath.Join(dir, "list")
	out := filepath.Join(dir, "out")
	if err := os.WriteFile(out, []byte(output), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
for a in "$@"; do echo "$a" >> '` + argsFile + `'; done
while [ $# -gt 0 ]; do
  if [ "$1" = "-list" ]; then cat "$2" >> '` + listCopy + `'; fi
  shift
done
cat '` + out + `'
`
	path = filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path, argsFile, listCopy
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	b, _ := os.ReadFile(path)
	return strings.Fields(string(b))
}

func TestDNSXBruteForce(t *testing.T) {
	// Real dnsx 1.3.1 emits a line for every word, answered or not; only
	// answered names are discoveries.
	path, argsFile, _ := fakeTool(t, "dnsx", `{"host":"dev.example.com","a":["10.0.0.9"],"status_code":"NOERROR"}`+"\n"+
		`{"host":"admin.example.com","status_code":"NOERROR"}`+"\n"+
		`{"host":"Mail.Example.com","cname":["ghs.google.com"],"status_code":"NOERROR"}`+"\n"+
		`{"host":"vpn.example.com","status_code":"NXDOMAIN"}`+"\n"+
		`{"host":"v6.example.com","aaaa":["2001:db8::1"],"status_code":"NOERROR"}`+"\n")
	d := DNSX{Path: path, Wordlist: "/tmp/words.txt", Resolvers: []string{"127.0.0.1:5353", "[::1]:53"}}
	names, err := d.Enumerate(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []Name{{"dev.example.com", "dnsx"}, {"mail.example.com", "dnsx"}, {"v6.example.com", "dnsx"}}
	if !slices.Equal(names, want) {
		t.Errorf("names = %v, want %v", names, want)
	}
	wantArgs := []string{"-d", "example.com", "-w", "/tmp/words.txt", "-a", "-aaaa", "-auto-wildcard", "-silent", "-json", "-duc", "-r", "127.0.0.1:5353,[::1]:53"}
	if got := lines(t, argsFile); !slices.Equal(got, wantArgs) {
		t.Errorf("dnsx args = %v, want %v", got, wantArgs)
	}
	if _, err := (DNSX{Path: filepath.Join(t.TempDir(), "dnsx"), Resolvers: []string{"127.0.0.1:53"}}).Enumerate(context.Background(), "example.com"); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("missing dnsx: %v", err)
	}
}

type staticEnum []Name

func (s staticEnum) Enumerate(context.Context, string) ([]Name, error) { return s, nil }

func TestMultiMergesEnumerators(t *testing.T) {
	m := Multi{
		staticEnum{{"www.example.com", "subfinder"}, {"api.example.com", "subfinder"}},
		staticEnum{{"api.example.com", "dnsx"}, {"dev.example.com", "dnsx"}},
	}
	names, err := m.Enumerate(context.Background(), "example.com")
	want := []Name{{"www.example.com", "subfinder"}, {"api.example.com", "subfinder"}, {"dev.example.com", "dnsx"}}
	if err != nil || !slices.Equal(names, want) {
		t.Errorf("names = %v, %v; want %v", names, err, want)
	}
}

func TestNaabuScansOnlyRequestedPortsPerHost(t *testing.T) {
	path, argsFile, listCopy := fakeTool(t, "naabu",
		`{"host":"10.0.0.1","ip":"10.0.0.1","port":443,"protocol":"tcp"}`+"\n"+
			`{"ip":"10.0.0.2","port":8443}`+"\n"+
			`{"ip":"10.0.0.9","port":443}`+"\n") // not asked for: ignored
	ap := netip.MustParseAddrPort
	eps := []netip.AddrPort{ap("10.0.0.1:443"), ap("10.0.0.3:443"), ap("10.0.0.2:8443")}

	open, err := Naabu{Path: path, Rate: 150}.Open(context.Background(), eps)
	if err != nil {
		t.Fatal(err)
	}
	if !open[ap("10.0.0.1:443")] || !open[ap("10.0.0.2:8443")] || open[ap("10.0.0.3:443")] || len(open) != 2 {
		t.Errorf("open = %v", open)
	}
	// One run per port, each listing only the hosts that need that port.
	args := strings.Join(lines(t, argsFile), " ")
	if strings.Count(args, "-list") != 2 || !strings.Contains(args, "-p 443 ") || !strings.Contains(args, "-p 8443 ") ||
		!strings.Contains(args, "-s c -json -silent -duc -rate 150") {
		t.Errorf("naabu args = %s", args)
	}
	if got := lines(t, listCopy); !slices.Equal(got, []string{"10.0.0.1", "10.0.0.3", "10.0.0.2"}) {
		t.Errorf("hosts given to naabu = %v", got)
	}
	if _, err := (Naabu{Path: filepath.Join(t.TempDir(), "naabu")}).Open(context.Background(), eps); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("missing naabu: %v", err)
	}
}

// The sample in the "dropped results" warning is made safe once: a hostile
// name shows each escape with a single backslash, as every other message
// does, and nothing raw.
func TestDroppedNameSampleIsEscapedOnce(t *testing.T) {
	c := newNameCollector(model.SourceSubfinder, "example.org", false)
	c.add([]byte(`{"host":"a\u001b[31m\u202e\u0007.evil.org"}`))
	var w warnings
	c.report(w.add)
	if len(w) != 1 {
		t.Fatalf("warnings = %q, want one", w)
	}
	if want := `(the first was "a\u{202E}\x07.evil.org")`; !strings.Contains(w[0], want) {
		t.Errorf("warning = %s\nwant it to contain %s", w[0], want)
	}
	if strings.Contains(w[0], `\\`) || strings.ContainsAny(w[0], "\x1b\x07\u202e") {
		t.Errorf("warning = %q; want single backslashes and no raw control characters", w[0])
	}
}
