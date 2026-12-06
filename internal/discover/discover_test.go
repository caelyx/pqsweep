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
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

var zone = fakedns.Zone{
	"www.example.test":    {A: []string{"127.0.0.1", "127.0.0.2"}, AAAA: []string{"::1"}},
	"v4only.example.test": {A: []string{"127.0.0.3"}},
	"alias.example.test":  {CNAME: "edge.cdn.test"},
	"edge.cdn.test":       {A: []string{"127.0.0.4"}},
	"broken.example.test": {ServFail: true},
}

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestResolveAddressesAndFamilies(t *testing.T) {
	srv := fakedns.Start(t, zone)

	r := NewResolver([]string{srv.Addr}, false, 4)
	l := r.Resolve(context.Background(), "www.example.test")
	if l.Status != "" || !slices.Equal(l.Addrs, addrs("127.0.0.1", "127.0.0.2")) || l.Canonical != "" {
		t.Errorf("IPv4 only: %+v", l)
	}

	r6 := NewResolver([]string{srv.Addr}, true, 4)
	l = r6.Resolve(context.Background(), "www.example.test")
	if l.Status != "" || !slices.Equal(l.Addrs, addrs("127.0.0.1", "127.0.0.2", "::1")) {
		t.Errorf("with --ipv6: %+v (IPv4 first, then IPv6)", l)
	}
}

func TestResolveRecordsCanonicalName(t *testing.T) {
	srv := fakedns.Start(t, zone)
	l := NewResolver([]string{srv.Addr}, false, 4).Resolve(context.Background(), "alias.example.test")
	if l.Status != "" || l.Canonical != "edge.cdn.test" || !slices.Equal(l.Addrs, addrs("127.0.0.4")) {
		t.Errorf("lookup = %+v, want canonical edge.cdn.test", l)
	}
}

func TestResolveFailures(t *testing.T) {
	srv := fakedns.Start(t, zone)
	r := NewResolver([]string{srv.Addr}, false, 4)
	if l := r.Resolve(context.Background(), "missing.example.test"); l.Status != model.StatusNXDomain || l.Err == nil {
		t.Errorf("unknown name: %+v, want nxdomain", l)
	}
	if l := r.Resolve(context.Background(), "broken.example.test"); l.Status != model.StatusDNSError || l.Err == nil {
		t.Errorf("SERVFAIL: %+v, want dns_error", l)
	} else if l.Detail == "" || l.Err.Error() != "lookup broken.example.test: "+l.Detail {
		// The failure without the name is carried on its own, so nothing
		// downstream has to cut it out of the error text.
		t.Errorf("SERVFAIL: detail %q, error %q; want the error to be the name and the detail", l.Detail, l.Err)
	}
}

func TestResolversAreUsedRoundRobin(t *testing.T) {
	a, b := fakedns.Start(t, zone), fakedns.Start(t, zone)
	r := NewResolver([]string{a.Addr, b.Addr}, false, 4)
	for range 6 {
		if l := r.Resolve(context.Background(), "v4only.example.test"); l.Status != "" {
			t.Fatalf("lookup failed: %+v", l)
		}
	}
	if a.Queries() == 0 || b.Queries() == 0 {
		t.Errorf("queries: %d and %d; want both resolvers used", a.Queries(), b.Queries())
	}
}

func TestSelectOnePerFamilyUnlessAll(t *testing.T) {
	in := addrs("192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2")
	if got := Select(in, false); !slices.Equal(got, addrs("192.0.2.1", "2001:db8::1")) {
		t.Errorf("Select(all=false) = %v", got)
	}
	if got := Select(in, true); !slices.Equal(got, in) {
		t.Errorf("Select(all=true) = %v", got)
	}
}

func TestParseResolvers(t *testing.T) {
	in := "# resolvers\n8.8.8.8\n1.1.1.1:5353  # alt port\n\n[2001:db8::1]:53\n2001:db8::2\n"
	got, err := ParseResolvers(strings.NewReader(in))
	want := []string{"8.8.8.8:53", "1.1.1.1:5353", "[2001:db8::1]:53", "[2001:db8::2]:53"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("ParseResolvers = %v, %v; want %v", got, err, want)
	}
	for _, bad := range []string{"dns.example.com\n", "8.8.8.8:99999\n", "# only comments\n"} {
		if _, err := ParseResolvers(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseResolvers(%q): expected error", bad)
		}
	}
}

// fakeSubfinder writes an executable that records its arguments and prints
// the given output.
func fakeSubfinder(t *testing.T, output string, exitCode int) (path, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	out := filepath.Join(dir, "out")
	if err := os.WriteFile(out, []byte(output), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"$@\" > '" + argsFile + "'\ncat '" + out + "'\necho 'some progress noise' >&2\nexit " + string(rune('0'+exitCode)) + "\n"
	path = filepath.Join(dir, "subfinder")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path, argsFile
}

func TestSubfinderParsesNormalisesAndDeduplicates(t *testing.T) {
	output := strings.Join([]string{
		`{"host":"www.example.com","input":"example.com","source":"crtsh"}`,
		`{"host":"WWW.Example.com","input":"example.com","source":"anubis"}`,
		`{"host":"*.wild.example.com","input":"example.com","source":"crtsh"}`,
		`{"host":"api.example.com","input":"example.com","source":"hackertarget"}`,
		`{"host":"bad host.example.com","input":"example.com","source":"x"}`,
	}, "\n") + "\n"
	path, argsFile := fakeSubfinder(t, output, 0)

	names, err := Subfinder{Path: path}.Enumerate(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, n := range names {
		hosts = append(hosts, n.Host)
		if n.Source != "subfinder" {
			t.Errorf("source = %q, want subfinder", n.Source)
		}
	}
	if want := []string{"www.example.com", "wild.example.com", "api.example.com"}; !slices.Equal(hosts, want) {
		t.Errorf("hosts = %v, want %v", hosts, want)
	}
	args, _ := os.ReadFile(argsFile)
	if strings.TrimSpace(string(args)) != "-d example.com -silent -json -duc" {
		t.Errorf("subfinder args = %q", args)
	}
}

func TestSubfinderErrors(t *testing.T) {
	_, err := Subfinder{Path: filepath.Join(t.TempDir(), "subfinder")}.Enumerate(context.Background(), "example.com")
	if !errors.Is(err, ErrNotInstalled) || !strings.Contains(err.Error(), "--no-enum") {
		t.Errorf("missing binary: %v", err)
	}
	path, _ := fakeSubfinder(t, "", 2)
	if _, err := (Subfinder{Path: path}).Enumerate(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "some progress noise") {
		t.Errorf("failing subfinder: %v, want its stderr in the error", err)
	}
}

func TestUserConfigDirMatchesSubfinder(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	cases := []struct {
		goos string
		env  map[string]string
		want string
	}{
		{"darwin", map[string]string{"HOME": "/Users/u"}, "/Users/u/Library/Application Support"},
		{"linux", map[string]string{"HOME": "/home/u"}, "/home/u/.config"},
		{"linux", map[string]string{"HOME": "/home/u", "XDG_CONFIG_HOME": "/xdg"}, "/xdg"},
		{"linux", map[string]string{"HOME": "/home/u", "XDG_CONFIG_HOME": "relative"}, "/home/u/.config"},
	}
	for _, c := range cases {
		if got := UserConfigDir(c.goos, env(c.env)); got != c.want {
			t.Errorf("UserConfigDir(%s, %v) = %q, want %q", c.goos, c.env, got, c.want)
		}
	}
}

func TestKeylessOnly(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	cases := []struct {
		path string
		want bool
	}{
		{filepath.Join(dir, "missing.yaml"), true},
		{write("empty.yaml", "bevigil: []\ncensys: []\nshodan: []\n"), true},
		{write("inline.yaml", "bevigil: []\nshodan: [abc123]\n"), false},
		{write("block.yaml", "shodan:\n  - abc123\ncensys: []\n"), false},
	}
	for _, c := range cases {
		if got := KeylessOnly(c.path); got != c.want {
			t.Errorf("KeylessOnly(%s) = %v, want %v", filepath.Base(c.path), got, c.want)
		}
	}
	// subfinder keeps its config under the OS user config directory:
	// ~/Library/Application Support on macOS, $XDG_CONFIG_HOME or ~/.config on
	// Linux.
	if got := DefaultProviderConfig("/Users/u/Library/Application Support"); got != "/Users/u/Library/Application Support/subfinder/provider-config.yaml" {
		t.Errorf("DefaultProviderConfig = %q", got)
	}
}
