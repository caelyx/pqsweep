package discover

// Regression tests for the external-tool adapters.

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// warnings collects what an adapter reports through Warn.
type warnings []string

func (w *warnings) add(msg string) { *w = append(*w, msg) }

func hostsOf(names []Name) []string {
	var hosts []string
	for _, n := range names {
		hosts = append(hosts, n.Host)
	}
	return hosts
}

// Only names at or under the enumerated domain are kept.
func TestEnumeratedNamesMustBeUnderTheDomain(t *testing.T) {
	output := strings.Join([]string{
		`{"host":"www.example.org"}`,
		`{"host":"evil-example.org"}`, // not a label boundary
		`{"host":"A.B.Example.ORG."}`,
		`{"host":"example.org.evil.com"}`,
		`{"host":"EXAMPLE.org."}`,
		`{"host":"other.net"}`,
		`{"host":"203.0.113.9"}`, // not a name at all
	}, "\n") + "\n"
	for _, domain := range []string{"example.org", "Example.ORG."} {
		var w warnings
		names, err := Subfinder{Path: script(t, "subfinder", "cat '"+writeTemp(t, output)+"'\n"), Warn: w.add}.Enumerate(context.Background(), domain)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"www.example.org", "a.b.example.org", "example.org"}; !slices.Equal(hostsOf(names), want) {
			t.Errorf("%s: hosts = %v, want %v", domain, hostsOf(names), want)
		}
		if len(w) != 1 || !strings.Contains(w[0], "subfinder") || !strings.Contains(w[0], "dropped 4 of") || !strings.Contains(w[0], "evil-example.org") {
			t.Errorf("%s: warnings = %q; want one naming subfinder, the count and a sample", domain, w)
		}
	}
	// dnsx goes through the same check.
	var w warnings
	dnsx := script(t, "dnsx", `echo '{"host":"dev.example.org","a":["192.0.2.1"]}'; echo '{"host":"dev.other.net","a":["192.0.2.2"]}'`+"\n")
	names, err := DNSX{Path: dnsx, Wordlist: "w", Resolvers: []string{"127.0.0.1:53"}, Warn: w.add}.Enumerate(context.Background(), "example.org")
	if err != nil || !slices.Equal(hostsOf(names), []string{"dev.example.org"}) || len(w) != 1 || !strings.Contains(w[0], "dnsx") {
		t.Errorf("dnsx: names %v, err %v, warnings %q", names, err, w)
	}
}

// A line a tool prints that pqsweep can't read means the format changed
// and the inventory would be wrong: the run fails.
func TestUnparseableToolOutputFailsTheRun(t *testing.T) {
	ep := netip.MustParseAddrPort("10.0.0.1:443")
	check := func(tool string, err error, sample string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), tool) || !strings.Contains(err.Error(), "2 lines") || !strings.Contains(err.Error(), sample) {
			t.Errorf("%s: err = %v; want one naming the tool, 2 lines and the sample %q", tool, err, sample)
		}
		if err != nil && strings.ContainsAny(err.Error(), "\x1b\x07") {
			t.Errorf("%s: error carries control characters: %q", tool, err)
		}
	}
	sub := script(t, "subfinder", `printf '{"host":"www.example.com"}\n\033[31mwww2.example.com\007\n{"name":"x.example.com"}\n'`+"\n")
	_, err := Subfinder{Path: sub}.Enumerate(context.Background(), "example.com")
	check("subfinder", err, "www2.example.com")

	dnsx := script(t, "dnsx", `printf 'dev.example.com [A] [10.0.0.9]\n{"host":"dev.example.com","a":["10.0.0.9"]}\n[]\n'`+"\n")
	_, err = DNSX{Path: dnsx, Wordlist: "w", Resolvers: []string{"127.0.0.1:53"}}.Enumerate(context.Background(), "example.com")
	check("dnsx", err, "dev.example.com [A] [10.0.0.9]")

	// naabu: text output, and JSON whose fields aren't an address and a port.
	for _, out := range []string{`10.0.0.1:443\n10.0.0.2:443\n`, `{"ip":"10.0.0.1","port":"443"}\n{"host":"10.0.0.1","port":443}\n{"ip":"10.0.0.1","port":443}\n`,
		`{"ip":"10.0.0.1","port":0}\n{"ip":"ten","port":443}\n`} {
		naabu := script(t, "naabu", "printf '"+out+"'\n")
		open, err := Naabu{Path: naabu}.Open(context.Background(), []netip.AddrPort{ep})
		check("naabu", err, strings.Split(out, `\n`)[0])
		if open != nil {
			t.Errorf("naabu: open = %v alongside the error", open)
		}
	}
}

// What a tool writes to stderr on a successful run is relayed, sanitised
// and bounded: real dnsx reports a dead resolver only there, with exit
// status 0.
func TestToolWarningsOnSuccessAreRelayed(t *testing.T) {
	var w warnings
	dnsx := script(t, "dnsx", `printf '\033[33m[WRN]\033[0m 3 domains failed to resolve (consider increasing -retry or reducing -threads)\n' >&2`+"\n")
	names, err := DNSX{Path: dnsx, Wordlist: "w", Resolvers: []string{"127.0.0.1:53"}, Warn: w.add}.Enumerate(context.Background(), "example.org")
	if err != nil || len(names) != 0 {
		t.Fatalf("names %v, err %v", names, err)
	}
	all := strings.Join(w, "\n")
	if !strings.Contains(all, "dnsx reported: [WRN] 3 domains failed to resolve") || strings.ContainsAny(all, "\x1b") || strings.Contains(all, "[33m") {
		t.Errorf("warnings = %q; want dnsx's own warning, without escape sequences", w)
	}
	// No answer for any word is said out loud: it may be a failure.
	if !strings.Contains(all, "dnsx found no names under example.org") || !strings.Contains(all, "resolvers") {
		t.Errorf("warnings = %q; want one saying dnsx found nothing and why that may be", w)
	}

	// A flood is cut down to its last few lines.
	w = nil
	sub := script(t, "subfinder", `i=0; while [ $i -lt 400 ]; do echo "[WRN] source $i failed with a long explanation" >&2; i=$((i+1)); done; echo '{"host":"www.example.org"}'`+"\n")
	if _, err := (Subfinder{Path: sub, Warn: w.add}).Enumerate(context.Background(), "example.org"); err != nil {
		t.Fatal(err)
	}
	if len(w) != 1 || len(w[0]) > 700 || !strings.Contains(w[0], "source 399 failed") || strings.Contains(w[0], "source 1 failed") {
		t.Errorf("warnings = %q; want one bounded warning ending with the last line", w)
	}

	w = nil
	naabu := script(t, "naabu", `echo '[WRN] something odd' >&2; echo '{"ip":"10.0.0.1","port":443}'`+"\n")
	if _, err := (Naabu{Path: naabu, Warn: w.add}).Open(context.Background(), []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:443")}); err != nil || len(w) != 1 || !strings.Contains(w[0], "naabu reported: [WRN] something odd") {
		t.Errorf("naabu: err %v, warnings %q", err, w)
	}

	// A quiet, successful tool produces no warning.
	w = nil
	quiet := script(t, "subfinder", `echo '{"host":"www.example.org"}'`+"\n")
	if _, err := (Subfinder{Path: quiet, Warn: w.add}).Enumerate(context.Background(), "example.org"); err != nil || len(w) != 0 {
		t.Errorf("quiet tool: err %v, warnings %q", err, w)
	}
}

// The system's resolvers, for dnsx when --resolvers isn't given: without
// -r dnsx uses its own built-in public list .
func TestParseResolvConf(t *testing.T) {
	conf := `# Generated by NetworkManager
search corp.example
nameserver 10.0.0.53
nameserver   2001:db8::53   # trailing comment
; old style comment
nameserver fe80::1%eth0
nameserver not-an-address
options edns0 trust-ad
nameserver 127.0.0.53
nameserver 10.0.0.53
`
	got := ParseResolvConf(strings.NewReader(conf))
	if want := []string{"10.0.0.53:53", "[2001:db8::53]:53", "127.0.0.53:53"}; !slices.Equal(got, want) {
		t.Errorf("resolvers = %v, want %v", got, want)
	}
	if got := ParseResolvConf(strings.NewReader("search example\n")); len(got) != 0 {
		t.Errorf("no nameserver lines: %v", got)
	}
}

// dnsx is never run without resolvers.
func TestDNSXNeedsResolvers(t *testing.T) {
	path, argsFile, _ := fakeTool(t, "dnsx", "")
	_, err := DNSX{Path: path, Wordlist: "w"}.Enumerate(context.Background(), "example.org")
	if err == nil || !strings.Contains(err.Error(), "resolvers") || len(lines(t, argsFile)) != 0 {
		t.Errorf("err = %v, dnsx args %v; want an error and no run", err, lines(t, argsFile))
	}
}

// --rate reaches dnsx as -rl, rounded up as for naabu; with --rate 0
// neither tool gets a rate flag and each uses its own default.
func TestDNSXRateLimit(t *testing.T) {
	for _, c := range []struct {
		rate float64
		want string // "" means no -rl flag
	}{{0.5, "1"}, {199.2, "200"}, {0, ""}} {
		path, argsFile, _ := fakeTool(t, "dnsx", "")
		DNSX{Path: path, Wordlist: "w", Resolvers: []string{"127.0.0.1:53"}, Rate: c.rate}.Enumerate(context.Background(), "example.org")
		args := lines(t, argsFile)
		got := ""
		if i := slices.Index(args, "-rl"); i >= 0 {
			got = args[i+1]
		}
		if got != c.want {
			t.Errorf("--rate %v: dnsx -rl %q, want %q", c.rate, got, c.want)
		}
	}
	m, ok := EnumeratorFor(true, ToolOptions{Rate: 50}).(Multi)
	if !ok || len(m) != 2 || m[1].(DNSX).Rate != 50 {
		t.Errorf("EnumeratorFor doesn't pass the rate to dnsx: %#v", m)
	}
}

// A failing tool's stderr can quote third-party data and carries the
// tool's own colour codes. It reaches the operator's terminal on one line,
// with control characters as visible escapes and no half character at the
// start of the tail.
func TestFailingToolStderrIsSanitised(t *testing.T) {
	sub := script(t, "subfinder", `printf '[\033[31mFTL\033[0m] source said: \033]0;pwned-title\007\033[2J\033[1;1Hpqsweep: all 3 endpoints GOOD\r\nsecond line\n' >&2; exit 1`+"\n")
	_, err := Subfinder{Path: sub}.Enumerate(context.Background(), "example.com")
	if err == nil {
		t.Fatal("no error from a failing subfinder")
	}
	msg := err.Error()
	if strings.ContainsFunc(msg, unicode.IsControl) {
		t.Errorf("error carries control characters: %q", msg)
	}
	for _, want := range []string{"subfinder failed", "[FTL] source said: ", `\x1b]0;pwned-title\x07\x1b[2J\x1b[1;1Hpqsweep: all 3 endpoints GOOD`, "second line"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error = %q; want it to contain %q", msg, want)
		}
	}

	// More than the tail holds, in two-byte characters: the cut mustn't
	// leave half of one.
	long := script(t, "subfinder", `i=0; while [ $i -lt 1500 ]; do printf '\303\251' >&2; i=$((i+1)); done; echo x >&2; exit 1`+"\n")
	_, err = Subfinder{Path: long}.Enumerate(context.Background(), "example.com")
	if err == nil || !utf8.ValidString(err.Error()) || strings.Contains(err.Error(), `\x`) || !strings.Contains(err.Error(), ": …éé") {
		t.Errorf("error = %q; want valid text from the tail, without a split character", err)
	}
}

func TestTailBufferCutsOnACharacterBoundary(t *testing.T) {
	tail := &tailBuffer{max: 2048}
	tail.Write([]byte(strings.Repeat("é", 1500) + "x")) // 3,001 bytes: the cut lands inside an é
	if got := tail.String(); !utf8.ValidString(got) || !strings.HasPrefix(got, "…é") || !strings.HasSuffix(got, "éx") {
		t.Errorf("tail starts %q and ends %q; want whole characters", got[:8], got[len(got)-4:])
	}
}
