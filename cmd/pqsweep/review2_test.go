package main

// More end-to-end regression tests. Loopback only.

import (
	"crypto/tls"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

func TestOutOfRangeLimitsAreUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"--rate", "-1", "127.0.0.1"},
		{"--per-host", "0", "127.0.0.1"},
		{"-c", "0", "127.0.0.1"},
		{"--parallel-probes", "0", "127.0.0.1"},
	} {
		if o := invoke(t, invocation{args: args}); o.code != 1 || !strings.Contains(o.stderr, args[0]) {
			t.Errorf("%v: exit %d, stderr %q; want a usage error naming %s", args, o.code, o.stderr, args[0])
		}
	}
}

func TestQuickIsMarkedAndUsesFewHandshakes(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	o := invoke(t, invocation{args: []string{"--quick", "--format", "table", "--colour", "never", addr}})
	if o.code != 0 || !strings.Contains(o.stdout, "Summary (quick: TLS 1.0/1.1 and unneeded groups not checked): 1 GOOD") {
		t.Errorf("exit %d\n%s", o.code, o.stdout)
	}
	o = invoke(t, invocation{args: []string{"--quick", addr}})
	var r model.Result
	if err := json.Unmarshal([]byte(strings.TrimSpace(o.stdout)), &r); err != nil || r.Probes != 2 {
		t.Errorf("quick JSON probes = %d (%v), want 2", r.Probes, err)
	}
}

// --quick --fail-on legacy still checks TLS 1.0/1.1, so the gate works.
func TestQuickWithFailOnLegacyStillChecksLegacy(t *testing.T) {
	legacy := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: allSuitesForTest()})
	o := invoke(t, invocation{args: []string{"--quick", "--fail-on", "legacy", "--format", "table", "--colour", "never", legacy}})
	if o.code != 2 || !strings.Contains(o.stdout, "TLS 1.0/1.1 enabled") || !strings.Contains(o.stdout, "quick: unneeded groups not checked") {
		t.Errorf("exit %d (want 2)\n%s", o.code, o.stdout)
	}
}

func allSuitesForTest() []uint16 {
	var ids []uint16
	for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, cs.ID)
	}
	return ids
}

func TestParallelProbesFlag(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	o := invoke(t, invocation{args: []string{"--parallel-probes", "4", "--per-host", "4", addr}})
	var r model.Result
	if err := json.Unmarshal([]byte(strings.TrimSpace(o.stdout)), &r); err != nil || r.Assessment.Tier != model.TierGood {
		t.Errorf("exit %d, result %+v (%v)", o.code, r.Assessment, err)
	}
}

// When nothing could be assessed and some rows are hidden, the exit-4
// message says how to see them.
func TestNothingAssessedWithHiddenRowsSaysHowToSeeThem(t *testing.T) {
	dns := fakedns.Start(t, fakedns.Zone{"example.test": {A: []string{"127.0.0.1"}}})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	fakeSubfinderOnPath(t, "gone.example.test")
	o := invoke(t, invocation{args: []string{"--format", "table", "--resolvers", resolvers, "--scope", scopeFile,
		"-p", strings.Split(closedLoopbackPort(t), ":")[1], "domain:example.test"}})
	if o.code != 4 || !strings.Contains(o.stderr, "--show-unassessed") {
		t.Errorf("exit %d, stderr %q", o.code, o.stderr)
	}
}

func TestLargeSweepTipMentionsQuick(t *testing.T) {
	// Interrupted once the tip is given: nothing is dispatched.
	o := invoke(t, invocation{cancelOn: "tip:", args: []string{"--max-hosts", "100000", "127.0.0.0/19"}})
	if !strings.Contains(o.stderr, "--quick") {
		t.Errorf("stderr %q", o.stderr)
	}
}

// On a terminal the table fits the terminal's width; piped, it is whole.
func TestTableFitsATerminalAndIsWholeWhenPiped(t *testing.T) {
	addr := tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	const reason = "Max TLS 1.2, so PQ is impossible — upgrade to a TLS 1.3 stack with PQ support"
	o := invoke(t, invocation{args: []string{addr}, stdoutTTY: true, stdoutWidth: 60, env: map[string]string{"NO_COLOR": "1"}})
	if o.code != exitOK || strings.Contains(o.stdout, reason) || !regexp.MustCompile(`UPGRADE      Max TLS 1\.2, so PQ [a-z ]*…\n`).MatchString(o.stdout) {
		t.Errorf("60-column terminal: exit %d\n%s", o.code, o.stdout)
	}
	for _, l := range strings.Split(o.stdout, "\n") {
		if n := len([]rune(l)); n > 59 {
			t.Errorf("60-column terminal: line is %d columns: %q", n, l)
		}
	}
	// The same table through a pipe, and on a terminal whose width isn't known.
	for name, inv := range map[string]invocation{
		"piped":         {args: []string{"--format", "table", addr}},
		"unknown width": {args: []string{addr}, stdoutTTY: true, env: map[string]string{"NO_COLOR": "1"}},
	} {
		if o := invoke(t, inv); !strings.Contains(o.stdout, reason+"\n") || strings.Contains(o.stdout, "cut to fit") {
			t.Errorf("%s: the table should be whole:\n%s", name, o.stdout)
		}
	}
}

// --help carries the one-line caveat and the assessment's own legend of
// the verdicts: what GOOD established and no more.
func TestHelpCarriesTheCaveatAndTheLegend(t *testing.T) {
	o := invoke(t, invocation{args: []string{"--help"}})
	help := strings.Join(strings.Fields(o.stdout), " ") // undo the wrapping
	if !strings.Contains(help, assess.Caveat) {
		t.Errorf("help lacks the caveat %q:\n%s", assess.Caveat, o.stdout)
	}
	for _, e := range assess.Legend() {
		if !strings.Contains(help, string(e.Tier)+" "+e.Meaning) {
			t.Errorf("help lacks the legend for %s (%q):\n%s", e.Tier, e.Meaning, o.stdout)
		}
	}
	for _, l := range strings.Split(o.stdout, "\n") {
		if len([]rune(l)) > 80 {
			t.Errorf("help line is over 80 columns: %q", l)
		}
	}
}

// --help covers what a first run needs without the README.
func TestHelpExplainsPrefixesToolsGroupsAndExitStatus(t *testing.T) {
	o := invoke(t, invocation{args: []string{"--help"}})
	help := o.stdout
	flat := strings.Join(strings.Fields(help), " ")
	for what, want := range map[string]string{
		"the domain: prefix":            "domain:",
		"the host: prefix":              "host:",
		"that a domain is enumerated":   "enumerated",
		"what enumeration needs":        "--scope or --include-out-of-scope",
		"subfinder's role":              "subfinder enumerating a domain target",
		"dnsx's role":                   "dnsx --active",
		"naabu's role":                  "naabu --prescan naabu",
		"where the tools must be":       "on PATH",
		"what needs no tool":            "need no external tool",
		"the verdict's other spellings": "RESULT column",
		"the tier field":                "tier in CSV and JSON Lines",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("help doesn't say %s (%q):\n%s", what, want, help)
		}
	}
	// Flags are grouped as in the README, each under its heading.
	at := func(s string) int {
		i := strings.Index(help, s)
		if i < 0 {
			t.Fatalf("help lacks %q", s)
		}
		return i
	}
	order := []string{"Targets and discovery:", "-f, --file", "--strict", "Speed and politeness:", "-c, --concurrency", "--prescan SCANNER",
		"Output:", "--format", "--version", "Verdicts", "Examples:", "Exit status:"}
	for i := 1; i < len(order); i++ {
		if at(order[i-1]) >= at(order[i]) {
			t.Errorf("help has %q before %q", order[i], order[i-1])
		}
	}
	// Exit statuses, one a line, in numeric order.
	_, exit, _ := strings.Cut(help, "Exit status:\n")
	var codes []string
	for _, l := range strings.Split(exit, "\n") {
		if f := strings.Fields(l); len(f) > 0 && strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") {
			codes = append(codes, f[0])
		}
	}
	if got := strings.Join(codes, " "); got != "0 1 2 3 4 130" {
		t.Errorf("exit statuses listed as %q, want 0 1 2 3 4 130:\n%s", got, exit)
	}
}

// The README's flag tables are grouped under the same headings as --help.
func TestReadmeGroupsFlagsAsHelpDoes(t *testing.T) {
	o := invoke(t, invocation{args: []string{"--help"}})
	section := readmeSection(t, "Flags")
	heading := ""
	groups := 0
	for _, l := range strings.Split(o.stdout, "\n") {
		if m := regexp.MustCompile(`^([A-Z][a-z ]+):$`).FindStringSubmatch(l); m != nil {
			heading = m[1]
			continue
		}
		m := regexp.MustCompile(`^\s+(?:-\w, )?(--[a-z0-9-]+)`).FindStringSubmatch(l)
		if m == nil || heading == "" || heading == "Verdicts" || heading == "Examples" || heading == "Exit status" {
			continue
		}
		groups++
		_, under, found := strings.Cut(section, "**"+heading+"**")
		if !found {
			t.Fatalf("README Flags section has no **%s** group", heading)
		}
		under, _, _ = strings.Cut(under, "\n**")
		if !regexp.MustCompile("`" + m[1] + "[` ]").MatchString(under) {
			t.Errorf("README lists %s outside the %q group, where --help has it", m[1], heading)
		}
	}
	if groups < 30 {
		t.Errorf("only %d grouped flags found in --help", groups)
	}
}

// Messages are in plain words: no Go function names, no "debug:" label, and
// singular where there is one of something.
func TestMessagesDontLeakInternals(t *testing.T) {
	o := invoke(t, invocation{args: []string{"--strict", "10.0.0.0/33"}})
	if o.code != 1 || strings.Contains(o.stderr, "netip") || strings.Contains(o.stderr, "ParsePrefix") ||
		!strings.Contains(o.stderr, `target "10.0.0.0/33": not a valid CIDR`) ||
		!strings.Contains(o.stderr, "1 invalid target and --strict is set") {
		t.Errorf("exit %d, stderr %q", o.code, o.stderr)
	}
	good := tlsServer(t, &tls.Config{})
	o = invoke(t, invocation{args: []string{good, "10.0.0.0/33"}})
	if !strings.Contains(o.stderr, "1 invalid target skipped") {
		t.Errorf("stderr %q", o.stderr)
	}
	closed := closedLoopbackPort(t)
	o = invoke(t, invocation{args: []string{"-v", closed}})
	if strings.Contains(o.stderr, "debug") || !strings.Contains(o.stderr, "pqsweep: planned 1 endpoint (0 from names)\n") ||
		!strings.Contains(o.stderr, "pqsweep: "+closed+": ") {
		t.Errorf("-v stderr %q", o.stderr)
	}
}

// "pqsweep help" is what people type when they don't know --help. Should this
// ever regress, the resolver given here keeps the lookup of "help" on
// loopback.
func TestHelpAsTheOnlyArgumentPrintsTheHelp(t *testing.T) {
	dns := fakedns.Start(t, fakedns.Zone{})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	want := invoke(t, invocation{args: []string{"--help"}})
	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "help"}})
	if o.code != 0 || o.stdout != want.stdout || o.stderr != "" {
		t.Errorf("exit %d, stderr %q, stdout:\n%s", o.code, o.stderr, o.stdout)
	}
}

// -q and -v ask for opposite things.
func TestQuietWithVerboseIsAUsageError(t *testing.T) {
	o := invoke(t, invocation{args: []string{"-q", "-v", "127.0.0.1"}})
	if o.code != 1 || !strings.Contains(o.stderr, "--quiet and --verbose can't be used together") || o.stdout != "" {
		t.Errorf("exit %d, stderr %q, stdout %q", o.code, o.stderr, o.stdout)
	}
}

// With --force, an address range as wide as IPv6 plus a name doesn't wrap
// the endpoint count round to a small number.
func TestEndpointTotalsSaturate(t *testing.T) {
	dns := fakedns.Start(t, fakedns.Zone{"www.example.test": {A: []string{"127.0.0.1"}}})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	// Interrupted once the plan is logged: nothing is dispatched.
	o := invoke(t, invocation{cancelOn: "planned ", args: []string{"-v", "--force", "--resolvers", resolvers, "::/0", "www.example.test"}})
	if !strings.Contains(o.stderr, "planned 18446744073709551615 endpoints (1 from names)") {
		t.Errorf("stderr %q", o.stderr)
	}
}
