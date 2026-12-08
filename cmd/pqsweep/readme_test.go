package main

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/report"
	"github.com/spf13/pflag"
)

// TestReadmeListsEveryFlag keeps the README's Flags section in step with
// --help: every flag (and short form) must appear there.
func TestReadmeListsEveryFlag(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	section := regexp.MustCompile(`(?s)\n## Flags\n(.*?)\n## `).FindSubmatch(readme)
	if section == nil {
		t.Fatal("README.md has no \"## Flags\" section")
	}
	fs, _, err := parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	fs.VisitAll(func(fl *pflag.Flag) {
		if fl.Hidden {
			return
		}
		long := regexp.MustCompile("`--" + regexp.QuoteMeta(fl.Name) + "[` ]")
		if !long.Match(section[1]) {
			t.Errorf("README Flags section doesn't list --%s", fl.Name)
		}
		if fl.Shorthand != "" && !regexp.MustCompile("`-"+regexp.QuoteMeta(fl.Shorthand)+"`").Match(section[1]) {
			t.Errorf("README Flags section doesn't list -%s for --%s", fl.Shorthand, fl.Name)
		}
	})
}

// --fail-on is met only by what was found, never by what couldn't be
// assessed. The help and the README must say so plainly,
// because exit 0 from a CI gate is easily read as "nothing is red".
func TestHelpAndReadmeSayFailOnIgnoresUnassessedEndpoints(t *testing.T) {
	fs, _, err := parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	const want = "never met by an endpoint that couldn't be assessed"
	if usage := fs.Lookup("fail-on").Usage; !regexp.MustCompile(regexp.QuoteMeta(want)).MatchString(usage) {
		t.Errorf("--fail-on help doesn't say it is %q:\n%s", want, usage)
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, heading := range []string{"Flags", "Exit status"} {
		section := regexp.MustCompile(`(?s)\n## ` + heading + `\n(.*?)\n## `).FindSubmatch(readme)
		if section == nil || !regexp.MustCompile(`(?i)`+regexp.QuoteMeta(want)).Match(section[1]) {
			t.Errorf("README %q section doesn't say --fail-on is %q", heading, want)
		}
	}
}

func readmeSection(t *testing.T, heading string) string {
	t.Helper()
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	section := regexp.MustCompile(`(?s)\n## ` + regexp.QuoteMeta(heading) + `\n(.*?)(\n## |\z)`).FindSubmatch(readme)
	if section == nil {
		t.Fatalf("README.md has no %q section", heading)
	}
	return string(section[1])
}

// The README says plainly what a verdict covers and how far it has been
// validated.
func TestReadmeSaysWhatAResultDoesAndDoesNotTellYou(t *testing.T) {
	section := readmeSection(t, "What a result does and doesn't tell you")
	flat := regexp.MustCompile(`\s+`).ReplaceAllString(section, " ")
	for what, want := range map[string]string{
		"key exchange only":             `(?i)key exchange only`,
		"the one certificate check":     `(?i)certificates are checked only for ECDSA P-256`,
		"signatures not assessed":       `signatures, data at rest and other protocols are not assessed`,
		"data at rest":                  `data at rest`,
		"whatever terminates TLS":       `terminates TLS`,
		"CDN edge":                      `CDN edge`,
		"load balancer":                 `load balancer`,
		"TLS-inspecting proxy":          `TLS-inspecting proxy`,
		"may differ from the origin":    `origin`,
		"inconclusive":                  "`inconclusive`",
		"NOT_ASSESSED":                  "`NOT_ASSESSED`",
		"not established":               `not established`,
		"the validation figure":         `on only 2 endpoints`,
		"what the fixtures are":         `Go's .*TLS.* and .*zcrypto`,
		"other stacks are less checked": `less well validated`,
		"the DHE-only limitation":       `DHE`,
	} {
		if !regexp.MustCompile(want).MatchString(flat) {
			t.Errorf("the section doesn't cover %s (want a match for %s)", what, want)
		}
	}
}

// One name for one thing: the README ties "verdict" to the
// tier field and column and the table's RESULT column, and explains the
// CSV's columns.
func TestReadmeTiesVerdictTierAndResultTogether(t *testing.T) {
	verdicts := readmeSection(t, "Verdicts")
	for _, want := range []string{"`tier`", "RESULT", "`assessment.tier`", "`tier_rank`"} {
		if !strings.Contains(verdicts, want) {
			t.Errorf("README Verdicts section doesn't mention %s", want)
		}
	}
	output := readmeSection(t, "Output")
	for _, column := range []string{"tier_rank", "tier", "reason", "error", "classification", "default_group", "classical_accepted",
		"large_clienthello_intolerance", "mtls_required", "legacy_tls", "status", "scope", "source", "cname_chain", "scanned_at",
		"resolver", "covers_name", "p256_ca", "server_key_p256", "sni"} {
		if !regexp.MustCompile("\\| `" + column + "`").MatchString(output) {
			t.Errorf("README's CSV column legend has no row for %s", column)
		}
	}
}

// The supported platforms are stated where people install:
// the release has no Windows build, and the source doesn't compile there.
func TestReadmeInstallNamesTheSupportedPlatforms(t *testing.T) {
	install := readmeSection(t, "Install")
	for _, want := range []string{"macOS", "Linux", "amd64", "arm64", "Windows isn't supported", "WSL"} {
		if !strings.Contains(install, want) {
			t.Errorf("README Install section doesn't mention %q", want)
		}
	}
	release, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^\s*goos: \[darwin, linux\]$`).Match(release) {
		t.Error(".goreleaser.yaml no longer builds for exactly darwin and linux: update the README's Install section with it")
	}
}

// The README's list of CSV columns is the header the CSV writer writes, in
// order: readers that go by position depend on it.
func TestReadmeCSVColumnsMatchTheWriter(t *testing.T) {
	output := readmeSection(t, "Output")
	list := regexp.MustCompile("(?s)The columns, in order:\n\n```text\n(.*?)```").FindStringSubmatch(output)
	if list == nil {
		t.Fatal("README Output section has no list of the CSV columns")
	}
	got := regexp.MustCompile(`[^\s,]+`).FindAllString(list[1], -1)
	var b strings.Builder
	if err := report.NewCSV(&b, report.CSVOptions{}).Flush(report.Finish{}); err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimSpace(strings.TrimPrefix(b.String(), "\xef\xbb\xbf")), ",")
	if !slices.Equal(got, want) {
		t.Errorf("README's CSV columns don't match the writer's header:\n got  %v\n want %v", got, want)
	}
}

// Which exit status wins when several apply, and that a run stopped before
// its plan is complete leaves earlier output files alone, are stated in
// both the README and --help.
func TestReadmeAndHelpStateExitStatusPrecedence(t *testing.T) {
	exit := regexp.MustCompile(`\s+`).ReplaceAllString(readmeSection(t, "Exit status"), " ")
	for _, want := range []string{`3 takes precedence over 2, and 2 over 4`, "leaves existing `--jsonl` and `--csv` files as they were"} {
		if !strings.Contains(exit, want) {
			t.Errorf("README Exit status section doesn't say %q", want)
		}
	}
	help := regexp.MustCompile(`\s+`).ReplaceAllString(helpExamples, " ")
	for _, want := range []string{"3 takes precedence over 2, and 2 over 4", "leaves existing output files as they were"} {
		if !strings.Contains(help, want) {
			t.Errorf("--help's exit status doesn't say %q:\n%s", want, helpExamples)
		}
	}
}

// A release binary prints its version as a 'go install ...@v0.2.0' build
// does, with the tag's leading v: goreleaser's .Version drops it, .Tag
// keeps it.
func TestReleaseVersionIsTheTag(t *testing.T) {
	release, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// A tagged release prints its tag, as a go install build does; a
	// snapshot keeps goreleaser's snapshot version, so it isn't mistaken
	// for the last tag.
	want := "-X main.version={{ if .IsSnapshot }}{{ .Version }}{{ else }}{{ .Tag }}{{ end }}"
	if !strings.Contains(string(release), want) {
		t.Errorf(".goreleaser.yaml doesn't set main.version with %q", want)
	}
}

// jsonFieldPaths lists the JSON keys a value of type t is written with, as
// dotted paths, in struct order. It follows nested structs and pointers to
// them; a map's keys are data, not schema, so a map is one field.
func jsonFieldPaths(t reflect.Type, prefix string) []string {
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" || name == "" {
			continue
		}
		out = append(out, prefix+name)
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct && ft != reflect.TypeFor[time.Time]() {
			out = append(out, jsonFieldPaths(ft, prefix+name+".")...)
		}
	}
	return out
}

// The README is the reference for the JSON Lines record. Its field table
// must list exactly the fields the model writes, in the order they are
// written, so it can't drift from the struct tags in internal/model.
func TestReadmeJSONLinesFieldTableMatchesTheModel(t *testing.T) {
	output := readmeSection(t, "Output")
	_, jsonl, ok := strings.Cut(output, "\n### JSON Lines\n")
	if !ok {
		t.Fatal("README Output section has no \"### JSON Lines\" subsection")
	}
	var got []string
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z0-9_.]+)` \\|").FindAllStringSubmatch(jsonl, -1) {
		got = append(got, m[1])
	}
	// MarshalJSON adds "schema" ahead of the struct's own fields.
	want := append([]string{"schema"}, jsonFieldPaths(reflect.TypeFor[model.Result](), "")...)
	if !slices.Equal(got, want) {
		t.Errorf("README's JSON Lines field table doesn't match internal/model:\n got  %v\n want %v", got, want)
	}
	if !strings.Contains(jsonl, "`"+model.SchemaVersion+"`") {
		t.Errorf("README's JSON Lines section doesn't name the schema %s", model.SchemaVersion)
	}
}

// The README says what the ECDSA P-256 CA check does and doesn't
// establish, and how, and the help and README list --fail-on p256-ca.
func TestReadmeExplainsTheP256Check(t *testing.T) {
	for heading, wants := range map[string][]string{
		"What a result does and doesn't tell you": {`ECDSA P-256`, `15 March 2027`, `inferred`, `builds its own path`, `(?i)not validated`, `never changes the verdict`,
			// What Chrome said, where, and as an intention, not a certainty;
			// and what a replacement needs.
			`\(https://blog\.google/security/keeping-https-connections-safe-in-chrome/\)`, `intends`, `3 December 2026`, `doesn't use an ECDSA P-256 key`},
		"How it works":      {`256 bits`, `\br\b and \bs\b`, `served chain`},
		"Known limitations": {`P-256`, `one handshake`, `enterprise`},
		"Flags":             {"`p256-ca`"},
		"Exit status":       {"`p256-ca`"},
		"Output":            {"`assessment.reason`", `ECDSA P-256`, `assessment\.p256_ca`},
	} {
		section := regexp.MustCompile(`\s+`).ReplaceAllString(readmeSection(t, heading), " ")
		for _, want := range wants {
			if !regexp.MustCompile(want).MatchString(section) {
				t.Errorf("README %q section has no match for %s", heading, want)
			}
		}
	}
	fs, _, err := parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if usage := fs.Lookup("fail-on").Usage; !strings.Contains(usage, "p256-ca") {
		t.Errorf("--fail-on help doesn't list p256-ca:\n%s", usage)
	}
}

// The README says what the --openssl cross-check does and doesn't
// establish, which openssl it runs, and how; the help says the same.
func TestReadmeExplainsTheOpenSSLCrossCheck(t *testing.T) {
	for heading, wants := range map[string][]string{
		"What a result does and doesn't tell you": {"`--openssl`", `what was served`, `(?i)doesn't .*root store`, `path Chrome would build`, `inferred`, `never changes the verdict`},
		"Install":                      {"`/opt/homebrew/bin/openssl`", "`/usr/local/bin/openssl`", "`/usr/bin/openssl`", `LibreSSL`, "`PATH`", `-q`},
		"How it works":                 {"`-showcerts`", "`-host`", "`-port`", "`-servername`", `LibreSSL`, `certKeys|same code`, `/dev/null|empty standard input`, `client certificate`, `no grace period`, `underscores`, `different CA certificates`},
		"Known limitations":            {"`--openssl`", `different server certificate`, `LibreSSL`, `security level`, `PQ-only`, `Use -connect instead`},
		"Exit status":                  {`naabu or openssl that is running is stopped`},
		"Output":                       {"`openssl_chain`", "`openssl_result`", "`openssl_detail`", `agrees`, `disagrees`, `different_cert`, `failed`, `only with .--openssl.`},
		"Performance and large sweeps": {"`--openssl`"},
	} {
		section := regexp.MustCompile(`\s+`).ReplaceAllString(readmeSection(t, heading), " ")
		for _, want := range wants {
			if !regexp.MustCompile(want).MatchString(section) {
				t.Errorf("README %q section has no match for %s", heading, want)
			}
		}
	}
	fs, _, err := parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if usage := fs.Lookup("openssl").Usage; !strings.Contains(usage, "changes no verdict") || !strings.Contains(usage, "not the path Chrome would build") {
		t.Errorf("--openssl help doesn't say what it doesn't do:\n%s", usage)
	}
}

// The README says what the DNS-interception checks detect and, as
// plainly, what they don't: no flag never proves a DNS answer genuine.
func TestReadmeExplainsDNSInterception(t *testing.T) {
	for heading, wants := range map[string][]string{
		"What a result does and doesn't tell you": {"`intercepted`", `block page`, `doesn't prove the DNS answer was genuine`, `certificate covers that name`, `pqsweep establishes only the second`},
		"Scope and authorisation":                 {`first defence`, `skipped as out of scope`},
		"How it works":                            {`10 names`, `covers none of them`, `held back`, `made-up name`, `inside .--scope.`, `FortiGuard`, `Cisco Umbrella`, "`0.0.0.0`", `plain DNS.* rewrite`, `default or misconfigured certificate`},
		"Known limitations":                       {`isn't detected`, `TLS inspection`, `network path`, `certificate covers`, `default or misconfigured certificate`},
		"Flags":                                   {"`--verify-dns`", `Quad9`, "`intercepted`", `including names you typed`, `(?i)off by default`, `plain DNS.* rewrite`},
		"Exit status":                             {"`intercepted`"},
		"Output":                                  {"`covers_name`", "`resolver`", "`intercepted`", `held back`, "`dns.configured_answer`"},
	} {
		section := regexp.MustCompile(`\s+`).ReplaceAllString(readmeSection(t, heading), " ")
		for _, want := range wants {
			if !regexp.MustCompile(want).MatchString(section) {
				t.Errorf("README %q section has no match for %s", heading, want)
			}
		}
	}
	fs, _, err := parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	usage := fs.Lookup("verify-dns").Usage
	for _, want := range []string{"off by default", "including names you typed", "doesn't filter"} {
		if !strings.Contains(usage, want) {
			t.Errorf("--verify-dns help lacks %q:\n%s", want, usage)
		}
	}
	if !strings.Contains(fs.Lookup("fail-on").Usage, "intercepted") {
		t.Error("--fail-on help doesn't list intercepted")
	}
}
