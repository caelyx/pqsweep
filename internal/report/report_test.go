// The golden files in testdata (table*.golden, report.csv.golden) are the
// writers' output for records assessed by internal/assess, so they show
// only verdicts and reasons the tool really produces.
//
// After an intended change to a layout or to the assessment's wording,
// regenerate them and review the diff:
//
//	go test ./internal/report -update
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

func ptr[T any](v T) *T { return &v }

var aedt = time.FixedZone("AEDT", 11*60*60)

// res builds a Result with the fields the writers read.
func res(fqdn, ip string, port int, tier model.Tier, reason string) model.Result {
	ranks := map[model.Tier]int{model.TierGood: 1, model.TierReconfigure: 2, model.TierUpgrade: 3, model.TierNotAssessed: 9}
	r := model.Result{IP: ip, Port: port, Status: model.StatusOK,
		Assessment: model.Assessment{Tier: tier, TierRank: ranks[tier], Reason: reason}}
	if fqdn != "" {
		r.FQDN = ptr(fqdn)
	}
	if tier == model.TierNotAssessed {
		r.Status = model.StatusTimeout
	}
	return r
}

// unassessed is a record that couldn't be assessed, with the verdict
// internal/assess gives it: the writers are tested on reasons and causes
// the tool really produces.
func unassessed(fqdn, ip string, port int, status model.Status, cause model.CauseKind) model.Result {
	r := model.Result{IP: ip, Port: port, Status: status, Cause: model.Cause{Kind: cause}}
	if fqdn != "" {
		r.FQDN = ptr(fqdn)
	}
	r.Assessment = assess.Assess(r)
	return r
}

// seen is what a probe sequence observed at an endpoint that answered. PQ
// groups not listed in pq were refused.
type seen struct {
	defaultGroup string   // what the browser-like handshake negotiated
	pq           []string // PQ groups supported
	maxVersion   string   // "1.3" or "1.2"
	legacy       bool     // TLS 1.0 and 1.1 accepted too
	keys         model.CertKeys
}

// observed is an endpoint that answered as o says, with the verdict
// internal/assess gives it.
func observed(fqdn, ip string, port int, o seen) model.Result {
	r := probe.Blank(model.Endpoint{IP: netip.MustParseAddr(ip), Port: uint16(port)}, time.Time{})
	if fqdn != "" {
		r.FQDN, r.SNI = ptr(fqdn), ptr(fqdn)
	}
	r.Status = model.StatusOK
	old := model.No
	if o.legacy {
		old = model.Yes
	}
	r.TLS.MaxVersion = ptr(o.maxVersion)
	r.TLS.Versions = map[string]model.TriState{"1.3": model.No, "1.2": model.Yes, "1.1": old, "1.0": old, "ssl3": model.NotTested}
	if o.maxVersion == "1.3" {
		r.TLS.Versions["1.3"] = model.Yes
	}
	for _, g := range probe.PQGroups() {
		r.PQ.Groups[g.Name] = model.No
		if slices.Contains(o.pq, g.Name) {
			r.PQ.Groups[g.Name] = model.Yes
		}
	}
	if o.defaultGroup != "" {
		r.PQ.DefaultGroup = ptr(o.defaultGroup)
	}
	r.PQ.ClassicalAccepted = model.Yes
	r.Flags = model.Flags{LargeClientHelloIntolerance: model.No, MTLSRequired: model.No, LegacyTLS: old}
	r.Cert = &model.Cert{SHA256: "aa"} // the keys are read from it
	r.CertKeys = o.keys
	r.Assessment = assess.Assess(r)
	return r
}

// tableResults matches testdata/table*.golden, given out of order.
func tableResults() []model.Result {
	return []model.Result{
		unassessed("old.example.com", "203.0.113.30", 443, model.StatusTimeout, model.CauseConnectTimeout),
		observed("", "203.0.113.25", 443, seen{defaultGroup: "X25519", maxVersion: "1.3"}),
		observed("", "2001:db8::5", 8443, seen{pq: []string{"MLKEM1024"}, maxVersion: "1.3"}),
		observed("www.example.com", "203.0.113.10", 443, seen{defaultGroup: "X25519MLKEM768", pq: []string{"X25519MLKEM768"}, maxVersion: "1.3",
			keys: model.CertKeys{CA: model.CAKeyIssuing, LeafP256: true}}),
		observed("", "203.0.113.9", 443, seen{defaultGroup: "X25519", maxVersion: "1.3"}),
		observed("legacy.example.com", "203.0.113.12", 443, seen{maxVersion: "1.2", legacy: true}),
		observed("api.example.com", "203.0.113.11", 8443, seen{defaultGroup: "X25519", pq: []string{"SecP256r1MLKEM768"}, maxVersion: "1.3"}),
	}
}

var update = flag.Bool("update", false, "rewrite the golden files in testdata from the current output")

// checkGolden compares got with testdata/name, or rewrites the file when
// the tests are run with -update.
func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s mismatch (if the change is intended: go test ./internal/report -update)\n--- got ---\n%q\n--- want ---\n%q", name, got, want)
	}
}

func writeAll(t *testing.T, w Writer, rs []model.Result, elapsed time.Duration) {
	t.Helper()
	for _, r := range rs {
		if err := w.Write(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(Finish{Elapsed: elapsed}); err != nil {
		t.Fatal(err)
	}
}

func TestTableMatchesGolden(t *testing.T) {
	for _, c := range []struct {
		file   string
		colour bool
	}{{"table.golden", false}, {"table_colour.golden", true}} {
		var buf bytes.Buffer
		writeAll(t, NewTable(&buf, TableOptions{Colour: c.colour}), tableResults(), 41*time.Second)
		checkGolden(t, c.file, buf.String())
	}
}

func TestTableWorstOrderKeepsNotAssessedLast(t *testing.T) {
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, TableOptions{Order: OrderWorst}), tableResults(), time.Second)
	var tiers []string
	for _, line := range strings.Split(buf.String(), "\n")[1:8] {
		tiers = append(tiers, strings.Fields(line)[1])
	}
	want := []string{"UPGRADE", "UPGRADE", "UPGRADE", "RECONFIGURE", "RECONFIGURE", "GOOD", "NOT_ASSESSED"}
	if !slices.Equal(tiers, want) {
		t.Errorf("worst order tiers = %v, want %v", tiers, want)
	}
}

func TestTableOfNothingStillSummarises(t *testing.T) {
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, TableOptions{}), nil, 2*time.Minute+5*time.Second)
	want := "HOST  RESULT\n\nSummary: 0 GOOD · 0 RECONFIGURE · 0 UPGRADE · 0 NOT_ASSESSED   (0 endpoints, 2 min 5 s)\n" + assess.Caveat + "\n"
	if buf.String() != want {
		t.Errorf("got %q, want %q", buf.String(), want)
	}
}

func TestHostCell(t *testing.T) {
	long := "a-very-long-host-name-that-goes-on-and-on.internal.department.example.com" // 73 chars
	cases := []struct {
		r      model.Result
		allIPs bool
		want   string
	}{
		{res("www.example.com", "203.0.113.10", 443, model.TierGood, ""), false, "www.example.com"},
		{res("www.example.com", "203.0.113.10", 8443, model.TierGood, ""), false, "www.example.com:8443"},
		{res("www.example.com", "203.0.113.10", 443, model.TierGood, ""), true, "www.example.com (203.0.113.10)"},
		{res("www.example.com", "2001:db8::1", 8443, model.TierGood, ""), true, "www.example.com:8443 (2001:db8::1)"},
		{res("", "203.0.113.10", 443, model.TierGood, ""), true, "203.0.113.10"},
		{res("", "2001:db8::1", 8443, model.TierGood, ""), false, "[2001:db8::1]:8443"},
		{res(long, "203.0.113.10", 443, model.TierGood, ""), false, "a-very-long-host-name-that-goe…ternal.department.example.com"},
		{res(long, "203.0.113.10", 8443, model.TierGood, ""), false, "a-very-long-host-name-that-goe…ternal.department.example.com:8443"},
	}
	for _, c := range cases {
		got := HostCell(c.r, c.allIPs)
		if got != c.want {
			t.Errorf("HostCell(%v, %v) = %q, want %q", str(c.r.FQDN), c.allIPs, got, c.want)
		}
	}
	if n := len([]rune(HostCell(cases[6].r, false))); n != 60 {
		t.Errorf("truncated name is %d characters, want 60", n)
	}
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestCSVSafe(t *testing.T) {
	cases := map[string]string{
		"www.example.com":   "www.example.com",
		"=HYPERLINK(\"x\")": "'=HYPERLINK(\"x\")",
		"+61 2 9999 0000":   "'+61 2 9999 0000",
		"-x.example.net":    "'-x.example.net",
		"@SUM(A1)":          "'@SUM(A1)",
		"\tTAB":             "'\tTAB",
		"\rCR":              "'\rCR",
		"":                  "",
		"a=b":               "a=b",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

// csvResults matches testdata/report.csv.golden.
func csvResults() []model.Result {
	good := observed("www.example.com", "203.0.113.10", 443, seen{defaultGroup: "X25519MLKEM768", pq: []string{"X25519MLKEM768"}, maxVersion: "1.3",
		keys: model.CertKeys{CA: model.CAKeyRootInferred}})
	good.Scope, good.Source = model.ScopeIn, "subfinder"
	good.CNAMEChain = []string{"a.cdn.example.net", "b.cdn.example.net"}
	good.ScannedAt = time.Date(2026, 12, 4, 9, 12, 0, 0, aedt)

	red := observed("", "203.0.113.25", 443, seen{defaultGroup: "X25519", maxVersion: "1.3"})
	red.Scope, red.Source = model.ScopeIn, "input"
	red.CNAMEChain = []string{"-x.example.net"} // third-party data: escaped
	red.ScannedAt = time.Date(2026, 12, 4, 9, 12, 1, 0, aedt)

	grey := unassessed("old.example.com", "203.0.113.30", 443, model.StatusTimeout, model.CauseConnectTimeout)
	grey.Scope, grey.Source = model.ScopeAsserted, "input"
	grey.ScannedAt = time.Date(2026, 12, 4, 9, 12, 2, 0, aedt)

	return []model.Result{grey, red, good}
}

func TestCSVMatchesGolden(t *testing.T) {
	var buf bytes.Buffer
	writeAll(t, NewCSV(&buf, CSVOptions{Order: OrderBest}), csvResults(), time.Second)
	checkGolden(t, "report.csv.golden", buf.String())
}

// v010CSVHeader is v0.1.0's CSV header. Readers that use column positions
// rely on each of its columns keeping its place: new columns go after
// scanned_at.
var v010CSVHeader = []string{"tier_rank", "tier", "host", "port", "ip", "reason", "error", "sni", "classification", "default_group",
	"max_version", "legacy_tls", "tls13", "tls12", "tls11", "tls10",
	"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024",
	"classical_accepted", "large_clienthello_intolerance", "mtls_required", "status", "scope", "source", "cname_chain", "scanned_at"}

func TestCSVKeepsV010ColumnPositions(t *testing.T) {
	var plain []string
	for _, openssl := range []bool{false, true} {
		var buf bytes.Buffer
		writeAll(t, NewCSV(&buf, CSVOptions{OpenSSL: openssl}), nil, time.Second)
		line, _, _ := strings.Cut(strings.TrimPrefix(buf.String(), "\xef\xbb\xbf"), "\r\n")
		header := strings.Split(line, ",")
		if len(header) < len(v010CSVHeader) || !slices.Equal(header[:len(v010CSVHeader)], v010CSVHeader) {
			t.Errorf("OpenSSL %v: header %q doesn't begin with v0.1.0's %q", openssl, header, v010CSVHeader)
		}
		if !openssl {
			plain = header
		} else if !slices.Equal(header[:len(plain)], plain) {
			t.Errorf("the --openssl header %q doesn't begin with the default one %q", header, plain)
		}
	}
}

// The CSV's p256_ca and server_key_p256 columns are the assessment's
// fields: empty for an endpoint that wasn't assessed.
func TestCSVHasTheP256Findings(t *testing.T) {
	var buf bytes.Buffer
	writeAll(t, NewCSV(&buf, CSVOptions{Order: OrderBest}), csvResults(), time.Second)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(buf.String(), "\xef\xbb\xbf"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[name] = i
	}
	want := map[string][2]string{ // by tier: p256_ca, server_key_p256
		"GOOD":         {"root_inferred", "no"},
		"UPGRADE":      {"none", "no"},
		"NOT_ASSESSED": {"", ""},
	}
	for _, row := range rows[1:] {
		got := [2]string{row[col["p256_ca"]], row[col["server_key_p256"]]}
		if got != want[row[col["tier"]]] {
			t.Errorf("%s: p256_ca, server_key_p256 = %q, want %q", row[col["tier"]], got, want[row[col["tier"]]])
		}
	}
	if len(rows[0]) < 2 || !slices.Equal(rows[0][len(rows[0])-2:], []string{"p256_ca", "server_key_p256"}) {
		t.Errorf("header %q doesn't end with p256_ca, server_key_p256", rows[0])
	}
}

func TestJSONLStreamsOneRecordPerLine(t *testing.T) {
	var buf bytes.Buffer
	w := NewJSONL(&buf)
	rs := tableResults()
	for i, r := range rs[:2] {
		if err := w.Write(r); err != nil {
			t.Fatal(err)
		}
		// Streamed: each record is written before the next arrives.
		if n := strings.Count(buf.String(), "\n"); n != i+1 {
			t.Fatalf("after %d writes, %d lines are out", i+1, n)
		}
	}
	if err := w.Flush(Finish{Elapsed: time.Second}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	for i, line := range lines {
		var got model.Result
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil || m["schema"] != model.SchemaVersion {
			t.Errorf("line %d isn't a schema record: %v", i, err)
		}
		json.Unmarshal([]byte(line), &got)
		if got.IP != rs[i].IP {
			t.Errorf("line %d ip = %q, want %q (input order kept)", i, got.IP, rs[i].IP)
		}
	}
}

func TestColourEnabled(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	cases := []struct {
		mode   string
		getenv func(string) string
		tty    bool
		want   bool
	}{
		{"auto", env(), true, true},
		{"auto", env(), false, false},
		{"auto", env("NO_COLOR", "1"), true, false},
		{"auto", env("NO_COLOR", ""), true, true}, // no-color.org: present and non-empty
		{"auto", env("TERM", "dumb"), true, false},
		{"never", env(), true, false},
		{"always", env("NO_COLOR", "1", "TERM", "dumb"), false, true},
	}
	for _, c := range cases {
		got, err := ColourEnabled(c.mode, c.getenv, c.tty)
		if err != nil || got != c.want {
			t.Errorf("ColourEnabled(%q, tty=%v) = %v, %v; want %v", c.mode, c.tty, got, err, c.want)
		}
	}
	if _, err := ColourEnabled("sometimes", env(), true); err == nil {
		t.Error("invalid --colour mode: expected error")
	}
}

func TestResolveFormat(t *testing.T) {
	cases := []struct {
		mode string
		tty  bool
		want Format
	}{
		{"auto", true, FormatTable},
		{"auto", false, FormatJSONL},
		{"table", false, FormatTable},
		{"jsonl", true, FormatJSONL},
		{"csv", true, FormatCSV},
	}
	for _, c := range cases {
		got, err := ResolveFormat(c.mode, c.tty)
		if err != nil || got != c.want {
			t.Errorf("ResolveFormat(%q, %v) = %q, %v; want %q", c.mode, c.tty, got, err, c.want)
		}
	}
	if _, err := ResolveFormat("xml", true); err == nil {
		t.Error("invalid --format: expected error")
	}
	for _, s := range []string{"best", "worst"} {
		if _, err := ParseOrder(s); err != nil {
			t.Errorf("ParseOrder(%q): %v", s, err)
		}
	}
	if _, err := ParseOrder("random"); err == nil {
		t.Error("invalid --sort: expected error")
	}
}

func TestSummaryBreaksDownNotAssessedAndPluralises(t *testing.T) {
	timeout := unassessed("old.example.com", "203.0.113.30", 443, model.StatusTimeout, model.CauseConnectTimeout)
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, TableOptions{}), []model.Result{timeout}, 3*time.Second)
	if want := "\nSummary: 0 GOOD · 0 RECONFIGURE · 0 UPGRADE · 1 NOT_ASSESSED (1 timeout)   (1 endpoint, 3 s)\n"; !strings.Contains(buf.String(), want) {
		t.Errorf("got %q, want it to contain %q", buf.String(), want)
	}
}

// The breakdown groups on the cause the assessment names, not on how the
// reason happens to be worded.
func TestSummaryBreakdownUsesTheAssessedCause(t *testing.T) {
	withCause := func(cause, reason string) model.Result {
		r := res("", "203.0.113.30", 443, model.TierNotAssessed, reason)
		r.Assessment.Cause = cause
		return r
	}
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, TableOptions{}), []model.Result{
		withCause("timeout", "timeout: no TCP connection"),
		withCause("timeout", "no reply in time (no colon here)"),
		withCause("handshake failed", "handshake failed: a: b"),
		withCause("interrupted", "interrupted"),
	}, time.Second)
	if want := "4 NOT_ASSESSED (2 timeout, 1 handshake failed, 1 interrupted)"; !strings.Contains(buf.String(), want) {
		t.Errorf("got %q, want it to contain %q", buf.String(), want)
	}
}

func TestSummaryMarksPartialResults(t *testing.T) {
	var buf bytes.Buffer
	w := NewTable(&buf, TableOptions{})
	w.Write(res("www.example.com", "203.0.113.10", 443, model.TierGood, "PQ preferred"))
	w.Flush(Finish{Elapsed: time.Second, Interrupted: true})
	if !strings.Contains(buf.String(), "Summary (interrupted, partial): 1 GOOD") {
		t.Errorf("got %q", buf.String())
	}
}

func TestHostCellOfAnUnresolvedName(t *testing.T) {
	if got := HostCell(res("gone.example.com", "", 443, model.TierNotAssessed, "NXDOMAIN"), true); got != "gone.example.com" {
		t.Errorf("HostCell = %q, want no empty \"()\"", got)
	}
}

func TestJSONLDoesNotEscapeHTML(t *testing.T) {
	var buf bytes.Buffer
	r := res("www.example.com", "203.0.113.10", 443, model.TierGood, "a < b & c > d")
	writeAll(t, NewJSONL(&buf), []model.Result{r}, time.Second)
	if !strings.Contains(buf.String(), `"reason":"a < b & c > d"`) || strings.Count(buf.String(), "\n") != 1 {
		t.Errorf("got %q", buf.String())
	}
}

// When enumerating, NOT_ASSESSED rows for names the user didn't ask for
// are left out of the table, but still counted.
func TestTableHidesUnassessedEnumeratedNames(t *testing.T) {
	derived := func(r model.Result) model.Result { r.Source = model.SourceSubfinder; return r }
	asked := func(r model.Result) model.Result { r.Source = model.SourceInput; return r }
	gone := derived(unassessed("gone.example.com", "", 443, model.StatusNXDomain, model.CauseNone))
	rs := []model.Result{
		asked(res("example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred (X25519MLKEM768)")),
		derived(res("www.example.com", "203.0.113.2", 443, model.TierUpgrade, "Max TLS 1.2")),
		gone,
		derived(unassessed("old.example.com", "203.0.113.3", 443, model.StatusSkippedOutOfScope, model.CauseNone)),
		asked(unassessed("typed.example.com", "203.0.113.4", 443, model.StatusTimeout, model.CauseConnectTimeout)),
	}
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, TableOptions{HideUnassessedEnumerated: true}), rs, time.Second)
	out := buf.String()
	for _, shown := range []string{"example.com ", "www.example.com", "typed.example.com"} {
		if !strings.Contains(out, shown) {
			t.Errorf("%q should be shown:\n%s", shown, out)
		}
	}
	for _, hidden := range []string{"gone.example.com", "old.example.com"} {
		if strings.Contains(out, hidden) {
			t.Errorf("%q should be hidden:\n%s", hidden, out)
		}
	}
	if !strings.Contains(out, "3 NOT_ASSESSED (1 NXDOMAIN, 1 out of scope, 1 timeout)   (5 endpoints") {
		t.Errorf("summary must still count hidden rows:\n%s", out)
	}
	if !strings.Contains(out, "(2 unassessed endpoints found by enumeration aren't shown; use --show-unassessed to list them, or --csv FILE to keep them)") {
		t.Errorf("no note about hidden rows:\n%s", out)
	}
	// When a CSV or JSON Lines file is being written, the note points there.
	buf.Reset()
	writeAll(t, NewTable(&buf, TableOptions{HideUnassessedEnumerated: true, FullOutputs: "results.csv"}), rs, time.Second)
	if !strings.Contains(buf.String(), "(2 unassessed endpoints found by enumeration aren't shown; they're in results.csv, or use --show-unassessed)") {
		t.Errorf("note with a file:\n%s", buf.String())
	}

	// Without the option, every row is shown and there is no note.
	buf.Reset()
	writeAll(t, NewTable(&buf, TableOptions{}), rs, time.Second)
	if !strings.Contains(buf.String(), "gone.example.com") || strings.Contains(buf.String(), "aren't shown") {
		t.Errorf("default table:\n%s", buf.String())
	}
}

func TestHiddenRowsTableMatchesGolden(t *testing.T) {
	derived := observed("api.example.com", "203.0.113.2", 443, seen{maxVersion: "1.2"})
	derived.Source = model.SourceSubfinder
	gone := unassessed("gone.example.com", "", 443, model.StatusNXDomain, model.CauseNone)
	gone.Source = model.SourceDNSX
	apex := observed("example.com", "203.0.113.1", 443, seen{defaultGroup: "X25519MLKEM768", pq: []string{"X25519MLKEM768"}, maxVersion: "1.3"})
	apex.Source = model.SourceInput
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, TableOptions{HideUnassessedEnumerated: true}), []model.Result{gone, derived, apex}, 4*time.Second)
	checkGolden(t, "table_hidden.golden", buf.String())
}

func TestSummaryMarksQuickRuns(t *testing.T) {
	var buf bytes.Buffer
	w := NewTable(&buf, TableOptions{QuickNote: "quick: TLS 1.0/1.1 and unneeded groups not checked"})
	w.Write(res("www.example.com", "203.0.113.10", 443, model.TierGood, "PQ preferred"))
	w.Flush(Finish{Elapsed: time.Second, Interrupted: true})
	if !strings.Contains(buf.String(), "Summary (interrupted, partial; quick: TLS 1.0/1.1 and unneeded groups not checked): 1 GOOD") {
		t.Errorf("got %q", buf.String())
	}
}

// A run stopped by an error isn't "interrupted".
func TestSummarySaysWhenAnErrorStoppedTheRun(t *testing.T) {
	var buf bytes.Buffer
	w := NewTable(&buf, TableOptions{})
	w.Write(res("www.example.com", "203.0.113.10", 443, model.TierGood, "PQ preferred"))
	w.Flush(Finish{Elapsed: time.Second, Failed: true})
	if !strings.Contains(buf.String(), "Summary (stopped early by an error, partial): 1 GOOD") || strings.Contains(buf.String(), "interrupted") {
		t.Errorf("got %q", buf.String())
	}
}

// One rule says which rows the table leaves out; the command asks the same
// rule when it words the "nothing could be assessed" message.
func TestTableOptionsHides(t *testing.T) {
	enumerated := func(r model.Result) model.Result { r.Source = model.SourceSubfinder; return r }
	gone := unassessed("gone.example.com", "", 443, model.StatusNXDomain, model.CauseNone)
	good := observed("www.example.com", "203.0.113.10", 443, seen{defaultGroup: "X25519MLKEM768", pq: []string{"X25519MLKEM768"}, maxVersion: "1.3",
		keys: model.CertKeys{CA: model.CAKeyRootInferred}})
	hide := TableOptions{HideUnassessedEnumerated: true}
	for _, c := range []struct {
		name string
		o    TableOptions
		r    model.Result
		want bool
	}{
		{"unassessed, enumerated", hide, enumerated(gone), true},
		{"unassessed, typed by the user", hide, gone, false},
		{"assessed, enumerated", hide, enumerated(good), false},
		{"--show-unassessed", TableOptions{}, enumerated(gone), false},
	} {
		if got := c.o.Hides(c.r); got != c.want {
			t.Errorf("%s: Hides = %v, want %v", c.name, got, c.want)
		}
	}
}

// Every table ends by saying what no verdict covers, so one pasted into a
// report isn't read as "quantum-safe".
func TestTableEndsWithTheKeyExchangeCaveat(t *testing.T) {
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, TableOptions{HideUnassessedEnumerated: true, Colour: true}), tableResults(), time.Second)
	if !strings.HasSuffix(buf.String(), "\n"+assess.Caveat+"\n") {
		t.Errorf("table doesn't end with the caveat:\n%s", buf.String())
	}
	// On a terminal it wraps between words like the other notes.
	buf.Reset()
	writeAll(t, NewTable(&buf, TableOptions{Width: 60}), tableResults(), time.Second)
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	n := len(wrapText(assess.Caveat, 59, ""))
	if n < 2 {
		t.Fatalf("the caveat should need more than one 59-column line; it needs %d", n)
	}
	last := strings.Join(lines[len(lines)-n:], " ")
	if strings.Join(strings.Fields(last), " ") != assess.Caveat {
		t.Errorf("wrapped caveat = %q", lines[len(lines)-n:])
	}
	for _, l := range lines[len(lines)-n:] {
		if len([]rune(l)) > 59 {
			t.Errorf("caveat line too long: %q", l)
		}
	}
}

// The table says under the summary how many endpoints have an ECDSA P-256
// CA key in their served chain, and says nothing when none do.
func TestSummaryCountsP256CAChains(t *testing.T) {
	withKeys := func(host string, tier model.Tier, k model.CertKeys) model.Result {
		r := res(host, "203.0.113.10", 443, tier, "reason")
		r.CertKeys = k
		return r
	}
	// Counted like --fail-on p256-ca: unassessed endpoints aren't, even
	// with a chain recorded before an interruption.
	interrupted := withKeys("e.example.com", model.TierNotAssessed, model.CertKeys{CA: model.CAKeyIssuing})
	interrupted.Status = model.StatusError
	var buf bytes.Buffer
	w := NewTable(&buf, TableOptions{})
	w.Write(withKeys("a.example.com", model.TierGood, model.CertKeys{CA: model.CAKeyIssuing}))
	w.Write(withKeys("b.example.com", model.TierUpgrade, model.CertKeys{CA: model.CAKeyRootInferred}))
	w.Write(withKeys("c.example.com", model.TierGood, model.CertKeys{LeafP256: true})) // server key only: not counted
	w.Write(withKeys("d.example.com", model.TierGood, model.CertKeys{}))
	w.Write(interrupted)
	w.Write(withKeys("f.example.com", model.TierNotAssessed, model.CertKeys{CA: model.CAKeyHigher})) // inconclusive
	w.Flush(Finish{Elapsed: time.Second})
	want := "\n" + assess.P256CASummary(2) + "\n" + assess.Caveat + "\n"
	if !strings.HasSuffix(buf.String(), want) {
		t.Errorf("table doesn't end with the P-256 count and the caveat:\n%s", buf.String())
	}

	buf.Reset()
	w = NewTable(&buf, TableOptions{})
	w.Write(withKeys("d.example.com", model.TierGood, model.CertKeys{LeafP256: true}))
	w.Flush(Finish{Elapsed: time.Second})
	if strings.Contains(buf.String(), "CA key") {
		t.Errorf("no P-256 CA, but the table mentions one:\n%s", buf.String())
	}
}
