package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
	"github.com/caelyx/pqsweep/internal/report"
)

// hostile is what a scanned server, a DNS reply or a tool could put in a
// string: escape sequences, C1 controls, DEL, bidirectional and zero-width
// characters, a line break, invalid UTF-8 and a spreadsheet formula.
const hostile = "=cmd|x\x1b]0;pwned\x07\x1b[2J\u202egnp.exe\u009b2J\x7f\u200b\r\nGOOD\xff"

// hostileProber answers as a server that controls its certificate would,
// and as a library that one day quotes peer bytes in an error would.
type hostileProber struct{}

func (hostileProber) Probe(_ context.Context, ep model.Endpoint) model.Result {
	r := probe.Blank(ep, time.Now())
	msg := "tls: bad certificate: " + hostile
	r.Error = &msg
	if ep.Port == 8443 {
		r.Status = model.StatusHandshakeFailed
		return r
	}
	r.Status = model.StatusOK
	r.Cert = &model.Cert{SubjectCN: hostile, SANs: []string{"ok.test", hostile}}
	r.TLS.Versions["1.3"] = model.Yes
	for _, g := range probe.PQGroups() {
		r.PQ.Groups[g.Name] = model.No
	}
	return r
}

// unsafeIn returns the first character of s that could drive or disguise a
// display, apart from the line feeds a writer adds itself.
func unsafeIn(s string) string {
	if !utf8.ValidString(s) {
		return "invalid UTF-8"
	}
	for _, r := range s {
		if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
			return fmt.Sprintf("U+%04X", r)
		}
	}
	return ""
}

// Nothing a peer, DNS or a tool controls reaches any writer unescaped.
func TestHostileStringsAreEscapedInEveryOutput(t *testing.T) {
	jobs := append(jobsFor([]string{"127.0.0.1"}, 443), jobsFor([]string{"127.0.0.1"}, 8443)...)
	// A name that didn't resolve, as PlanNames would plan it.
	dnsErr, name := "lookup bad.example.org: "+hostile, "bad.example.org"
	unresolved := probe.Blank(model.Endpoint{Port: 443, SNI: name}, time.Now())
	unresolved.FQDN, unresolved.Status, unresolved.Error = &name, model.StatusDNSError, &dnsErr
	unresolved.CNAMEChain = []string{hostile}
	unresolved.Inputs, unresolved.Source, unresolved.Scope = []string{name}, model.SourceInput, model.ScopeAsserted
	jobs = append(jobs, Job{Endpoint: model.Endpoint{Port: 443, SNI: name}, Base: unresolved})

	results, _ := collect(t, context.Background(), jobs, hostileProber{}, Options{})
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}

	var jsonl, csv, table, live bytes.Buffer
	lv := report.NewLive(&live, report.LiveOptions{Size: func() (int, int) { return 200, 50 }})
	lv.Start(uint64(len(results)))
	writers := []report.Writer{report.NewJSONL(&jsonl), report.NewCSV(&csv, report.CSVOptions{Order: report.OrderBest}), report.NewTable(&table, report.TableOptions{})}
	for _, r := range results {
		lv.Add(r)
		for _, w := range writers {
			if err := w.Write(r); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, w := range writers {
		if err := w.Flush(report.Finish{}); err != nil {
			t.Fatal(err)
		}
	}

	// JSON Lines: safe as written, and still safe once decoded (jq -r).
	if bad := unsafeIn(jsonl.String()); bad != "" {
		t.Errorf("JSON Lines carries %s:\n%q", bad, jsonl.String())
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case string:
			if bad := unsafeIn(v); bad != "" {
				t.Errorf("JSON Lines %s decodes to a string with %s: %q", path, bad, v)
			}
		case []any:
			for _, e := range v {
				walk(path+"[]", e)
			}
		case map[string]any:
			for k, e := range v {
				walk(path+"."+k, e)
			}
		}
	}
	lines := strings.Split(strings.TrimSpace(jsonl.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("JSON Lines has %d lines, want one per record:\n%s", len(lines), jsonl.String())
	}
	for _, line := range lines {
		var rec any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, line)
		}
		walk("", rec)
	}
	// The evidence is still there, as visible escapes.
	for _, want := range []string{`\\x1b]0;pwned\\x07`, `\\u{202E}gnp.exe`, `\\u{9B}2J\\x7f\\u{200B}\\x0d\\x0aGOOD\\xff`} {
		if !strings.Contains(jsonl.String(), want) {
			t.Errorf("JSON Lines lacks the escaped evidence %s:\n%s", want, jsonl.String())
		}
	}

	// CSV: CRLF row ends and the byte-order mark are the writer's own.
	csvText := strings.ReplaceAll(strings.TrimPrefix(csv.String(), "\ufeff"), "\r\n", "\n")
	if bad := unsafeIn(csvText); bad != "" {
		t.Errorf("CSV carries %s:\n%q", bad, csvText)
	}
	if n := strings.Count(csvText, "\n"); n != 4 {
		t.Errorf("CSV has %d lines, want a header and three rows:\n%s", n, csvText)
	}
	if !strings.Contains(csvText, `\x1b]0;pwned`) {
		t.Errorf("CSV lacks the escaped evidence:\n%s", csvText)
	}

	// Table (colour off, so every escape sequence would be a peer's).
	if bad := unsafeIn(table.String()); bad != "" {
		t.Errorf("table carries %s:\n%q", bad, table.String())
	}
	if n := strings.Count(table.String(), "\n"); n != 7 { // header, 3 rows, blank, summary, caveat
		t.Errorf("table has %d lines, want 7:\n%s", n, table.String())
	}
	if !strings.Contains(table.String(), `handshake failed: tls: bad certificate: =cmd|x\x1b]0;pwned\x07`) {
		t.Errorf("table lacks the escaped evidence:\n%s", table.String())
	}

	// Live view: its own cursor movements aside, nothing else may be there.
	own := regexp.MustCompile(`\x1b\[[0-9]*[AKJ]|\r`)
	if bad := unsafeIn(own.ReplaceAllString(live.String(), "")); bad != "" {
		t.Errorf("live view carries %s:\n%q", bad, live.String())
	}
}
