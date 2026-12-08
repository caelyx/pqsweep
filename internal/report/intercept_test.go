package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
)

// The table names each group of endpoints whose DNS answer looks like a
// substitute, under the summary, whether or not their rows are shown.
func TestTableNamesInterceptedGroups(t *testing.T) {
	var buf bytes.Buffer
	w := NewTable(&buf, TableOptions{HideUnassessedEnumerated: true})
	for range 12 {
		r := model.Result{FQDN: ptr("n.example.com"), SNI: ptr("n.example.com"), IP: "208.91.112.55", Port: 443,
			Source: model.SourceSubfinder, Status: model.StatusIntercepted, Cert: &model.Cert{SubjectCN: "Portal", SHA256: "p"},
			Interception: &model.Interception{Kind: model.InterceptSharedCert, Names: 12}}
		r.Assessment = assess.Assess(r)
		if err := w.Write(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(Finish{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"0 GOOD · 0 RECONFIGURE · 0 UPGRADE · 12 NOT_ASSESSED (12 intercepted)",
		"\n12 endpoints at 208.91.112.55 share one certificate that covers none of their names (not assessed: possible DNS block page)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
}

// The CSV has resolver and covers_name, just after scanned_at (v0.1.0's
// last column); covers_name is empty where it doesn't apply.
func TestCSVHasResolverAndCoversName(t *testing.T) {
	var buf bytes.Buffer
	w := NewCSV(&buf, CSVOptions{})
	covered := res("www.example.com", "203.0.113.1", 443, model.TierGood, "x")
	covered.SNI = ptr("www.example.com")
	covered.Cert = &model.Cert{CoversName: ptr(model.No)}
	covered.DNS = &model.DNSInfo{Resolver: "192.0.2.53:53"}
	addr := res("", "203.0.113.2", 443, model.TierGood, "y")
	addr.Cert = &model.Cert{}
	_ = w.Write(covered)
	_ = w.Write(addr)
	if err := w.Flush(Finish{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimPrefix(buf.String(), "\xef\xbb\xbf"), "\r\n")
	if !strings.Contains(lines[0], ",cname_chain,scanned_at,resolver,covers_name") {
		t.Errorf("header %q", lines[0])
	}
	if !strings.Contains(lines[1], ",0001-01-01T00:00:00Z,192.0.2.53:53,no") || !strings.Contains(lines[2], ",0001-01-01T00:00:00Z,,") {
		t.Errorf("rows:\n%s\n%s", lines[1], lines[2])
	}
}
