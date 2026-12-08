package main

import (
	"encoding/csv"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/pipeline"
	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

// filteredNames is n names a filtering resolver points at 127.0.0.1, as a
// zone, and as the targets file that lists them.
func filteredNames(t *testing.T, n int) (fakedns.Zone, []string) {
	zone := fakedns.Zone{}
	var names []string
	for i := range n {
		name := fmt.Sprintf("n%03d.example.test", i)
		zone[name] = fakedns.Records{A: []string{"127.0.0.1"}}
		names = append(names, name)
	}
	return zone, names
}

// The incident's shape through the whole tool: many names at one address,
// served one certificate that covers none of them. Every record, in every
// output, is intercepted; none was first written with a verdict.
func TestIncidentShapeEndToEnd(t *testing.T) {
	addr := certServer(t, "Portal", nil) // no SANs, and its CN isn't a name
	port := strings.Split(addr, ":")[1]
	good := certServer(t, "good.example.test", []string{"good.example.test"})
	goodPort := strings.Split(good, ":")[1]
	zone, names := filteredNames(t, 25)
	zone["good.example.test"] = fakedns.Records{A: []string{"127.0.0.1"}}
	dns := fakedns.Start(t, zone)
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	targets := writeFile(t, "targets.txt", strings.Join(names, "\n")+"\ngood.example.test:"+goodPort+"\n", 0o600)
	csvPath := writeFile(t, "out.csv", "", 0o600)

	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "-p", port, "-f", targets, "--csv", csvPath, "--fail-on", "intercepted"}})
	if o.code != exitFailOn {
		t.Fatalf("exit %d, want %d (--fail-on intercepted); stderr %s", o.code, exitFailOn, o.stderr)
	}
	lines := strings.Split(strings.TrimSpace(o.stdout), "\n")
	if len(lines) != 26 {
		t.Fatalf("%d JSON Lines records, want 26 (each endpoint once)", len(lines))
	}
	rs := records(t, o.stdout)
	for _, n := range names {
		r := rs[n]
		if r.Status != model.StatusIntercepted || r.Assessment.Tier != model.TierNotAssessed ||
			!strings.HasPrefix(r.Assessment.Reason, `intercepted: 25 names at this address got one certificate ("Portal") that covers none of them`) {
			t.Fatalf("%s: %s %s %q", n, r.Status, r.Assessment.Tier, r.Assessment.Reason)
		}
		if r.Cert == nil || r.Cert.CoversName == nil || *r.Cert.CoversName != model.No || r.DNS == nil || r.DNS.Resolver != dns.Addr {
			t.Fatalf("%s: cert %+v, dns %+v", n, r.Cert, r.DNS)
		}
	}
	if g := rs["good.example.test"]; g.Assessment.Tier != model.TierGood || strings.Contains(g.Assessment.Reason, "cover") {
		t.Errorf("good.example.test: %s %q", g.Assessment.Tier, g.Assessment.Reason)
	}
	// The CSV agrees with the JSON Lines.
	fh, err := os.Open(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	rows, err := csv.NewReader(fh).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.TrimPrefix(h, "\ufeff")] = i
	}
	intercepted := 0
	for _, row := range rows[1:] {
		if row[col["status"]] == "intercepted" && row[col["tier"]] == "NOT_ASSESSED" && row[col["covers_name"]] == "no" && row[col["resolver"]] == dns.Addr {
			intercepted++
		}
	}
	if intercepted != 25 {
		t.Errorf("%d intercepted CSV rows, want 25", intercepted)
	}
}

// Every endpoint intercepted is still "nothing could be assessed".
func TestAllInterceptedExitsNothingAssessed(t *testing.T) {
	addr := certServer(t, "Portal", nil)
	port := strings.Split(addr, ":")[1]
	zone, names := filteredNames(t, pipeline.SuspectGroupMin)
	dns := fakedns.Start(t, zone)
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	o := invoke(t, invocation{args: append([]string{"--resolvers", resolvers, "-p", port, "--format", "table"}, names...)})
	if o.code != exitNothingAssessed {
		t.Fatalf("exit %d, want %d; stderr %s", o.code, exitNothingAssessed, o.stderr)
	}
	want := fmt.Sprintf("%d endpoints at 127.0.0.1:%s share one certificate that covers none of their names (not assessed: possible DNS block page)", pipeline.SuspectGroupMin, port)
	if !strings.Contains(o.stdout, want) {
		t.Errorf("table lacks %q:\n%s", want, o.stdout)
	}
}

// The same group at an address inside --scope keeps its verdicts, with the
// note.
func TestSuspectGroupInsideScopeEndToEnd(t *testing.T) {
	addr := certServer(t, "Portal", nil)
	port := strings.Split(addr, ":")[1]
	zone, names := filteredNames(t, pipeline.SuspectGroupMin)
	dns := fakedns.Start(t, zone)
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.1\n", 0o600)
	o := invoke(t, invocation{args: append([]string{"--resolvers", resolvers, "--scope", scopeFile, "-p", port}, names...)})
	if o.code != exitOK {
		t.Fatalf("exit %d; stderr %s", o.code, o.stderr)
	}
	for n, r := range records(t, o.stdout) {
		if r.Assessment.Tier != model.TierGood || !strings.Contains(r.Assessment.Reason, "· certificate doesn't cover this name") {
			t.Fatalf("%s: %s %q", n, r.Assessment.Tier, r.Assessment.Reason)
		}
	}
}

// A resolver that answers names that can't exist: names resolving to its
// answer are intercepted and not probed, and the operator is told.
func TestResolverThatAnswersEverythingEndToEnd(t *testing.T) {
	dns := fakedns.Start(t, fakedns.Zone{"*": {A: []string{"127.0.0.1"}}})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	o := invoke(t, invocation{args: []string{"--resolvers", resolvers, "-p", "1", "www.example.test"}})
	if o.code != exitNothingAssessed {
		t.Fatalf("exit %d; stderr %s", o.code, o.stderr)
	}
	r := records(t, o.stdout)["www.example.test"]
	if r.Status != model.StatusIntercepted || r.Probes != 0 ||
		!strings.Contains(r.Assessment.Reason, "for a made-up name that can't exist, so it wasn't probed") {
		t.Errorf("record: %s, %d probes, %q", r.Status, r.Probes, r.Assessment.Reason)
	}
	if !strings.Contains(o.stderr, "it answers names that don't exist") {
		t.Errorf("stderr lacks the warning:\n%s", o.stderr)
	}
}
