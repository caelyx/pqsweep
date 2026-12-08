package pipeline

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/scope"
)

// served is what one name's probe at an address got.
type served struct {
	name, ip string
	cn, fp   string
	covers   model.TriState
}

func servedResult(s served) model.Result {
	ap := netip.AddrPortFrom(netip.MustParseAddr(s.ip), 443)
	r := model.Result{
		FQDN: &s.name, SNI: &s.name, IP: ap.Addr().String(), Port: 443, Status: model.StatusOK,
		Source: model.SourceSubfinder, Scope: model.ScopeOut,
		PQ: model.PQInfo{DefaultGroup: ptr("X25519MLKEM768"), Groups: map[string]model.TriState{"X25519MLKEM768": model.Yes},
			ClassicalAccepted: model.Yes},
		TLS:   model.TLSInfo{Versions: map[string]model.TriState{"1.3": model.Yes}, MaxVersion: ptr("1.3")},
		Flags: model.Flags{LargeClientHelloIntolerance: model.No},
		Cert:  &model.Cert{SubjectCN: s.cn, SHA256: s.fp, CoversName: &s.covers},
	}
	for _, g := range []string{"SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"} {
		r.PQ.Groups[g] = model.No
	}
	r.Assessment = assess.Assess(r)
	return r
}

func ptr[T any](v T) *T { return &v }

func jobFor(s served) Job {
	return Job{Endpoint: model.Endpoint{IP: netip.MustParseAddr(s.ip), Port: 443, SNI: s.name}}
}

// names makes n names served one certificate at ip.
func names(n int, prefix, ip, cn, fp string, covers model.TriState) []served {
	out := make([]served, n)
	for i := range out {
		out[i] = served{fmt.Sprintf("%s%d.example.com", prefix, i), ip, cn, fp, covers}
	}
	return out
}

// group runs the records through a grouper planned from the same
// endpoints, adding the first flushAfter of them (all if negative), then
// flushes, and returns what it emitted, in order.
func group(t *testing.T, ss []served, in scope.Set, flushAfter int) []model.Result {
	t.Helper()
	jobs := make([]Job, len(ss))
	for i, s := range ss {
		jobs[i] = jobFor(s)
	}
	var out []model.Result
	g := NewGrouper(jobs, in, func(r model.Result) { out = append(out, r) })
	for i, s := range ss {
		if i == flushAfter {
			break
		}
		g.Add(servedResult(s))
	}
	g.Flush()
	// Each record is emitted once, whatever happened.
	seen := map[string]bool{}
	for _, r := range out {
		k := r.IP + " " + *r.SNI
		if seen[k] {
			t.Fatalf("%s emitted twice", k)
		}
		seen[k] = true
	}
	return out
}

func noScope(t *testing.T) scope.Set {
	s, err := scope.Build(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const blockPage = "Fortiguard SDNS Blocked Page"

// The incident: 111 names that a filtering resolver pointed at its block
// page, one certificate covering none of them.
func TestIncidentShapeIsIntercepted(t *testing.T) {
	out := group(t, names(111, "n", "208.91.112.55", blockPage, "b10c", model.No), noScope(t), -1)
	if len(out) != 111 {
		t.Fatalf("emitted %d records, want 111", len(out))
	}
	for _, r := range out {
		if r.Status != model.StatusIntercepted || r.Assessment.Tier != model.TierNotAssessed {
			t.Fatalf("%s: %s %s %q; want intercepted, NOT_ASSESSED", *r.SNI, r.Status, r.Assessment.Tier, r.Assessment.Reason)
		}
		if want := `111 names at this address got one certificate ("Fortiguard SDNS Blocked Page") that covers none of them`; !strings.Contains(r.Assessment.Reason, want) ||
			!strings.Contains(r.Assessment.Reason, "FortiGuard DNS filter") {
			t.Fatalf("reason %q", r.Assessment.Reason)
		}
	}
}

// No record that ends up intercepted is emitted with a verdict first: the
// group's records are held until every name at the address is in.
func TestNothingIsEmittedBeforeTheGroupIsDecided(t *testing.T) {
	ss := names(30, "n", "203.0.113.66", "Some Appliance", "aaaa", model.No)
	jobs := make([]Job, len(ss))
	for i, s := range ss {
		jobs[i] = jobFor(s)
	}
	var out []model.Result
	g := NewGrouper(jobs, noScope(t), func(r model.Result) { out = append(out, r) })
	for i, s := range ss {
		g.Add(servedResult(s))
		if i < len(ss)-1 && len(out) > 0 {
			t.Fatalf("a record was emitted after %d of %d names", i+1, len(ss))
		}
		if want := i + 1; i < len(ss)-1 && g.Held() != want {
			t.Fatalf("Held() = %d, want %d", g.Held(), want)
		}
	}
	if len(out) != 30 || g.Held() != 0 {
		t.Fatalf("emitted %d, held %d once the address finished; want 30 and 0", len(out), g.Held())
	}
	for _, r := range out {
		if r.Status != model.StatusIntercepted {
			t.Fatalf("%s: %s", *r.SNI, r.Status)
		}
	}
	g.Flush()
	if len(out) != 30 {
		t.Error("Flush emitted a record again")
	}
}

// A CDN address: many names, one certificate that covers each of them.
// Never flagged, and nothing is held.
func TestCDNSharedAddressIsNeverFlagged(t *testing.T) {
	ss := names(20, "cdn", "198.51.100.7", "*.example.com", "cdn1", model.Yes)
	jobs := make([]Job, len(ss))
	for i, s := range ss {
		jobs[i] = jobFor(s)
	}
	var out []model.Result
	g := NewGrouper(jobs, noScope(t), func(r model.Result) { out = append(out, r) })
	for i, s := range ss {
		g.Add(servedResult(s))
		if len(out) != i+1 {
			t.Fatalf("a covered record was held")
		}
	}
	for _, r := range out {
		if r.Assessment.Tier != model.TierGood || strings.Contains(r.Assessment.Reason, "cover") || r.Interception != nil {
			t.Fatalf("%s: %s %q", *r.SNI, r.Assessment.Tier, r.Assessment.Reason)
		}
	}
}

// The largest legitimate group in the incident's sweep: 3 names on one
// CloudFront address, one certificate covering none of them. A note, never
// a demotion.
func TestSmallMismatchedGroupKeepsItsVerdict(t *testing.T) {
	for _, r := range group(t, names(3, "saas", "203.0.113.80", "d111.cloudfront.net", "cf", model.No), noScope(t), -1) {
		if r.Assessment.Tier != model.TierGood || !strings.HasSuffix(r.Assessment.Reason, "certificate doesn't cover this name") {
			t.Fatalf("%s: %s %q", *r.SNI, r.Assessment.Tier, r.Assessment.Reason)
		}
	}
	// One below the threshold is still a note.
	for _, r := range group(t, names(SuspectGroupMin-1, "x", "203.0.113.81", "Appliance", "ap", model.No), noScope(t), -1) {
		if r.Assessment.Tier != model.TierGood {
			t.Fatalf("%d names: %s %q", SuspectGroupMin-1, r.Assessment.Tier, r.Assessment.Reason)
		}
	}
	for _, r := range group(t, names(SuspectGroupMin, "x", "203.0.113.81", "Appliance", "ap", model.No), noScope(t), -1) {
		if r.Status != model.StatusIntercepted {
			t.Fatalf("%d names: %s", SuspectGroupMin, r.Status)
		}
	}
}

// A group at an address inside --scope is the operator's own device: the
// results stand, with the note, and the record says it was a group.
func TestSuspectGroupInsideScopeIsNotedNotDemoted(t *testing.T) {
	for _, r := range group(t, names(40, "in", "192.0.2.10", "Appliance", "ap", model.No), scopeOf(t, "192.0.2.0/24"), -1) {
		if r.Status != model.StatusOK || r.Assessment.Tier != model.TierGood || !strings.HasSuffix(r.Assessment.Reason, "certificate doesn't cover this name") {
			t.Fatalf("%s: %s %s %q", *r.SNI, r.Status, r.Assessment.Tier, r.Assessment.Reason)
		}
		if r.Interception == nil || r.Interception.Names != 40 {
			t.Fatalf("%s: interception %+v; want the group recorded for the summary", *r.SNI, r.Interception)
		}
	}
}

// If the certificate covers any name at the address, it isn't a
// certificate that covers none of them.
func TestGroupWithOneCoveredNameIsNotSuspect(t *testing.T) {
	ss := names(15, "d", "203.0.113.90", "www.example.com", "dv", model.No)
	ss = append(ss, served{"www.example.com", "203.0.113.90", "www.example.com", "dv", model.Yes})
	for _, r := range group(t, ss, noScope(t), -1) {
		if r.Status != model.StatusOK {
			t.Fatalf("%s: %s %q", *r.SNI, r.Status, r.Assessment.Reason)
		}
	}
}

// Different certificates at one address are different groups.
func TestGroupsAreByCertificate(t *testing.T) {
	ss := append(names(12, "a", "203.0.113.91", "Portal", "f1", model.No), names(5, "b", "203.0.113.91", "Other", "f2", model.No)...)
	for _, r := range group(t, ss, noScope(t), -1) {
		want := model.StatusOK
		if strings.HasPrefix(*r.SNI, "a") {
			want = model.StatusIntercepted
		}
		if r.Status != want {
			t.Fatalf("%s: %s, want %s", *r.SNI, r.Status, want)
		}
	}
}

// A run cut short decides on what it has: at least N mismatched names are
// still a suspect group; fewer keep their verdicts.
func TestFlushDecidesOnTheEvidenceSoFar(t *testing.T) {
	ss := names(111, "n", "208.91.112.55", "Portal", "p", model.No)
	out := group(t, ss, noScope(t), 11)
	if len(out) != 11 || out[0].Status != model.StatusIntercepted || out[0].Interception.Names != 11 {
		t.Fatalf("got %d records, first %s %+v", len(out), out[0].Status, out[0].Interception)
	}
	// Too few in to decide: they are never written with the block page's
	// verdict, nor called intercepted on evidence that isn't there.
	out = group(t, ss, noScope(t), 5)
	if len(out) != 5 {
		t.Fatalf("got %d records", len(out))
	}
	for _, r := range out {
		if r.Status != model.StatusError || r.Assessment.Tier != model.TierNotAssessed || r.Error == nil || !strings.Contains(*r.Error, "interrupted") {
			t.Fatalf("got %s %s %v", r.Status, r.Assessment.Tier, r.Error)
		}
	}
}

// Inside --scope a suspect group keeps its verdicts anyway, so a run cut
// short has nothing to decide there: the records stand.
func TestFlushKeepsVerdictsInsideScope(t *testing.T) {
	ss := names(15, "in", "192.0.2.10", "Appliance", "ap", model.No)
	out := group(t, ss, scopeOf(t, "192.0.2.0/24"), 5)
	if len(out) != 5 {
		t.Fatalf("got %d records", len(out))
	}
	for _, r := range out {
		if r.Status != model.StatusOK || r.Assessment.Tier != model.TierGood {
			t.Fatalf("%s: %s %s %q", *r.SNI, r.Status, r.Assessment.Tier, r.Assessment.Reason)
		}
	}
}

// A certificate that covered some name at the address isn't a block page's,
// so its records keep their verdicts even when the run is cut short.
func TestFlushKeepsVerdictsForACoveringCertificate(t *testing.T) {
	ss := names(111, "n", "203.0.113.9", "shared.example", "s", model.No)
	ss[0].covers = model.Yes
	for _, r := range group(t, ss, noScope(t), 5) {
		if r.Status != model.StatusOK {
			t.Fatalf("%s: %s", *r.SNI, r.Status)
		}
	}
}

// A known block page's certificate common name is no evidence on its
// own: any server can put it in a certificate, and so exempt itself from
// assessment. It only names the filter of a group that is already suspect.
func TestBlockPageCertificateAloneIsNotEvidence(t *testing.T) {
	for _, in := range []scope.Set{noScope(t), scopeOf(t, "208.91.112.0/24")} {
		out := group(t, names(1, "one", "208.91.112.55", blockPage, "b10c", model.No), in, -1)
		if out[0].Status != model.StatusOK || out[0].Interception != nil || out[0].Assessment.Tier != model.TierGood {
			t.Fatalf("one name: %s %s %+v", out[0].Status, out[0].Assessment.Tier, out[0].Interception)
		}
		// Fewer than SuspectGroupMin names: notes, not a group.
		for _, r := range group(t, names(SuspectGroupMin-1, "few", "208.91.112.55", blockPage, "b10c", model.No), in, -1) {
			if r.Status != model.StatusOK || r.Interception != nil {
				t.Fatalf("%d names: %s %+v", SuspectGroupMin-1, r.Status, r.Interception)
			}
		}
	}
	// Cut short before a group could be decided: undecided, as for any
	// certificate, not intercepted.
	for _, r := range group(t, names(111, "n", "208.91.112.55", blockPage, "b10c", model.No), noScope(t), 5) {
		if r.Status != model.StatusError || r.Interception != nil {
			t.Fatalf("interrupted: %s %+v", r.Status, r.Interception)
		}
	}
	// Inside --scope a suspect group keeps its verdicts, whatever the
	// certificate's name; the record names the filter for the summary.
	for _, r := range group(t, names(SuspectGroupMin, "in", "208.91.112.55", blockPage, "b10c", model.No), scopeOf(t, "208.91.112.0/24"), -1) {
		if r.Status != model.StatusOK || r.Interception == nil || r.Interception.Kind != model.InterceptSharedCert || r.Interception.Product != "FortiGuard DNS filter" {
			t.Fatalf("in scope: %s %+v", r.Status, r.Interception)
		}
	}
}

// IPv4 and IPv6 answers are separate endpoints: a filter that rewrites
// only A records leaves the AAAA endpoints standing.
func TestIPv4AndIPv6SplitAnswers(t *testing.T) {
	var ss []served
	for _, s := range names(12, "dual", "208.91.112.55", "Portal", "p", model.No) {
		ss = append(ss, s, served{s.name, "2001:db8::443", "*.example.com", "real", model.Yes})
	}
	for _, r := range group(t, ss, noScope(t), -1) {
		v6 := netip.MustParseAddr(r.IP).Is6()
		if v6 && r.Status != model.StatusOK || !v6 && r.Status != model.StatusIntercepted {
			t.Fatalf("%s at %s: %s", *r.SNI, r.IP, r.Status)
		}
	}
}

// Address targets and unresolved names pass straight through.
func TestRecordsWithoutANameOrAddressPassThrough(t *testing.T) {
	var out []model.Result
	g := NewGrouper(nil, noScope(t), func(r model.Result) { out = append(out, r) })
	g.Add(model.Result{IP: "203.0.113.1", Port: 443, Status: model.StatusOK})
	g.Add(model.Result{FQDN: ptr("gone.example.com"), SNI: ptr("gone.example.com"), Status: model.StatusNXDomain})
	if len(out) != 2 {
		t.Fatalf("emitted %d, want 2", len(out))
	}
}
