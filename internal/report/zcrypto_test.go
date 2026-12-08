package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

// cutShort is an endpoint whose zcrypto probes were cut short as z says.
func cutShort(fqdn, ip string, port int, tier model.Tier, z model.ZcryptoCutShort) model.Result {
	r := res(fqdn, ip, port, tier, "x")
	r.Zcrypto = z
	return r
}

var (
	abandoned = model.ZcryptoCutShort{Abandoned: true}
	declined  = model.ZcryptoCutShort{Declined: true}
)

func tally(rs ...model.Result) *ZcryptoTally {
	var z ZcryptoTally
	for _, r := range rs {
		z.Add(r)
	}
	return &z
}

// The warning at the end of a run names the endpoints whose handshakes
// were abandoned, counts the others whose zcrypto probes were declined
// while they ran, and says what to do about them.
func TestZcryptoWarning(t *testing.T) {
	for _, tc := range []struct {
		name string
		rs   []model.Result
		want string
	}{
		{"none", []model.Result{res("a.example", "192.0.2.1", 443, model.TierGood, "x")}, ""},
		{"one, declining others", []model.Result{
			cutShort("evil.example", "192.0.2.66", 443, model.TierNotAssessed, abandoned),
			cutShort("a.example", "192.0.2.1", 443, model.TierNotAssessed, declined),
			cutShort("b.example", "192.0.2.2", 8443, model.TierNotAssessed, declined),
			res("c.example", "192.0.2.3", 443, model.TierUpgrade, "x"),
		}, "1 endpoint's handshake made zcrypto overrun the timeout (possibly hostile) and was abandoned: " +
			"evil.example (192.0.2.66); 2 other endpoints had zcrypto probes declined while it ran, " +
			"and may show NOT_ASSESSED instead of a verdict (their error says \"too many abandoned zcrypto handshakes\"): " +
			"scan them again without the endpoint named to assess them, or use --show-unassessed to see them in the table"},
		{"one, alone", []model.Result{
			cutShort("", "192.0.2.66", 8443, model.TierNotAssessed, abandoned),
		}, "1 endpoint's handshake made zcrypto overrun the timeout (possibly hostile) and was abandoned: 192.0.2.66:8443"},
		{"declined only", []model.Result{
			cutShort("a.example", "192.0.2.1", 443, model.TierNotAssessed, declined),
		}, "1 endpoint had zcrypto probes declined, as too many abandoned zcrypto handshakes were running, " +
			"and may show NOT_ASSESSED instead of a verdict (its error says \"too many abandoned zcrypto handshakes\"): " +
			"scan it again to assess it, or use --show-unassessed to see it in the table"},
		{"an endpoint both abandoned and declined counts once, as abandoned", []model.Result{
			cutShort("evil.example", "192.0.2.66", 443, model.TierNotAssessed, model.ZcryptoCutShort{Abandoned: true, Declined: true}),
		}, "1 endpoint's handshake made zcrypto overrun the timeout (possibly hostile) and was abandoned: evil.example (192.0.2.66)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tally(tc.rs...).Warning(); got != tc.want {
				t.Errorf("Warning() =\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}

// The warning names at most five endpoints, and counts the rest.
func TestZcryptoWarningNamesAtMostFive(t *testing.T) {
	var rs []model.Result
	for i := range 8 {
		rs = append(rs, cutShort(fmt.Sprintf("e%d.example", i), fmt.Sprintf("192.0.2.%d", i), 443, model.TierNotAssessed, abandoned))
	}
	rs = append(rs, cutShort("a.example", "192.0.2.100", 443, model.TierNotAssessed, declined))
	got := tally(rs...).Warning()
	want := "8 endpoints' handshakes made zcrypto overrun the timeout (possibly hostile) and were abandoned: " +
		"e0.example (192.0.2.0), e1.example (192.0.2.1), e2.example (192.0.2.2), e3.example (192.0.2.3), e4.example (192.0.2.4) and 3 more; " +
		"1 other endpoint had zcrypto probes declined while they ran, and may show NOT_ASSESSED instead of a verdict " +
		"(its error says \"too many abandoned zcrypto handshakes\"): scan it again without the endpoints named to assess it, " +
		"or use --show-unassessed to see it in the table"
	if got != want {
		t.Errorf("Warning() =\n%q\nwant\n%q", got, want)
	}
}

// Add reports the first endpoint with declined zcrypto probes, once, for
// the warning given while the run goes on.
func TestZcryptoTallyReportsTheFirstDeclined(t *testing.T) {
	var z ZcryptoTally
	for i, tc := range []struct {
		z    model.ZcryptoCutShort
		want bool
	}{{abandoned, false}, {model.ZcryptoCutShort{}, false}, {declined, true}, {declined, false}} {
		if got := z.Add(cutShort("a.example", "192.0.2.1", 443, model.TierGood, tc.z)); got != tc.want {
			t.Errorf("Add #%d (%+v) = %v, want %v", i, tc.z, got, tc.want)
		}
	}
}

// The table counts them under the summary, shown or not.
func TestTableCountsZcryptoCutShort(t *testing.T) {
	var buf bytes.Buffer
	w := NewTable(&buf, TableOptions{HideUnassessedEnumerated: true})
	hidden := cutShort("a.example", "192.0.2.1", 443, model.TierNotAssessed, declined)
	hidden.Source = model.SourceSubfinder
	for _, r := range []model.Result{
		cutShort("evil.example", "192.0.2.66", 443, model.TierNotAssessed, abandoned),
		cutShort("evil2.example", "192.0.2.67", 443, model.TierNotAssessed, abandoned),
		hidden,
		cutShort("b.example", "192.0.2.2", 443, model.TierNotAssessed, declined),
		res("c.example", "192.0.2.3", 443, model.TierUpgrade, "x"),
	} {
		if err := w.Write(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(Finish{}); err != nil {
		t.Fatal(err)
	}
	want := "\n2 endpoints' handshakes made zcrypto overrun the timeout (possibly hostile) and were abandoned; " +
		"2 other endpoints had zcrypto probes declined while they ran, and may show NOT_ASSESSED instead of a verdict " +
		"(details: error in JSON Lines and the CSV)\n"
	if out := buf.String(); !strings.Contains(out, want) {
		t.Errorf("table lacks %q:\n%s", want, out)
	}
	buf.Reset()
	w = NewTable(&buf, TableOptions{})
	_ = w.Write(res("c.example", "192.0.2.3", 443, model.TierUpgrade, "x"))
	_ = w.Flush(Finish{})
	if out := buf.String(); strings.Contains(out, "zcrypto") {
		t.Errorf("table mentions zcrypto with nothing cut short:\n%s", out)
	}
}
