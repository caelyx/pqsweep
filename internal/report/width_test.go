package report

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
)

// fitted renders tableResults for a terminal width columns wide.
func fitted(t *testing.T, o TableOptions, rs []model.Result) string {
	t.Helper()
	var buf bytes.Buffer
	writeAll(t, NewTable(&buf, o), rs, 41*time.Second)
	return buf.String()
}

var sgr = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// On a terminal the table fits its width: no line reaches
// the last column, the host and verdict columns are whole, and a reason
// that doesn't fit ends in an ellipsis.
func TestTableFitsTheTerminalWidth(t *testing.T) {
	out := fitted(t, TableOptions{Width: 80}, tableResults())
	checkGolden(t, "table_80.golden", out)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	for _, l := range lines {
		if n := len([]rune(l)); n > 79 {
			t.Errorf("line is %d columns, want at most 79: %q", n, l)
		}
	}
	for _, want := range []string{
		"www.example.com       GOOD         PQ preferred (X25519MLKEM768); classical al…\n",                   // cut, with the ellipsis
		"legacy.example.com    UPGRADE      Max TLS 1.2, so PQ is impossible — upgrade…\n",                    // no space before the ellipsis
		"old.example.com       NOT_ASSESSED timeout: no TCP connection\n",                                     // fits: untouched
		"\nSummary: 1 GOOD · 2 RECONFIGURE · 3 UPGRADE · 1 NOT_ASSESSED (1 timeout)\n  (7 endpoints, 41 s)\n", // wrapped between counts
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fitted table lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "\n(reasons are cut to fit the terminal; widen it, or use --csv FILE or --format\n jsonl for the full text)\n") {
		t.Errorf("no note that reasons were cut:\n%s", out)
	}
}

// Width 0 means standard output isn't a terminal: nothing is cut or
// wrapped, so pipes and files get the full text.
func TestTableIsNotFittedWithoutAWidth(t *testing.T) {
	var want bytes.Buffer
	writeAll(t, NewTable(&want, TableOptions{}), tableResults(), 41*time.Second)
	if got := fitted(t, TableOptions{Width: 0}, tableResults()); got != want.String() || strings.Contains(got, "…") {
		t.Errorf("unfitted table changed:\n%s", got)
	}
	// A wide terminal changes nothing either, and adds no note.
	if got := fitted(t, TableOptions{Width: 400}, tableResults()); got != want.String() {
		t.Errorf("table at 400 columns differs from the unfitted one:\n%s", got)
	}
}

// Colour doesn't change the layout, and every colour run ends on its line.
func TestFittedTableWithColour(t *testing.T) {
	plain := fitted(t, TableOptions{Width: 80}, tableResults())
	coloured := fitted(t, TableOptions{Width: 80, Colour: true}, tableResults())
	if got := sgr.ReplaceAllString(coloured, ""); got != plain {
		t.Errorf("coloured table without its colour codes:\n%s\nwant:\n%s", got, plain)
	}
	for _, l := range strings.Split(coloured, "\n") {
		if strings.Count(l, "\x1b[")%2 != 0 || (strings.Contains(l, "\x1b[") && !strings.Contains(l, "\x1b[0m")) {
			t.Errorf("colour isn't closed on its line: %q", l)
		}
	}
	if !strings.Contains(coloured, "\x1b[2m1 NOT_ASSESSED (1 timeout)\x1b[0m\n  (7 endpoints") {
		t.Errorf("summary colours:\n%q", coloured)
	}
}

// The host and verdict are never cut, however narrow the terminal; the
// reason gives way, and a long summary breaks between words.
func TestFittedTableOnANarrowTerminal(t *testing.T) {
	long := observed("a-rather-long-host-name.department.example.com", "203.0.113.10", 8443, seen{defaultGroup: "X25519", maxVersion: "1.3"})
	rs := []model.Result{long,
		unassessed("gone.example.com", "", 443, model.StatusNXDomain, model.CauseNone),
		unassessed("", "203.0.113.7", 443, model.StatusClosed, model.CauseNone),
		unassessed("", "203.0.113.8", 443, model.StatusNoTLS, model.CauseNone),
		unassessed("", "203.0.113.9", 443, model.StatusHandshakeFailed, model.CauseNone)}
	for _, width := range []int{20, 40, 62, 70} {
		out := fitted(t, TableOptions{Width: width, QuickNote: "quick: TLS 1.0/1.1 and unneeded groups not checked"}, rs)
		if !strings.Contains(out, "a-rather-long-host-name.department.example.com:8443  UPGRADE") {
			t.Errorf("width %d: host or verdict cut:\n%s", width, out)
		}
		// The rows share the widest host's column, which here is wider than
		// some of these terminals: they can't fit and aren't cut. Everything
		// under the table fits, down to the width of its longest count.
		_, under, _ := strings.Cut(out, "\n\n")
		var words []string
		for _, l := range strings.Split(strings.TrimSuffix(under, "\n"), "\n") {
			if n := len([]rune(l)); n > max(width-1, len("  1 handshake failed,")) {
				t.Errorf("width %d: line is %d columns: %q", width, n, l)
			}
			words = append(words, strings.Fields(l)...)
		}
		want := "Summary (quick: TLS 1.0/1.1 and unneeded groups not checked): 0 GOOD · 0 RECONFIGURE · 1 UPGRADE · 4 NOT_ASSESSED (1 NXDOMAIN, 1 closed, 1 handshake failed, 1 no TLS) (5 endpoints, 41 s)"
		if got := strings.Join(words, " "); !strings.HasPrefix(got, want) {
			t.Errorf("width %d: summary words = %q, want them whole and in order: %q", width, got, want)
		}
	}
}

// Width is measured in terminal columns: a wide character takes two, a
// combining mark none.
func TestFittedReasonCountsColumnsNotBytes(t *testing.T) {
	r := res("h.example.com", "203.0.113.1", 443, model.TierUpgrade, strings.Repeat("東京", 40))
	line := strings.Split(fitted(t, TableOptions{Width: 60}, []model.Result{r}), "\n")[1]
	if w := displayWidth(line); w > 59 || w < 57 || !strings.HasSuffix(line, "…") {
		t.Errorf("wide text: line takes %d columns: %q", w, line)
	}
	r = res("h.example.com", "203.0.113.1", 443, model.TierUpgrade, strings.Repeat("e\u0301", 30)+" end")
	line = strings.Split(fitted(t, TableOptions{Width: 70}, []model.Result{r}), "\n")[1]
	if !strings.HasSuffix(line, " end") {
		t.Errorf("combining marks counted as columns: %q", line)
	}
}

func TestDisplayWidth(t *testing.T) {
	for s, want := range map[string]int{"": 0, "abc": 3, "— · …": 5, "東京": 4, "e\u0301": 1, "한글": 4, "ｆｕｌｌ": 8} {
		if got := displayWidth(s); got != want {
			t.Errorf("displayWidth(%q) = %d, want %d", s, got, want)
		}
	}
}

// Characters Unicode gives an East Asian Width of W (wide) take two
// columns wherever they are, not only in the CJK blocks: emoji in the
// symbol blocks, enclosed ideographs, Tangut, kana supplements.
func TestDisplayWidthOfWideCharactersOutsideTheCJKBlocks(t *testing.T) {
	for _, r := range []rune{0x231A, 0x2614, 0x26A1, 0x2705, 0x1F004, 0x1F201, 0x17000, 0x1B000, 0x3000} {
		if got := displayWidth(string(r)); got != 2 {
			t.Errorf("displayWidth(%U %q) = %d, want 2", r, r, got)
		}
	}
	for _, r := range []rune{0x2122, 0x2190, 0x25B6, 0x303F, 0xFF61} { // narrow or neutral
		if got := displayWidth(string(r)); got != 1 {
			t.Errorf("displayWidth(%U %q) = %d, want 1", r, r, got)
		}
	}
}

func TestWrapText(t *testing.T) {
	got := wrapText("(2 unassessed endpoints found by enumeration aren't shown; use --show-unassessed to list them)", 40, " ")
	want := []string{"(2 unassessed endpoints found by", " enumeration aren't shown; use", " --show-unassessed to list them)"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("wrapText:\n%s", strings.Join(got, "\n"))
	}
	if got := wrapText("short", 40, " "); len(got) != 1 || got[0] != "short" {
		t.Errorf("wrapText(short) = %q", got)
	}
	// A word longer than the line is kept whole rather than broken.
	if got := wrapText("see averyveryverylongword here", 10, ""); strings.Join(got, "|") != "see|averyveryverylongword|here" {
		t.Errorf("long word: %q", got)
	}
}
