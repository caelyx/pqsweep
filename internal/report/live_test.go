package report

import (
	"bytes"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/testutil/vt"
)

// testLive is a Live on a w×h terminal with a clock the test moves.
func testLive(w, h int, colour bool) (*Live, *bytes.Buffer, func(time.Duration)) {
	var buf bytes.Buffer
	now := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	l := NewLive(&buf, LiveOptions{
		Colour: colour,
		Size:   func() (int, int) { return w, h },
		Now:    func() time.Time { return now },
	})
	return l, &buf, func(d time.Duration) { now = now.Add(d) }
}

func TestLiveShowsAssessedResultsAboveTheBar(t *testing.T) {
	l, buf, advance := testLive(80, 24, false)
	buf.WriteString("$ pqsweep domain:example.com\n") // already on screen
	l.Start(10)
	advance(6 * time.Second)
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred (X25519MLKEM768)"))
	l.Add(res("gone.example.com", "", 443, model.TierNotAssessed, "NXDOMAIN"))
	l.Add(res("api.example.com", "203.0.113.2", 8443, model.TierUpgrade, "Max TLS 1.2"))
	screen := vt.Render(buf.String())
	if len(screen) != 5 || screen[0] != "$ pqsweep domain:example.com" {
		t.Fatalf("screen:\n%s", strings.Join(screen, "\n"))
	}
	if screen[1] != "  www.example.com       GOOD         PQ preferred (X25519MLKEM768)" ||
		screen[2] != "  api.example.com:8443  UPGRADE      Max TLS 1.2" {
		t.Errorf("rows:\n%s\n%s", screen[1], screen[2])
	}
	if screen[3] != "  1 GOOD · 0 RECONFIGURE · 1 UPGRADE · 1 not assessed" {
		t.Errorf("tally %q", screen[3])
	}
	bar := regexp.MustCompile(`^\[=+> +\]  30%   3/10  elapsed 0:06  ~14 s left$`)
	if !bar.MatchString(screen[4]) || len([]rune(screen[4])) > 77 {
		t.Errorf("bar %q", screen[4])
	}
}

// The bar keeps its width as the estimate appears and the counts and
// clock gain digits.
func TestLiveBarKeepsItsWidth(t *testing.T) {
	end := func(done int, after time.Duration) int {
		l, buf, advance := testLive(80, 24, false)
		l.Start(10)
		advance(after)
		for range done {
			l.Add(res("gone.example.com", "", 443, model.TierNotAssessed, "NXDOMAIN"))
		}
		s := vt.Render(buf.String())
		return strings.Index(s[len(s)-1], "]")
	}
	first := end(0, 0)
	for _, c := range []struct {
		done  int
		after time.Duration
	}{{9, 6 * time.Second}, {10, 10 * time.Minute}, {10, 2 * time.Hour}} {
		if got := end(c.done, c.after); got != first {
			t.Errorf("%d done after %v: bar ends at %d, want %d", c.done, c.after, got, first)
		}
	}
}

func TestLiveTimeLeftIsRounded(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{{14 * time.Second, "~14 s left"}, {70 * time.Second, "~1 min left"}, {29*time.Minute + 40*time.Second, "~30 min left"},
		{2*time.Hour + 14*time.Minute + 50*time.Second, "~2 h 15 min left"}} {
		if got := timeLeft(c.d); got != c.want {
			t.Errorf("timeLeft(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}

// After Ctrl-C the bar stops promising to finish the sweep.
func TestLiveInterruptedReplacesTheEstimate(t *testing.T) {
	l, buf, advance := testLive(80, 24, false)
	l.Start(10)
	advance(5 * time.Second)
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred"))
	l.Interrupted()
	s := vt.Render(buf.String())
	if last := s[len(s)-1]; !strings.HasSuffix(last, "elapsed 0:05  stopping") || strings.Contains(last, "left") {
		t.Errorf("status %q", last)
	}
}

// A long stage label is cut, not the clock.
func TestLiveSpinnerKeepsItsClock(t *testing.T) {
	l, buf, advance := testLive(40, 24, false)
	advance(23 * time.Second)
	l.Stage("enumerating subdomains of a-very-long-domain-name.example.com")
	if s := vt.Render(buf.String()); len(s) != 1 || !strings.HasSuffix(s[0], "… elapsed 0:23") || len([]rune(s[0])) > 37 {
		t.Errorf("stage %q", s)
	}
}

func TestLiveWindowKeepsTheNewestAtTheBottom(t *testing.T) {
	l, buf, _ := testLive(80, 10, false) // window: 10*2/3 - 2 = 4 rows, then the tally and the bar
	l.Start(8)
	for _, h := range []string{"h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7"} {
		l.Add(res(h+".example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred"))
	}
	screen := vt.Render(buf.String())
	if len(screen) != 6 || !strings.HasPrefix(screen[0], "  h4.") || !strings.HasPrefix(screen[3], "  h7.") || !strings.Contains(screen[5], "100%  8/8") {
		t.Errorf("screen:\n%s", strings.Join(screen, "\n"))
	}
}

func TestLiveLinesNeverWrap(t *testing.T) {
	l, buf, _ := testLive(40, 24, false)
	l.Start(1)
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierReconfigure, "PQ supported (SecP256r1MLKEM768) but browser-like clients get X25519"))
	for _, line := range vt.Render(buf.String()) {
		if n := len([]rune(line)); n > 37 {
			t.Errorf("%d characters: %q", n, line)
		}
	}
	if s := vt.Render(buf.String()); len(s) != 3 || !strings.HasSuffix(s[0], "…") {
		t.Errorf("row not shortened with …: %q", s[0])
	}
}

func TestLiveLogsPrintAboveAndStopErases(t *testing.T) {
	l, buf, _ := testLive(80, 24, false)
	buf.WriteString("$ pqsweep example.com\n")
	l.Start(2)
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred"))
	l.Write([]byte("pqsweep: warning: interrupted\n"))
	l.Add(res("api.example.com", "203.0.113.2", 443, model.TierGood, "PQ preferred"))
	screen := vt.Render(buf.String())
	if len(screen) != 6 || screen[1] != "pqsweep: warning: interrupted" || !strings.HasPrefix(screen[3], "  api.") {
		t.Errorf("during the run:\n%s", strings.Join(screen, "\n"))
	}
	l.Stop()
	if screen := vt.Render(buf.String()); strings.Join(screen, "\n") != "$ pqsweep example.com\npqsweep: warning: interrupted" {
		t.Errorf("after Stop:\n%s", strings.Join(screen, "\n"))
	}
	// After Stop, writes pass straight through and nothing is redrawn.
	n := buf.Len()
	l.Write([]byte("pqsweep: done\n"))
	if got := buf.String()[n:]; got != "pqsweep: done\n" {
		t.Errorf("after Stop wrote %q", got)
	}
}

func TestLiveStagesShowASpinnerThenTheBar(t *testing.T) {
	l, buf, advance := testLive(80, 24, false)
	advance(23 * time.Second)
	l.Stage("enumerating subdomains of example.com")
	screen := vt.Render(buf.String())
	if len(screen) != 1 || !regexp.MustCompile(`^. enumerating subdomains of example\.com … elapsed 0:23$`).MatchString(screen[0]) {
		t.Errorf("stage: %q", screen)
	}
	l.Start(5)
	screen = vt.Render(buf.String())
	if len(screen) != 1 || !strings.Contains(screen[0], "  0%  0/5  elapsed 0:23  estimating time left") {
		t.Errorf("bar: %q", screen)
	}
}

func TestLiveColoursTheTier(t *testing.T) {
	l, buf, _ := testLive(80, 24, true)
	l.Start(1)
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred"))
	if !strings.Contains(buf.String(), "\x1b[32mGOOD") {
		t.Errorf("no colour: %q", buf.String())
	}
}

func TestNilLiveIsANoOp(t *testing.T) {
	var l *Live
	l.Stage("x")
	l.Start(1)
	l.Add(model.Result{})
	l.Stop()
}

// syncBuffer is a bytes.Buffer safe for the redraw goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}

// The redraw timer keeps elapsed time moving, and stops with Stop.
func TestLiveRedrawsOnATimerUntilStopped(t *testing.T) {
	var buf syncBuffer
	l := NewLive(&buf, LiveOptions{Size: func() (int, int) { return 80, 24 }, Tick: 5 * time.Millisecond})
	l.Start(1)
	start := buf.Len()
	deadline := time.Now().Add(2 * time.Second)
	for buf.Len() == start && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if buf.Len() == start {
		t.Fatal("no redraw on the timer")
	}
	l.Stop()
	n := buf.Len()
	time.Sleep(30 * time.Millisecond)
	if buf.Len() != n {
		t.Error("redrawn after Stop")
	}
}

// A terminal that reports no size (some pseudo-terminals say 0×0) is
// treated as 80×24.
func TestLiveUnknownSizeIs80By24(t *testing.T) {
	l, buf, _ := testLive(0, 0, false)
	l.Start(10)
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred"))
	screen := vt.Render(buf.String())
	if len(screen) != 3 || !strings.HasSuffix(screen[2], "estimating time left") || len([]rune(screen[2])) < 70 {
		t.Errorf("screen %q", screen)
	}
}

// Edge cases of the live view.

func TestLiveTimeLeftDoesNotOverflow(t *testing.T) {
	l, buf, advance := testLive(80, 24, false)
	l.Start(2_000_000)
	advance(3 * time.Hour)
	for range 500_000 {
		l.done++
	}
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred"))
	if s := vt.Render(buf.String()); !strings.HasSuffix(s[len(s)-1], "~9 h 0 min left") {
		t.Errorf("status %q", s[len(s)-1])
	}
}

// The last line leaves room for the terminal's "^C" echo, so it can't wrap
// and push the frame down.
func TestLiveStatusLeavesRoomForAnEcho(t *testing.T) {
	l, buf, _ := testLive(80, 24, false)
	l.Start(10)
	l.Stage("x")
	for _, line := range vt.Render(buf.String()) {
		if n := len([]rune(line)); n > 77 {
			t.Errorf("%d columns: %q", n, line)
		}
	}
}

func TestLiveDrawsNothingOnAVeryNarrowTerminal(t *testing.T) {
	l, buf, _ := testLive(12, 24, false)
	l.Start(10)
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred"))
	if buf.Len() != 0 {
		t.Errorf("drew %q", buf.String())
	}
}

// With a redraw timer, a burst of log lines (-v) doesn't redraw the frame
// for each one.
func TestLiveBatchesRedrawsAfterLogLines(t *testing.T) {
	var buf bytes.Buffer
	now := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	l := NewLive(&buf, LiveOptions{Size: func() (int, int) { return 80, 24 }, Now: func() time.Time { return now }, Tick: time.Hour})
	defer l.Stop()
	l.Start(10)
	for range 50 {
		l.Write([]byte("pqsweep: debug: something\n"))
	}
	if n := strings.Count(buf.String(), "elapsed"); n > 2 {
		t.Errorf("frame drawn %d times for 50 log lines", n)
	}
	if !slicesEqualTail(vt.Render(buf.String()), "pqsweep: debug: something") {
		t.Errorf("log lines lost")
	}
}

func slicesEqualTail(lines []string, want string) bool {
	n := 0
	for _, l := range lines {
		if l == want {
			n++
		}
	}
	return n == 50
}

func TestLiveNilWriteAndDoubleStopAreSafe(t *testing.T) {
	var l *Live
	if _, err := l.Write([]byte("x\n")); err != nil {
		t.Error(err)
	}
	live := NewLive(&bytes.Buffer{}, LiveOptions{Tick: time.Millisecond})
	done := make(chan struct{})
	go func() { live.Stop(); close(done) }()
	live.Stop()
	<-done
}

func TestLiveEnabled(t *testing.T) {
	env := func(term string) func(string) string {
		return func(k string) string { return map[string]string{"TERM": term}[k] }
	}
	for _, c := range []struct {
		name                        string
		stderrTTY, stdoutTTY, quiet bool
		noProgress                  bool
		format                      Format
		term                        string
		want                        bool
	}{
		{"table on a terminal", true, true, false, false, FormatTable, "xterm", true},
		{"output redirected", true, false, false, false, FormatJSONL, "xterm", true},
		{"stderr redirected", false, true, false, false, FormatTable, "xterm", false},
		{"JSON Lines to the terminal", true, true, false, false, FormatJSONL, "xterm", false},
		{"CSV to the terminal", true, true, false, false, FormatCSV, "xterm", false},
		{"-q", true, true, true, false, FormatTable, "xterm", false},
		{"--no-progress", true, true, false, true, FormatTable, "xterm", false},
		{"TERM=dumb", true, true, false, false, FormatTable, "dumb", false},
	} {
		if got := LiveEnabled(c.stderrTTY, c.stdoutTTY, c.format, c.quiet, c.noProgress, env(c.term)); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Records held back for the shared-certificate check count as done on the
// bar, and the tally says how many are waiting, so a held group neither
// stalls the bar nor shows a verdict early.
func TestLiveCountsHeldRecords(t *testing.T) {
	l, buf, advance := testLive(80, 24, false)
	l.Start(10)
	advance(6 * time.Second)
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierGood, "PQ preferred (X25519MLKEM768)"))
	l.Held(4)
	screen := vt.Render(buf.String())
	last := screen[len(screen)-1]
	if tally := screen[len(screen)-2]; tally != "  1 GOOD · 0 RECONFIGURE · 0 UPGRADE · 0 not assessed · 4 held back" {
		t.Errorf("tally %q", tally)
	}
	if !strings.Contains(last, "  50%   5/10") {
		t.Errorf("bar %q; want 5 of 10 done", last)
	}
	l.Held(0)
	l.Add(res("a.example.com", "203.0.113.1", 443, model.TierGood, "x"))
	screen = vt.Render(buf.String())
	if tally := screen[len(screen)-2]; strings.Contains(tally, "held") {
		t.Errorf("tally %q still mentions held records", tally)
	}
}

// Expect changes the total when held records are replaced by a different
// number (--verify-dns), so done never runs past it.
func TestLiveExpectChangesTheTotal(t *testing.T) {
	l, buf, _ := testLive(80, 24, false)
	l.Start(10)
	l.Held(4)
	l.Held(0)
	l.Expect(-2)
	l.Add(res("www.example.com", "203.0.113.1", 443, model.TierGood, "x"))
	screen := vt.Render(buf.String())
	if last := screen[len(screen)-1]; !strings.Contains(last, "1/8") {
		t.Errorf("bar %q; want 1 of 8 done", last)
	}
}
