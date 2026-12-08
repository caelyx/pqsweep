package report

import (
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
)

// LiveOptions configures the live view.
type LiveOptions struct {
	Colour bool
	AllIPs bool
	// Size returns the terminal's width and height; nil means 80×24.
	Size func() (width, height int)
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Tick is the redraw interval, which keeps the clock and spinner moving
	// and batches redraws. Zero redraws on every change instead (tests).
	Tick time.Duration
}

// LiveEnabled reports whether to show the live view: on a
// terminal's stderr, unless -q, --no-progress or TERM=dumb, or results
// stream to the same terminal (JSON Lines or CSV on a terminal stdout).
func LiveEnabled(stderrTTY, stdoutTTY bool, format Format, quiet, noProgress bool, getenv func(string) string) bool {
	return stderrTTY && !quiet && !noProgress && getenv("TERM") != "dumb" && (!stdoutTTY || format == FormatTable)
}

// Live is the progress display on a terminal's standard error: a window of the
// latest assessed results, newest at the bottom, then a line of running
// totals, then a status line. Before probing the status line is a spinner
// naming the stage; while probing it is a progress bar with the elapsed time
// and a rough estimate of the time left. Stop erases it, so only the final
// table remains.
//
// Live is also the writer for log messages while it runs: they print above
// the window. A nil *Live does nothing (and discards writes).
type Live struct {
	mu sync.Mutex
	w  io.Writer
	o  LiveOptions

	start, probeStart    time.Time
	stage                string
	probing, interrupted bool
	stopped              bool
	total, done          uint64
	held                 int // finished, but held back for the shared-certificate check
	tally                map[model.Tier]int
	recent               []model.Result // latest assessed results, oldest first
	hostWidth            int
	drawn                int    // lines of the frame now on screen
	lastFrame            string // what they say, to skip redraws that change nothing
	lastDraw             time.Time

	quit, finished chan struct{}
	stopOnce       sync.Once
}

const (
	liveKeep      = 200 // most rows kept for the window
	liveHostWidth = 40  // widest host column
	// liveMargin columns are left free at the right, so the terminal's
	// "^C" echo can't wrap the last line (which would push the frame down
	// a row) and an ambiguous-width character drawn double-width doesn't
	// either.
	liveMargin     = 3
	liveMinWidth   = 20 // narrower terminals get no live view
	estimatingText = "estimating time left"
)

var spinner = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

// NewLive starts a live view writing to w. Nothing is drawn until Stage or
// Start.
func NewLive(w io.Writer, o LiveOptions) *Live {
	if o.Size == nil {
		o.Size = func() (int, int) { return 80, 24 }
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	l := &Live{w: w, o: o, start: o.Now(), tally: map[model.Tier]int{}}
	if o.Tick > 0 {
		l.quit, l.finished = make(chan struct{}), make(chan struct{})
		go l.tick()
	}
	return l
}

func (l *Live) tick() {
	defer close(l.finished)
	t := time.NewTicker(l.o.Tick)
	defer t.Stop()
	for {
		select {
		case <-l.quit:
			return
		case <-t.C:
			l.mu.Lock()
			l.draw()
			l.mu.Unlock()
		}
	}
}

// Stage shows a spinner naming what pqsweep is doing before probing.
func (l *Live) Stage(label string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stage = label
	l.draw()
}

// Start switches to the progress bar for total endpoints.
func (l *Live) Start(total uint64) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.probing, l.total, l.probeStart = true, total, l.o.Now()
	l.draw()
}

// Interrupted replaces the time-left estimate: after Ctrl-C only the
// probes already running are finished.
func (l *Live) Interrupted() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.interrupted = true
	l.draw()
}

// Add counts a finished endpoint and, unless it is NOT_ASSESSED, adds it to
// the window.
func (l *Live) Add(r model.Result) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.done++
	l.tally[r.Assessment.Tier]++
	if r.Assessment.Tier != model.TierNotAssessed {
		if len(l.recent) == liveKeep {
			l.recent = l.recent[1:]
		}
		l.recent = append(l.recent, r)
		l.hostWidth = min(liveHostWidth, max(l.hostWidth, runeWidth(HostCell(r, l.o.AllIPs))))
	}
	if l.o.Tick == 0 {
		l.draw()
	}
}

// Held says how many finished endpoints are held back for the
// shared-certificate check: they count as done, and the tally says they
// are waiting, without a verdict.
func (l *Live) Held(n int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.held = n
	if l.o.Tick == 0 {
		l.draw()
	}
}

// Expect adds n (which may be negative) to the total: held records were
// replaced by a different number of records still to come.
func (l *Live) Expect(n int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if t := int64(l.total) + int64(n); t > 0 {
		l.total = uint64(t)
	} else {
		l.total = 0
	}
	if l.o.Tick == 0 {
		l.draw()
	}
}

// Write prints p (whole log lines) above the live view. With a redraw
// timer, a burst of lines (-v) doesn't redraw the frame after each one:
// the timer brings it back.
func (l *Live) Write(p []byte) (int, error) {
	if l == nil {
		return len(p), nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.erase()
	n, err := l.w.Write(p)
	if l.o.Tick == 0 || l.o.Now().Sub(l.lastDraw) >= l.o.Tick {
		l.draw()
	}
	return n, err
}

// Stop erases the live view and stops redrawing. Later writes pass
// straight through. It is safe to call more than once.
func (l *Live) Stop() {
	if l == nil {
		return
	}
	l.stopOnce.Do(func() {
		if l.quit != nil {
			close(l.quit)
			<-l.finished
		}
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	l.erase()
	l.stopped = true
}

// erase removes the frame, leaving the cursor where it began.
func (l *Live) erase() {
	if l.drawn == 0 {
		return
	}
	io.WriteString(l.w, "\r"+cursorUp(l.drawn-1)+"\x1b[J")
	l.drawn = 0
}

// draw replaces the frame in place, line by line, so it doesn't flicker,
// and skips the write when nothing on it changed.
func (l *Live) draw() {
	if l.stopped || (!l.probing && l.stage == "") {
		return
	}
	lines := l.frame()
	if len(lines) == 0 {
		l.erase()
		return
	}
	frame := strings.Join(lines, "\x1b[K\n") + "\x1b[K"
	if l.drawn == len(lines) && frame == l.lastFrame {
		return
	}
	var b strings.Builder
	if l.drawn > 0 {
		b.WriteString("\r" + cursorUp(l.drawn-1))
	}
	b.WriteString(frame)
	if len(lines) < l.drawn {
		b.WriteString("\x1b[J")
	}
	io.WriteString(l.w, b.String())
	l.drawn, l.lastFrame, l.lastDraw = len(lines), frame, l.o.Now()
}

func cursorUp(n int) string {
	if n <= 0 {
		return ""
	}
	return "\x1b[" + strconv.Itoa(n) + "A"
}

// frame is the window, the totals and the status line, each short enough
// that nothing wraps. It is empty on a terminal too narrow to draw on.
func (l *Live) frame() []string {
	width, height := l.o.Size()
	if width <= 0 || height <= 0 { // unknown (some pseudo-terminals say 0×0)
		width, height = 80, 24
	}
	if width < liveMinWidth {
		return nil
	}
	width -= liveMargin
	var lines []string
	if l.probing && l.done > 0 {
		rows := min(len(l.recent), max(0, height*2/3-2))
		for _, r := range l.recent[len(l.recent)-rows:] {
			lines = append(lines, l.row(r, width))
		}
		lines = append(lines, l.totals(width))
	}
	return append(lines, l.status(width))
}

// row is one window line: the table's host, tier and reason columns,
// indented, with the host column capped and the reason cut to fit.
func (l *Live) row(r model.Result, width int) string {
	host := "  " + truncateMiddle(HostCell(r, l.o.AllIPs), l.hostWidth)
	host += strings.Repeat(" ", max(0, l.hostWidth+4-runeWidth(host)))
	if runeWidth(host) >= width {
		return cutEnd(host, width)
	}
	tier := r.Assessment.Tier
	rest := string(tier) + strings.Repeat(" ", tierWidth-len(tier)) + r.Assessment.Reason
	return host + paint(l.o.Colour, tier, cutEnd(rest, width-runeWidth(host)))
}

// totals is the running count of each verdict, in the tier colours.
func (l *Live) totals(width int) string {
	var plain, painted []string
	for _, tier := range model.Tiers {
		part := fmt.Sprintf("%d %s", l.tally[tier], tier)
		if tier == model.TierNotAssessed {
			part = fmt.Sprintf("%d not assessed", l.tally[tier])
		}
		plain = append(plain, part)
		painted = append(painted, paint(l.o.Colour, tier, part))
	}
	if l.held > 0 {
		part := fmt.Sprintf("%d held back", l.held)
		plain, painted = append(plain, part), append(painted, part)
	}
	if line := "  " + strings.Join(plain, " · "); runeWidth(line) > width {
		return cutEnd(line, width)
	}
	return "  " + strings.Join(painted, " · ")
}

func (l *Live) status(width int) string {
	now := l.o.Now()
	elapsed := clock(now.Sub(l.start))
	if !l.probing {
		frame := spinner[int(now.Sub(l.start)/(100*time.Millisecond))%len(spinner)]
		tail := " … elapsed " + elapsed
		return cutEnd(string(frame)+" "+cutEnd(l.stage, width-2-runeWidth(tail))+tail, width)
	}
	done := l.done + uint64(l.held)
	pct := uint64(100)
	if l.total > 0 {
		pct = min(100, done*100/l.total)
	}
	left := estimatingText
	switch probing := now.Sub(l.probeStart); {
	case l.interrupted:
		left = "stopping"
	case done > 0 && probing >= 3*time.Second:
		remaining := float64(l.total - min(done, l.total))
		left = timeLeft(time.Duration(min(probing.Seconds()*remaining/float64(done), 1e6) * float64(time.Second)))
	}
	total := FormatCount(l.total)
	suffix := fmt.Sprintf(" %3d%%  %*s/%s  elapsed %s  %s", pct, runeWidth(total), FormatCount(done), total, elapsed, left)
	// Size the bar for the longest time-left text and an h:mm:ss clock, so
	// it keeps its width as they change.
	barWidth := width - runeWidth(suffix) + runeWidth(left) - len(estimatingText) + len(elapsed) - max(len(elapsed), len("0:00:00")) - 2
	if barWidth < 10 {
		return cutEnd(strings.TrimLeft(suffix, " "), width)
	}
	fill := barWidth * int(pct) / 100
	bar := strings.Repeat("=", fill)
	if fill > 0 && fill < barWidth {
		bar = bar[:fill-1] + ">"
	}
	return "[" + bar + strings.Repeat(" ", barWidth-fill) + "]" + suffix
}

// timeLeft rounds an estimate to what it's worth: seconds under a minute,
// then minutes, then hours and minutes.
func timeLeft(d time.Duration) string {
	switch mins := int(math.Round(d.Minutes())); {
	case d < 59*time.Second+500*time.Millisecond:
		return fmt.Sprintf("~%d s left", int(math.Round(d.Seconds())))
	case mins < 60:
		return fmt.Sprintf("~%d min left", mins)
	default:
		return fmt.Sprintf("~%d h %d min left", mins/60, mins%60)
	}
}

// clock formats a duration as m:ss, or h:mm:ss from an hour.
func clock(d time.Duration) string {
	s := max(0, int(d/time.Second))
	if s >= 3600 {
		return fmt.Sprintf("%d:%02d:%02d", s/3600, s/60%60, s%60)
	}
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}

// cutEnd shortens s to at most n characters, ending with "…" if cut.
func cutEnd(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	if n <= 0 {
		return ""
	}
	return string(runes[:n-1]) + "…"
}
