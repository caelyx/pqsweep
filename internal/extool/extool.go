// Package extool is the plumbing pqsweep shares between the external tools
// it runs (subfinder, dnsx, naabu and openssl): a process group that
// cancelling can kill whole, and a bounded record of what a tool wrote to
// stderr.
package extool

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/caelyx/pqsweep/internal/model"
)

// WaitDelay bounds how long a cancelled tool's output may hold pqsweep up
// once the tool has been killed (exec.Cmd.WaitDelay).
const WaitDelay = 2 * time.Second

// TailBuffer keeps the last Max bytes written to it, cut on a character
// boundary and marked with "…" when anything was dropped.
type TailBuffer struct {
	buf []byte
	Max int
}

func (t *TailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.Max; over > 0 {
		for over < len(t.buf) && !utf8.RuneStart(t.buf[over]) {
			over++ // don't start the tail in the middle of a character
		}
		t.buf = append([]byte("…"), t.buf[over:]...)
	}
	return len(p), nil
}

func (t *TailBuffer) String() string { return string(t.buf) }

// StderrSummary is the last maxLines lines of a tool's stderr, sanitised
// (Sanitise) and joined into one line, for a warning or an error message.
func StderrSummary(text string, maxLines int) string {
	const maxLine = 200
	var lines []string
	for l := range strings.SplitSeq(text, "\n") {
		if l = strings.TrimSpace(Sanitise(strings.TrimSpace(l), maxLine)); l != "" && l != "…" {
			lines = append(lines, l)
		}
	}
	if len(lines) > maxLines {
		lines = append([]string{"…"}, lines[len(lines)-maxLines:]...)
	}
	return strings.Join(lines, " / ")
}

// colourCode matches a terminal colour (SGR) sequence. The tools colour
// their level tags; that is decoration, and is dropped.
var colourCode = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// Sanitise makes a tool's text safe to print on a terminal: colour codes
// are removed, every other control or display-altering character becomes a
// visible escape (model.SafeText, the one sanitiser), and at most max
// characters are kept.
func Sanitise(s string, max int) string {
	safe := []rune(model.SafeText(colourCode.ReplaceAllString(s, "")))
	if len(safe) > max {
		return string(safe[:max]) + "…"
	}
	return string(safe)
}
