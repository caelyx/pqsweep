package report

import (
	"strings"
	"unicode"

	"github.com/caelyx/pqsweep/internal/model"
)

// Fitting the table to a terminal. All of
// it applies only when TableOptions.Width is set, which the command does
// only when standard output is a terminal.

// displayWidth is the number of terminal columns s takes: two for East
// Asian wide and fullwidth characters, none for combining marks, one for
// everything else. Host names are ASCII and the assessment's own text is
// ASCII plus "—", "·" and "…"; a reason can also quote an error, which is
// where anything else would come from.
func displayWidth(s string) int {
	n := 0
	for _, r := range s {
		n += runeColumns(r)
	}
	return n
}

func runeColumns(r rune) int {
	switch {
	case r < 0x300:
		return 1
	case unicode.In(r, unicode.Mn, unicode.Me):
		return 0
	case r >= 0x1100 && r <= 0x115f, // Hangul Jamo
		r >= 0x2e80 && r <= 0xa4cf && r != 0x303f,              // CJK, kana, Yi
		r >= 0xac00 && r <= 0xd7a3,                             // Hangul syllables
		r >= 0xf900 && r <= 0xfaff,                             // CJK compatibility ideographs
		r >= 0xfe30 && r <= 0xfe6f,                             // CJK compatibility forms
		r >= 0xff00 && r <= 0xff60, r >= 0xffe0 && r <= 0xffe6, // fullwidth forms
		r >= 0x1f300 && r <= 0x1faff, // pictographs
		r >= 0x20000 && r <= 0x3fffd: // CJK extensions
		return 2
	}
	return 1
}

// cutToWidth shortens s to at most n columns, ending with "…" if it was
// cut. With no room for even one character and the ellipsis it returns "".
func cutToWidth(s string, n int) (out string, cut bool) {
	if displayWidth(s) <= n {
		return s, false
	}
	if n < 2 {
		return "", true
	}
	w := 0
	for i, r := range s {
		if w += runeColumns(r); w > n-1 {
			return strings.TrimRight(s[:i], " ") + "…", true
		}
	}
	return s, false
}

// wrapText breaks s between words into lines of at most width columns;
// lines after the first begin with indent. A word wider than the line is
// kept whole.
func wrapText(s string, width int, indent string) []string {
	var lines []string
	line := ""
	for _, w := range strings.Fields(s) {
		switch {
		case line == "" || line == indent:
			line += w
		case displayWidth(line)+1+displayWidth(w) <= width:
			line += " " + w
		default:
			lines = append(lines, line)
			line = indent + w
		}
	}
	return append(lines, line)
}

// word is one unbreakable piece of the summary line (it may contain
// spaces), in a tier's colour if painted.
type word struct {
	text    string
	tier    model.Tier
	painted bool
}

func plainWords(s string) []word {
	var ws []word
	for _, f := range strings.Fields(s) {
		ws = append(ws, word{text: f})
	}
	return ws
}

// wrapWords lays words out in lines of at most width columns, later lines
// indented, and colours each run of words of one tier as a unit, so no
// colour is left open at the end of a line.
func wrapWords(ws []word, width int, indent string, colour bool) []string {
	var lines []string
	var line []word
	used := 0
	flush := func() {
		var b strings.Builder
		if len(lines) > 0 {
			b.WriteString(indent)
		}
		for i := 0; i < len(line); {
			j := i + 1
			for j < len(line) && line[j].painted == line[i].painted && line[j].tier == line[i].tier {
				j++
			}
			texts := make([]string, 0, j-i)
			for _, w := range line[i:j] {
				texts = append(texts, w.text)
			}
			run := strings.Join(texts, " ")
			if i > 0 {
				b.WriteString(" ")
			}
			if line[i].painted {
				run = paint(colour, line[i].tier, run)
			}
			b.WriteString(run)
			i = j
		}
		lines = append(lines, b.String())
		line, used = nil, displayWidth(indent)
	}
	for _, w := range ws {
		if len(line) > 0 && used+1+displayWidth(w.text) > width {
			flush()
		}
		if len(line) > 0 {
			used++
		}
		line = append(line, w)
		used += displayWidth(w.text)
	}
	if len(line) > 0 {
		flush()
	}
	return lines
}
