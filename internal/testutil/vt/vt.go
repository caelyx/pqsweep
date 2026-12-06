// Package vt replays terminal output for tests: it applies the few control
// sequences pqsweep's live view uses and returns what the screen shows.
package vt

import (
	"strconv"
	"strings"
)

// Render returns the visible lines after writing s to an empty terminal
// with an unlimited height. It handles CR, LF (as CR LF, like a terminal
// in its usual mode), cursor up (CSI n A), erase in line (CSI K) and erase
// below (CSI J); colour (CSI m) and other sequences are ignored. Trailing
// spaces and trailing empty lines are dropped.
func Render(s string) []string {
	lines := [][]rune{{}}
	row, col := 0, 0
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		switch r := rs[i]; {
		case r == '\r':
			col = 0
		case r == '\n':
			row, col = row+1, 0
			if row == len(lines) {
				lines = append(lines, []rune{})
			}
		case r == 0x1b && i+1 < len(rs) && rs[i+1] == '[':
			j := i + 2
			for j < len(rs) && (rs[j] >= '0' && rs[j] <= '9' || rs[j] == ';') {
				j++
			}
			if j == len(rs) {
				return finish(lines)
			}
			n, err := strconv.Atoi(string(rs[i+2 : j]))
			if err != nil {
				n = 1
			}
			switch rs[j] {
			case 'A':
				row = max(0, row-n)
			case 'K':
				lines[row] = lines[row][:min(col, len(lines[row]))]
			case 'J':
				lines[row] = lines[row][:min(col, len(lines[row]))]
				lines = lines[:row+1]
			}
			i = j
		default:
			for len(lines[row]) <= col {
				lines[row] = append(lines[row], ' ')
			}
			lines[row][col] = r
			col++
		}
	}
	return finish(lines)
}

func finish(lines [][]rune) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = strings.TrimRight(string(l), " ")
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}
