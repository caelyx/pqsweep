// Package extool is the plumbing pqsweep shares between the external tools
// it runs (subfinder, dnsx, naabu and openssl): a process group that
// cancelling can kill whole, and a bounded record of what a tool wrote to
// stderr.
package extool

import (
	"time"
	"unicode/utf8"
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
