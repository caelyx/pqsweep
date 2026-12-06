package report

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// Every log line passes through the handler, so it is where text echoed
// from the command line, DNS or a tool is made safe for the terminal.
func TestLogHandlerEscapesControlCharacters(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(NewLogHandler(&buf, slog.LevelInfo))
	log.Warn("tool said: \x1b]0;title\x07\x1b[2J\u202egood\r\nnews", "file", "a\x1bb")
	want := `pqsweep: warning: tool said: \x1b]0;title\x07\x1b[2J\u{202E}good\x0d\x0anews file=a\x1bb` + "\n"
	if buf.String() != want {
		t.Errorf("got  %q\nwant %q", buf.String(), want)
	}
	buf.Reset()
	log.Info("plain — text · stays")
	if got := strings.TrimSuffix(buf.String(), "\n"); got != "pqsweep: plain — text · stays" {
		t.Errorf("got %q", got)
	}
}
