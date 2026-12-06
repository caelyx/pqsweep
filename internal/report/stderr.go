package report

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"

	"github.com/caelyx/pqsweep/internal/model"
)

// LogHandler is a plain slog.Handler for a command-line tool:
// "pqsweep: warning: message key=value".
type LogHandler struct {
	w     io.Writer
	level slog.Level
	mu    *sync.Mutex
	attrs []slog.Attr
}

// NewLogHandler logs records at level or above to w.
func NewLogHandler(w io.Writer, level slog.Level) *LogHandler {
	return &LogHandler{w: w, level: level, mu: &sync.Mutex{}}
}

func (h *LogHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level }

func (h *LogHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString("pqsweep: ")
	switch {
	case r.Level >= slog.LevelError:
		b.WriteString("error: ")
	case r.Level >= slog.LevelWarn:
		b.WriteString("warning: ")
	}
	// Messages echo what was typed, and what DNS and the tools said: all
	// of it goes to the terminal through here, made safe to print.
	b.WriteString(model.SafeText(r.Message))
	write := func(a slog.Attr) bool {
		b.WriteString(model.SafeText(fmt.Sprintf(" %s=%v", a.Key, a.Value)))
		return true
	}
	for _, a := range h.attrs {
		write(a)
	}
	r.Attrs(write)
	b.WriteString("\n")
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.w, b.String())
	return err
}

func (h *LogHandler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	c.attrs = append(append([]slog.Attr{}, h.attrs...), as...)
	return &c
}

// WithGroup ignores groups: pqsweep's messages are flat.
func (h *LogHandler) WithGroup(string) slog.Handler { return h }
