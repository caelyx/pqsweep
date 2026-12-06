package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/testutil/vt"
)

// A run that stops during enumeration erases the spinner before the table
// is printed. stdout and stderr share one terminal here.
func TestEarlyStopErasesTheSpinnerBeforeTheTable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "subfinder"), []byte("#!/bin/sh\nsleep 0.3\necho boom >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	// One terminal for both streams. Writing the table is slow, so the
	// redraw timer (100 ms) fires while it's being written.
	term := &sharedTerminal{}
	stdout := writerFunc(func(p []byte) (int, error) {
		time.Sleep(250 * time.Millisecond)
		return term.Write(p)
	})
	code := run(context.Background(), []string{"--colour", "never", "--scope", scopeFile, "domain:example.test"}, strings.NewReader(""), stdout, term,
		func(k string) string { return map[string]string{"NO_COLOR": "1"}[k] }, terminals{stdout: true, stderr: true})
	screen := vt.Render(term.String())
	for _, line := range screen {
		if strings.Contains(line, "enumerating subdomains of example.test …") {
			t.Errorf("exit %d; spinner left on screen:\n%s", code, strings.Join(screen, "\n"))
			break
		}
	}
	if !strings.Contains(strings.Join(screen, "\n"), "\nHOST") && !strings.HasPrefix(strings.Join(screen, "\n"), "HOST") {
		t.Errorf("table header not on its own line (exit %d):\n%s", code, strings.Join(screen, "\n"))
	}
}

type sharedTerminal struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *sharedTerminal) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *sharedTerminal) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
