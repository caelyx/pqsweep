package discover

// Shared plumbing for the external-tool adapters (subfinder.go, dnsx.go,
// naabu.go): finding a binary, running it with cancellation that reaches
// its children, and streaming its JSON Lines output.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/target"
)

// Name is a host name found by enumeration.
type Name struct {
	Host   string       // normalised A-label form
	Source model.Source // the enumerator
}

// Enumerator finds subdomains of a domain.
type Enumerator interface {
	Enumerate(ctx context.Context, domain string) ([]Name, error)
}

// Multi runs several enumerators and merges their names; the first
// enumerator to find a name is its source.
type Multi []Enumerator

// Enumerate runs each enumerator in turn.
func (m Multi) Enumerate(ctx context.Context, domain string) ([]Name, error) {
	var out []Name
	seen := map[string]bool{}
	for _, e := range m {
		names, err := e.Enumerate(ctx, domain)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			if !seen[n.Host] {
				seen[n.Host] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// ToolOptions is what the external tools take from the command line.
type ToolOptions struct {
	Wordlist  string       // --wordlist, for dnsx
	Resolvers []string     // DNS servers for dnsx, as ip:port
	Rate      float64      // --rate: dnsx queries per second (0: dnsx's default)
	Warn      func(string) // receives warnings for the operator; may be nil
}

// EnumeratorFor returns subfinder, plus dnsx brute-forcing with --active.
func EnumeratorFor(active bool, o ToolOptions) Enumerator {
	sub := Subfinder{Warn: o.Warn}
	if active {
		return Multi{sub, DNSX{Wordlist: o.Wordlist, Resolvers: o.Resolvers, Rate: o.Rate, Warn: o.Warn}}
	}
	return sub
}

// ErrNotInstalled matches (with errors.Is) the error for a missing tool.
var ErrNotInstalled = errors.New("not installed")

type notInstalledError struct{ msg string }

func (e notInstalledError) Error() string        { return e.msg }
func (e notInstalledError) Is(target error) bool { return target == ErrNotInstalled }

// lookTool finds a tool's binary: path if given, otherwise name on PATH.
func lookTool(path, name, hint string) (string, error) {
	if path == "" {
		path = name
	}
	bin, err := exec.LookPath(path)
	if err != nil {
		return "", notInstalledError{fmt.Sprintf("%s isn't installed or isn't on PATH; %s", name, hint)}
	}
	return bin, nil
}

// noUpdateCheck is passed to every tool on every run: without it each
// invocation (for naabu, one per port) calls api.pdtm.sh with the OS,
// architecture, tool version and a machine-id hash.
const noUpdateCheck = "-duc"

// toolWaitDelay bounds how long a cancelled tool's output may hold us.
const toolWaitDelay = 2 * time.Second

// runTool runs an external tool, passing each line of its standard output
// to onLine as it arrives (lines may be any length); onLine reports whether
// it could read the line. Cancelling ctx kills the tool's whole process
// group, so a child process can't keep it alive. A failure includes the end
// of the tool's stderr. If the tool succeeds but printed lines onLine
// couldn't read, that is an error too: the output format isn't the one the
// adapter was written for, so whatever was read can't be trusted.
//
// A tool can exit 0 having only written a warning (dnsx does when every
// query failed), so on success whatever it wrote to stderr goes to warn.
func runTool(ctx context.Context, path, name, hint string, warn func(string), onLine func([]byte) bool, args ...string) error {
	bin, err := lookTool(path, name, hint)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = toolProcAttr()
	cmd.Cancel = func() error { return killGroup(cmd.Process.Pid) }
	cmd.WaitDelay = toolWaitDelay
	stderr := &tailBuffer{max: 2048}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	// The parent-death signal (procattr_linux.go) is tied to the thread
	// that starts the child, so stay on it until the child is done.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%s couldn't start: %w", name, err)
	}
	br := bufio.NewReader(stdout)
	unread, sample := 0, ""
	for {
		line, rerr := br.ReadBytes('\n')
		if l := bytes.TrimSpace(line); len(l) > 0 && !onLine(l) {
			if unread++; unread == 1 {
				sample = sanitise(string(l[:min(len(l), 4*sampleLen)]), sampleLen)
			}
		}
		if rerr != nil {
			break
		}
	}
	if err := cmd.Wait(); err != nil {
		msg := fmt.Sprintf("%s failed: %v", name, err)
		if ctx.Err() != nil {
			msg = fmt.Sprintf("%s stopped: %v", name, ctx.Err())
		}
		if said := stderrSummary(stderr.String(), failureLines); said != "" {
			msg += ": " + said
		}
		return errors.New(msg)
	}
	if said := stderrSummary(stderr.String(), warningLines); said != "" && warn != nil {
		warn(name + " reported: " + said)
	}
	if unread > 0 {
		lines := "1 line"
		if unread > 1 {
			lines = fmt.Sprintf("%d lines", unread)
		}
		return fmt.Errorf("%s printed %s that pqsweep couldn't read as its JSON output, so its results can't be trusted (has its output format changed?); the first was: %s",
			name, lines, sample)
	}
	return nil
}

// How many of the last lines of a tool's stderr are passed on: with a
// warning after a successful run, and when the tool failed.
const (
	warningLines = 3
	failureLines = 8
)

// stderrSummary is the last maxLines lines of a tool's stderr, sanitised
// and joined into one line, for a warning or an error message.
func stderrSummary(text string, maxLines int) string {
	const maxLine = 200
	var lines []string
	for l := range strings.SplitSeq(text, "\n") {
		if l = strings.TrimSpace(sanitise(strings.TrimSpace(l), maxLine)); l != "" && l != "…" {
			lines = append(lines, l)
		}
	}
	if len(lines) > maxLines {
		lines = append([]string{"…"}, lines[len(lines)-maxLines:]...)
	}
	return strings.Join(lines, " / ")
}

// sampleLen is how much of an unreadable line an error quotes.
const sampleLen = 120

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	buf []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		for over < len(t.buf) && !utf8.RuneStart(t.buf[over]) {
			over++ // don't start the tail in the middle of a character
		}
		t.buf = append([]byte("…"), t.buf[over:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(t.buf) }

// nameCollector turns JSON Lines with a "host" field (subfinder and dnsx)
// into normalised, de-duplicated Names. Only plain host names at or under
// the enumerated domain are kept: the tools are third parties, and what
// pqsweep resolves and probes is its own decision. With
// requireAnswer, a record counts only if it carries an A, AAAA or CNAME
// answer: dnsx emits a line for every word it tried.
type nameCollector struct {
	source        model.Source
	domain        string // the enumerated domain
	requireAnswer bool
	names         []Name
	seen          map[string]bool
	dropped       int    // names outside the domain, or not host names
	sample        string // the first of them
}

func newNameCollector(source model.Source, domain string, requireAnswer bool) *nameCollector {
	return &nameCollector{
		source:        source,
		domain:        strings.ToLower(strings.TrimSuffix(domain, ".")),
		requireAnswer: requireAnswer,
		seen:          map[string]bool{},
	}
}

// add reads one line; it reports false for a line that isn't a JSON object
// with a "host".
func (c *nameCollector) add(line []byte) bool {
	var rec struct {
		Host  string   `json:"host"`
		A     []string `json:"a"`
		AAAA  []string `json:"aaaa"`
		CNAME []string `json:"cname"`
	}
	if json.Unmarshal(line, &rec) != nil || rec.Host == "" {
		return false
	}
	if c.requireAnswer && len(rec.A)+len(rec.AAAA)+len(rec.CNAME) == 0 {
		return true
	}
	t, err := target.Parse(strings.TrimPrefix(rec.Host, "*."))
	if err != nil || t.Kind == model.KindAddrs || t.Port != 0 || !underDomain(t.Name, c.domain) {
		if c.dropped++; c.dropped == 1 {
			c.sample = rec.Host
		}
		return true
	}
	if !c.seen[t.Name] {
		c.seen[t.Name] = true
		c.names = append(c.names, Name{Host: t.Name, Source: c.source})
	}
	return true
}

// report warns about dropped names, if there were any. The sample is made
// safe by sanitise alone: quoting it with %q as well would escape the
// escapes.
func (c *nameCollector) report(warn func(string)) {
	if c.dropped > 0 && warn != nil {
		warn(fmt.Sprintf("dropped %d of %s's results: not host names under %s (the first was \"%s\")",
			c.dropped, c.source, c.domain, sanitise(c.sample, 80)))
	}
}

// underDomain reports whether name (normalised) is domain or ends in
// ".domain": a match on a label boundary, so evil-example.org is not
// under example.org.
func underDomain(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// colourCode matches a terminal colour (SGR) sequence. The tools colour
// their level tags; that is decoration, and is dropped.
var colourCode = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// sanitise makes a tool's text safe to print on a terminal: colour codes
// are removed, every other control or display-altering character becomes a
// visible escape (model.SafeText, the one sanitiser), and at most max
// characters are kept.
func sanitise(s string, max int) string {
	safe := []rune(model.SafeText(colourCode.ReplaceAllString(s, "")))
	if len(safe) > max {
		return string(safe[:max]) + "…"
	}
	return string(safe)
}
