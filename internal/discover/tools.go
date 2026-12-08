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
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/caelyx/pqsweep/internal/extool"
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

// tempList writes lines to a new temporary file, readable only by the
// user, and returns its absolute path; the caller removes it. A tool given
// this path can only read it as the file it is.
func tempList(pattern string, lines []string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	w := bufio.NewWriter(f)
	for _, l := range lines {
		w.WriteString(l + "\n")
	}
	path, aerr := filepath.Abs(f.Name())
	if err := errors.Join(w.Flush(), f.Close(), aerr); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return path, nil
}

// noUpdateCheck is passed to every tool on every run: without it each
// invocation (for naabu, one per port) calls api.pdtm.sh with the OS,
// architecture, tool version and a machine-id hash.
const noUpdateCheck = "-duc"

// noCloudUpload is added to every tool's environment, overriding any
// setting inherited from pqsweep's: naabu (v2.8.0) uploads its results to
// ProjectDiscovery's cloud when ENABLE_CLOUD_UPLOAD is true.
const noCloudUpload = "ENABLE_CLOUD_UPLOAD=false"

// runTool runs an external tool, passing each line of its standard output
// to onLine as it arrives (lines up to maxLineLen long; a longer one counts
// as unreadable); onLine reports whether it could read the line. Cancelling
// ctx kills the tool's whole process group, so a child process can't keep
// it alive. A failure includes the end of the tool's stderr. If the tool
// succeeds but printed lines onLine couldn't read, that is an error too:
// the output format isn't the one the adapter was written for, so whatever
// was read can't be trusted.
//
// A tool can exit 0 having only written a warning (dnsx does when every
// query failed), so on success whatever it wrote to stderr goes to warn.
func runTool(ctx context.Context, path, name, hint string, warn func(string), onLine func([]byte) bool, args ...string) error {
	bin, err := lookTool(path, name, hint)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), noCloudUpload) // the last setting of a variable wins
	cmd.SysProcAttr = extool.ProcAttr()
	cmd.Cancel = func() error { return extool.KillGroup(cmd.Process.Pid) }
	cmd.WaitDelay = extool.WaitDelay
	stderr := &extool.TailBuffer{Max: 2048}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	// The parent-death signal (extool.ProcAttr, on Linux) is tied to the thread
	// that starts the child, so stay on it until the child is done.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%s couldn't start: %w", name, err)
	}
	br := bufio.NewReader(stdout)
	unread, sample := 0, ""
	var line []byte
	overlong := false
	for {
		chunk, rerr := br.ReadSlice('\n')
		if len(line)+len(chunk) > maxLineLen {
			overlong = true // keep reading to the end of the line, but not keeping it
		} else if !overlong {
			line = append(line, chunk...)
		}
		if rerr == bufio.ErrBufferFull {
			continue
		}
		if l := bytes.TrimSpace(line); overlong || len(l) > 0 && !onLine(l) {
			if unread++; unread == 1 {
				sample = extool.Sanitise(string(l[:min(len(l), 4*sampleLen)]), sampleLen)
			}
		}
		line, overlong = line[:0], false
		if rerr != nil {
			break
		}
	}
	if err := cmd.Wait(); err != nil {
		msg := fmt.Sprintf("%s failed: %v", name, err)
		if ctx.Err() != nil {
			msg = fmt.Sprintf("%s stopped: %v", name, ctx.Err())
		}
		if said := extool.StderrSummary(stderr.String(), failureLines); said != "" {
			msg += ": " + said
		}
		return errors.New(msg)
	}
	if said := extool.StderrSummary(stderr.String(), warningLines); said != "" && warn != nil {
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

// maxLineLen caps a line of a tool's output: a longer one is counted as
// unreadable rather than held in memory. Records are far shorter, though
// one tens of kilobytes long is still read.
const maxLineLen = 1 << 20

// sampleLen is how much of an unreadable line an error quotes.
const sampleLen = 120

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
			c.dropped, c.source, c.domain, extool.Sanitise(c.sample, 80)))
	}
}

// underDomain reports whether name (normalised) is domain or ends in
// ".domain": a match on a label boundary, so evil-example.org is not
// under example.org.
func underDomain(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}
