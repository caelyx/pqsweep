// Package opensslchain is the --openssl cross-check: for each endpoint
// pqsweep probed successfully, it runs `openssl s_client -showcerts`
// against the same address and port, reads the certificates the server
// sent, and compares them with what pqsweep's own handshake was sent.
//
// It is an independent TLS client and an independent reader of the wire
// format. It confirms what was served, nothing more: like pqsweep, openssl
// shows only the certificates the server sent. Neither fetches missing
// certificates, consults a root store or builds the path Chrome would. So
// it can't confirm a finding about a key that wasn't sent (the inferred
// root), only that both tools read the same certificates the same way.
//
// Nothing here changes a verdict: the cross-check only adds
// model.Result.OpenSSLChain and counts its connection in Probes.
package opensslchain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/caelyx/pqsweep/internal/extool"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

// DefaultCandidates are where Find looks for openssl, in order: Homebrew's
// (Apple Silicon, then Intel Macs), then PATH, then the system's. On macOS
// the system's /usr/bin/openssl is LibreSSL; Homebrew's is OpenSSL.
var DefaultCandidates = []string{"/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "openssl", "/usr/bin/openssl"}

// Tool is the openssl binary the cross-check runs.
type Tool struct {
	Path    string // as run
	Version string // the first line of `openssl version`, made safe to print
}

// versionTimeout bounds `openssl version`.
const versionTimeout = 5 * time.Second

// Find returns the first of candidates that is an executable file (a bare
// name is looked up on PATH), with its version. If that binary can't
// report its version, that is an error: another candidate isn't tried, so
// the binary used is always the first one there.
func Find(ctx context.Context, candidates []string) (Tool, error) {
	for _, c := range candidates {
		bin, err := exec.LookPath(c)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, versionTimeout)
		defer cancel()
		stdout, err := run(ctx, bin, 4<<10, "version")
		if err != nil {
			return Tool{}, fmt.Errorf("--openssl: %s couldn't report its version: %s", bin, failure(ctx, err, versionTimeout))
		}
		first, _, _ := strings.Cut(strings.TrimSpace(string(stdout)), "\n")
		version := extool.Sanitise(strings.TrimSpace(first), 120)
		if version == "" {
			version = "unknown version"
		}
		return Tool{Path: bin, Version: version}, nil
	}
	return Tool{}, fmt.Errorf("--openssl: openssl isn't installed; looked for %s (the first of them on PATH, for a bare name)",
		strings.Join(candidates, ", "))
}

// Options configures a Checker. Zero durations take probe's defaults.
type Options struct {
	Tool             Tool
	ConnectTimeout   time.Duration // --connect-timeout
	HandshakeTimeout time.Duration // --timeout
	// Wait and Acquire gate openssl's connection as probe.Options' gate
	// every other: the --rate limit and the --per-host cap. Nil means no
	// limit.
	Wait    func(ctx context.Context) error
	Acquire func(ctx context.Context, ip netip.Addr) (release func(), err error)
	// MaxOutput caps how much of openssl's standard output is read
	// (default 1 MiB): a hostile server can send a huge chain.
	MaxOutput int
}

// Checker runs the cross-check.
type Checker struct{ o Options }

// New returns a Checker.
func New(o Options) *Checker {
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = probe.DefaultConnectTimeout
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = probe.DefaultHandshakeTimeout
	}
	if o.MaxOutput <= 0 {
		o.MaxOutput = 1 << 20
	}
	return &Checker{o: o}
}

// deadline is how long one openssl run may take: it has no portable
// connect timeout, so the connection and the handshake share one, plus a
// second to start the process.
func (c *Checker) deadline() time.Duration {
	return c.o.ConnectTimeout + c.o.HandshakeTimeout + time.Second
}

// Check cross-checks r, the record of pqsweep's probe of ep, and returns
// it with OpenSSLChain set and openssl's connection counted in Probes and
// DurationMS. A record whose probe didn't complete (status other than ok)
// is returned unchanged. Nothing else in r changes, whatever openssl does.
func (c *Checker) Check(ctx context.Context, ep model.Endpoint, r model.Result) model.Result {
	if r.Status != model.StatusOK {
		return r
	}
	start := time.Now()
	oc := &model.OpenSSLChain{Tool: c.o.Tool.Version, ToolPath: c.o.Tool.Path}
	r.OpenSSLChain = oc
	fail := func(msg string) model.Result {
		oc.Result, oc.Error = model.OpenSSLFailed, &msg
		r.DurationMS += time.Since(start).Milliseconds()
		return r
	}
	args, err := arguments(ep)
	if err != nil {
		return fail(err.Error())
	}
	if ctx.Err() != nil { // the run was interrupted: start nothing new
		return fail("interrupted")
	}
	if c.o.Wait != nil {
		if err := c.o.Wait(ctx); err != nil {
			return fail("interrupted")
		}
	}
	if c.o.Acquire != nil {
		release, err := c.o.Acquire(ctx, ep.IP)
		if err != nil {
			return fail("interrupted")
		}
		defer release()
	}
	runCtx, cancel := context.WithTimeout(ctx, c.deadline())
	defer cancel()
	r.Probes++ // openssl connects (or tries to) from here on
	stdout, err := run(runCtx, c.o.Tool.Path, c.o.MaxOutput, args...)
	var exited exitError
	if err != nil && !errors.As(err, &exited) {
		if ctx.Err() != nil {
			return fail("interrupted")
		}
		return fail(failure(runCtx, err, c.deadline()))
	}
	// openssl exits with an error when the server refuses the rest of the
	// handshake, for example because it wants a client certificate. It
	// has printed the chain it was sent by then, and that chain counts.
	chain, perr := certificates(stdout)
	switch {
	case perr != nil && err != nil:
		return fail(err.Error()) // the exit status says more
	case perr != nil:
		return fail(perr.Error())
	}
	compare(oc, r, chain)
	r.DurationMS += time.Since(start).Milliseconds()
	return r
}

// arguments is openssl's command line for ep. The address goes in -host
// and -port: LibreSSL's s_client splits -connect at its last colon and
// doesn't accept the [addr]:port form OpenSSL needs for IPv6. (OpenSSL's
// help says "Use -connect instead" for -host and -port, but 3.x still
// accepts them; the real-openssl tests would show it if that changed.) Neither
// sends SNI for an address unless -servername is given, which it is only
// when pqsweep sent SNI, and only for a plain DNS name, so nothing
// server- or DNS-supplied that starts with "-" can reach openssl as an
// option.
func arguments(ep model.Endpoint) ([]string, error) {
	if !ep.IP.IsValid() || ep.IP.Zone() != "" {
		return nil, errors.New("not run: openssl is given only plain addresses, and this one has a zone")
	}
	args := []string{"s_client", "-host", ep.IP.String(), "-port", strconv.Itoa(int(ep.Port)), "-showcerts"}
	if ep.SNI != "" {
		if !validDNSName(ep.SNI) {
			return nil, errors.New("not run: the server name is not a valid DNS name, so it isn't passed to openssl")
		}
		args = append(args, "-servername", ep.SNI)
	}
	return args, nil
}

// validDNSName reports whether s is a plain host name: dot-separated
// labels of 1 to 63 letters, digits and hyphens, not starting or ending
// with a hyphen, 253 characters at most. Underscores are refused as
// LibreSSL refuses them in SNI: s_client would then stop before
// connecting.
func validDNSName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-') {
				return false
			}
		}
	}
	return true
}

// errTooMuchOutput is run's error when the tool printed more than it may.
type errTooMuchOutput struct{ max int }

func (e errTooMuchOutput) Error() string {
	return "openssl printed more than " + byteSize(e.max) + "; it was stopped"
}

func byteSize(n int) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return strconv.Itoa(n>>20) + " MiB"
	}
	if n >= 1<<10 && n%(1<<10) == 0 {
		return strconv.Itoa(n>>10) + " KiB"
	}
	return strconv.Itoa(n) + " bytes"
}

// exitError is run's error when the tool exited unsuccessfully: the end
// of what it wrote to stderr, and how it ended.
type exitError struct {
	err    *exec.ExitError
	stderr string
}

func (e exitError) Error() string {
	var msg string
	if ws, ok := e.err.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		msg = "openssl was killed by a signal (" + ws.Signal().String() + ")"
	} else {
		msg = "openssl exited with status " + strconv.Itoa(e.err.ExitCode())
	}
	if said := extool.StderrSummary(e.stderr, 3); said != "" {
		msg += ": " + said
	}
	return msg
}

// run runs bin with args, no shell and an empty standard input (so
// s_client ends once the handshake is done), and returns its standard
// output, also with an exitError when the tool exited unsuccessfully. It
// reads at most max bytes of it: past that, the tool is killed and run
// fails. Cancelling ctx kills the tool's whole process group.
func run(ctx context.Context, bin string, max int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = nil // /dev/null
	cmd.SysProcAttr = extool.ProcAttr()
	cmd.Cancel = func() error { return extool.KillGroup(cmd.Process.Pid) }
	cmd.WaitDelay = extool.WaitDelay
	stdout := &capped{max: max, over: cancel}
	stderr := &extool.TailBuffer{Max: 2048}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// The parent-death signal (extool.ProcAttr, on Linux) is tied to the
	// thread that starts the child, so stay on it until the child is done.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("openssl couldn't start: %w", err)
	}
	err := cmd.Wait()
	if stdout.exceeded() {
		return nil, errTooMuchOutput{max}
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ctx.Err() == nil {
			return stdout.bytes(), exitError{ee, stderr.String()}
		}
		return nil, err
	}
	return stdout.bytes(), nil
}

// failure describes a failed run: the deadline if it passed, otherwise
// the run's own error.
func failure(ctx context.Context, err error, deadline time.Duration) string {
	var big errTooMuchOutput
	if !errors.As(err, &big) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "openssl didn't finish within " + deadline.String()
	}
	return err.Error()
}

// capped keeps up to max bytes written to it; past that it keeps nothing
// more and calls over, once.
type capped struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	max  int
	full bool
	over func()
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.full {
		return len(p), nil
	}
	if c.buf.Len()+len(p) > c.max {
		c.full = true
		c.over()
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}

func (c *capped) exceeded() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.full }
func (c *capped) bytes() []byte  { c.mu.Lock(); defer c.mu.Unlock(); return c.buf.Bytes() }

// certificates reads the CERTIFICATE PEM blocks in the chain section of
// openssl's output (chainSection), in order, at most probe.MaxChainCerts
// of them. Everything else, including the names openssl prints in its own
// format (which differs between OpenSSL and LibreSSL), is ignored.
func certificates(out []byte) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	section := chainSection(out)
	for len(chain) < probe.MaxChainCerts {
		var block *pem.Block
		block, section = pem.Decode(section)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("openssl printed a certificate that couldn't be parsed: %v", err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, errors.New("openssl's output had no certificates")
	}
	return chain, nil
}

// chainSection is the part of s_client's output that holds the chain the
// server sent in the handshake: the lines after the first line that is
// exactly "Certificate chain", up to the next line that is exactly "---".
// OpenSSL and LibreSSL both print it so, as soon as the handshake is done.
// Nothing after it is read: s_client goes on to print whatever the server
// sends once the handshake is done, and certificates in that weren't
// served in the handshake. openssl escapes line breaks in the names it
// prints, so a name can't end the section early.
func chainSection(out []byte) []byte {
	var section []byte
	in := false
	for line := range bytes.Lines(out) {
		l := string(bytes.TrimRight(line, "\r\n"))
		switch {
		case !in:
			in = l == "Certificate chain"
		case l == "---":
			return section
		default:
			section = append(section, line...)
		}
	}
	return section
}

// maxName caps a subject or issuer as recorded, in bytes: names are
// server-supplied and can be kilobytes long. It is the probe's limit on
// the names it records from a certificate.
const maxName = 255

// compare fills oc from openssl's chain, against r, pqsweep's record.
func compare(oc *model.OpenSSLChain, r model.Result, chain []*x509.Certificate) {
	for _, c := range chain {
		oc.Certs = append(oc.Certs, model.ChainCert{
			Subject:      capName(c.Subject.String()),
			Issuer:       capName(c.Issuer.String()),
			PublicKeyAlg: probe.PublicKeyAlg(c),
			SignatureAlg: c.SignatureAlgorithm.String(),
			SHA256:       fingerprint(c),
		})
	}
	theirs := probe.ChainKeys(chain)
	match := model.ServerCertDifferent
	if fp := r.CertFingerprint(); fp != "" && fp == oc.Certs[0].SHA256 {
		match = model.ServerCertSame
	}
	ownKey := model.NotTested
	if r.CertFingerprint() != "" {
		ownKey = yesNo(r.CertKeys.LeafP256)
	}
	oc.ServerCert = &match
	oc.P256CA = &model.FindingPair{PQSweep: r.CertKeys.CA, OpenSSL: theirs.CA}
	oc.ServerKeyP256 = &model.KeyPair{PQSweep: ownKey, OpenSSL: yesNo(theirs.LeafP256)}
	switch {
	case match != model.ServerCertSame:
		oc.Result = model.OpenSSLDifferentCert
	case theirs == r.CertKeys:
		oc.Result = model.OpenSSLAgrees
	default:
		oc.Result = model.OpenSSLDisagrees
	}
}

// capName cuts s to at most maxName bytes and marks the cut with "…", as
// the probe cuts the names it records. It cuts before a character, not
// inside one, so valid UTF-8 stays valid.
func capName(s string) string {
	if len(s) <= maxName {
		return s
	}
	cut := maxName
	for cut > maxName-utf8.UTFMax && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func yesNo(b bool) model.TriState {
	if b {
		return model.Yes
	}
	return model.No
}
