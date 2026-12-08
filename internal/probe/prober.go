// Package probe runs the per-endpoint probe sequence and records
// what it observes in a model.Result. It doesn't assess: classification and
// tiers come from internal/assess.
package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/caelyx/pqsweep/internal/model"
)

// Options configures a Prober. Zero durations take the defaults.
type Options struct {
	ConnectTimeout   time.Duration // default 2 s (--connect-timeout)
	HandshakeTimeout time.Duration // default 5 s (--timeout)
	MTLSRead         time.Duration // default 250 ms
	Quick            bool          // stop once the verdict is certain
	LegacyChecks     bool          // with Quick, still test TLS 1.1 and 1.0 (for --fail-on legacy)
	ParallelProbes   int           // stage-2 probes run at once for one endpoint (default 1)
	// Dial opens every TCP connection (a test seam; rate and per-host
	// limits are Wait and Acquire). Nil uses a plain net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Acquire, if set, is called before every new connection and blocks
	// until a connection to ip may be opened (the --per-host cap); the
	// release function is called when the attempt ends. Like Wait, it runs
	// before the connect timeout starts. Nil means no cap.
	Acquire func(ctx context.Context, ip netip.Addr) (release func(), err error)
	// Wait, if set, is called before every new connection and blocks until
	// it may proceed (the global --rate limit). It runs before the connect
	// timeout starts, so queuing never counts against --connect-timeout.
	Wait func(ctx context.Context) error
}

// Prober probes one endpoint, in three stages: P1/P1b; then the group and
// version probes, which don't depend on each other (one at a time unless
// Options.ParallelProbes > 1); then C and the summary.
type Prober interface {
	Probe(ctx context.Context, ep model.Endpoint) model.Result
}

// Defaults, used for zero Options and flag defaults.
const (
	DefaultConnectTimeout   = 2 * time.Second
	DefaultHandshakeTimeout = 5 * time.Second
	DefaultMTLSRead         = 250 * time.Millisecond
)

// New returns a Prober using crypto/tls, and zcrypto where the registry says.
func New(o Options) Prober { return newProber(o, engineFor) }

// newProber lets tests substitute engines at the adapter boundary.
func newProber(o Options, engines func(Engine) engine) *prober {
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = DefaultConnectTimeout
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if o.MTLSRead <= 0 {
		o.MTLSRead = DefaultMTLSRead
	}
	if o.Dial == nil {
		var d net.Dialer
		o.Dial = d.DialContext
	}
	return &prober{o: o, engines: engines}
}

type prober struct {
	o       Options
	engines func(Engine) engine
}

var versionKey = map[uint16]string{
	tls.VersionTLS13: "1.3",
	tls.VersionTLS12: "1.2",
	tls.VersionTLS11: "1.1",
	tls.VersionTLS10: "1.0",
}

// versionOrder is highest first; it decides max_version.
var versionOrder = []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}

// versionProbeSuites is what the version probes offer (the V probes):
// allCipherSuites, computed once.
var versionProbeSuites = allCipherSuites()

// allCipherSuites is every TLS ≤ 1.2 suite crypto/tls implements,
// including the ones it calls insecure.
func allCipherSuites() []uint16 {
	var ids []uint16
	for _, cs := range tls.CipherSuites() {
		ids = append(ids, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		ids = append(ids, cs.ID)
	}
	return ids
}

func (p *prober) Probe(ctx context.Context, ep model.Endpoint) model.Result {
	start := time.Now()
	s := &session{p: p, ctx: ctx, ep: ep, r: Blank(ep, start), onlyTimeouts: true}
	s.run()
	s.r.Probes = s.probes
	s.r.DurationMS = time.Since(start).Milliseconds()
	return s.r
}

// Blank is a Result for ep with every probe field "not_tested": the shape
// of every record, probed or not, so all records share one set of keys.
func Blank(ep model.Endpoint, start time.Time) model.Result {
	r := model.Result{
		Port:      int(ep.Port),
		ScannedAt: start,
		TLS: model.TLSInfo{
			Versions:    map[string]model.TriState{"ssl3": model.NotTested},
			ConfirmedBy: map[string]string{},
		},
		PQ: model.PQInfo{
			Groups:            map[string]model.TriState{},
			ConfirmedBy:       map[string]string{},
			ClassicalAccepted: model.NotTested,
		},
		Flags: model.Flags{
			LargeClientHelloIntolerance: model.NotTested,
			MTLSRequired:                model.NotTested,
			LegacyTLS:                   model.NotTested,
		},
	}
	if ep.IP.IsValid() { // an unresolved name has no address
		r.IP = ep.IP.String()
	}
	if ep.SNI != "" {
		sni := ep.SNI
		r.SNI = &sni
	}
	for _, k := range versionKey {
		r.TLS.Versions[k] = model.NotTested
	}
	for _, g := range PQGroups() {
		r.PQ.Groups[g.Name] = model.NotTested
	}
	return r
}

// session is the state of one endpoint's probe sequence.
type session struct {
	p   *prober
	ctx context.Context
	ep  model.Endpoint

	// mu guards the fields below whenever stage-2 probes may run on
	// several goroutines. Stages 1 and 3 run on the calling goroutine alone
	// and use them directly. Methods named *Locked expect mu held; try,
	// tls13Result, setVersion, setGroup, anyGroupYes and anyLowerVersion
	// take it themselves. p, ctx and ep never change.
	mu sync.Mutex
	// r is the record. Once r.Zcrypto.Abandoned is set, no further
	// zcrypto attempts are made: another would most likely cost as much
	// CPU.
	r model.Result

	probes        int
	anyAccepted   bool              // some attempt proved TLS parameters accepted
	onlyTimeouts  bool              // every failed attempt so far timed out
	lastErr       error             // the most recent attempt failure
	lastAlert     error             // the most recent alert received
	certRequested bool              // some attempt saw a CertificateRequest
	mtls          model.TriState    // "" until decided
	tls13Refused  bool              // a TLS 1.3-only attempt got protocol_version
	unsure        map[string]string // why each inconclusive probe was (label → cause)
	p1bAccepted   bool              // the classical fallback (P1b) was accepted
	p1Cause       string            // how the browser-like handshake failed, when it failed twice
	// oddRefusal: a version probe was refused with an alert that isn't a
	// refusal (see refusal), so it can't show classical key exchange
	// refused.
	oddRefusal bool
	// largerAnswered: a group probe with a ClientHello larger than the
	// browser-like one was answered (see reviewIntolerance).
	largerAnswered bool
}

// run is the probe sequence:
// P1/P1b first; then the group and version probes, which don't depend on
// each other (one at a time unless Options.ParallelProbes > 1: see
// runTasks); then a check of the intolerance conclusion against what they
// found, the C probe and the summary, which depend on their results.
func (s *session) run() {
	p1, negotiated, ok := s.browserLike()
	if !ok {
		return
	}
	s.runTasks(append(s.groupTasks(p1, negotiated), s.versionTasks(p1, negotiated)...))
	s.reviewIntolerance()
	s.classicalAcceptance(p1, negotiated)
	s.resolveTLS13()
	s.finish()
}

// runTasks runs the stage-2 tasks: in order on this goroutine by default,
// or with up to Options.ParallelProbes workers. Running them one at a time
// matters for the result: small devices often reset a second simultaneous
// connection, which leaves that probe inconclusive. A panic in a worker is
// re-raised here, where the pipeline recovers it.
func (s *session) runTasks(tasks []func()) {
	n := min(max(1, s.p.o.ParallelProbes), len(tasks))
	if n <= 1 {
		for _, task := range tasks {
			task()
		}
		return
	}
	queue := make(chan func(), len(tasks))
	for _, task := range tasks {
		queue <- task
	}
	close(queue)
	var (
		wg       sync.WaitGroup
		panicMu  sync.Mutex
		panicked any
	)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if v := recover(); v != nil {
					panicMu.Lock()
					if panicked == nil {
						panicked = v
					}
					panicMu.Unlock()
				}
			}()
			for task := range queue {
				task()
			}
		}()
	}
	wg.Wait()
	if panicked != nil {
		panic(panicked)
	}
}

// browserLike runs P1 and, if it is dropped, P1b. It returns P1's outcome,
// the version a browser-like (or fallback) client negotiated (0 if none),
// and whether probing should continue.
func (s *session) browserLike() (p1 outcome, negotiated uint16, ok bool) {
	r := &s.r
	p1, err := s.try(EngineStd, browserLikeAttempt)
	if err != nil {
		s.connectFailed(err)
		return p1, 0, false
	}
	switch {
	case p1.accepted():
		return s.browserLikeAccepted(p1)
	case p1.fail == failNotTLS:
		r.Status, r.Error = model.StatusNoTLS, errText(p1)
		return p1, 0, false
	case p1.fail == failAlert:
		// The server read the full ClientHello and rejected the offer:
		// keep probing.
		r.Flags.LargeClientHelloIntolerance = model.No
	case p1.fail != failClosed && p1.fail != failTimeout:
		// Some other failure: P1b is only for resets, EOFs and timeouts, so
		// this says nothing about ClientHello size.
		r.Flags.LargeClientHelloIntolerance = model.Inconclusive
	default:
		// Reset, EOF or timeout: retry with a small, classical ClientHello.
		fb, err := s.try(EngineStd, attempt{minVersion: tls.VersionTLS10, maxVersion: tls.VersionTLS13, groups: FallbackOffer})
		switch {
		case err == nil && fb.accepted():
			s.p1bAccepted = true
			// One failure may be a blip on the first connection. Only a
			// browser-like handshake that fails the same way again points
			// at the ClientHello's size.
			again, err := s.try(EngineStd, browserLikeAttempt)
			switch {
			case err == nil && again.accepted():
				return s.browserLikeAccepted(again)
			case err == nil && (again.fail == failClosed || again.fail == failTimeout):
				negotiated = fb.version
				r.Flags.LargeClientHelloIntolerance = model.Yes
				_, s.p1Cause = interpret(again, nil)
			default: // an alert, another error or no connection: the two attempts disagree
				negotiated = fb.version
				r.Flags.LargeClientHelloIntolerance = model.Inconclusive
				_, cause := interpret(p1, nil)
				s.noteUnsure(browserLikeLabel, cause)
			}
		case err == nil && fb.fail == failAlert:
			r.Flags.LargeClientHelloIntolerance = model.Inconclusive
		default:
			fbErr := err
			if fbErr == nil {
				fbErr = describeFailure(fb)
			}
			s.lastErr = fmt.Errorf("browser-like offer: %v; classical fallback: %v", describeFailure(p1), fbErr)
			s.finishFailed()
			return p1, 0, false
		}
	}
	if negotiated != 0 {
		s.setVersion(negotiated, model.Yes, EngineStd)
	}
	return p1, negotiated, true
}

// browserLikeAttempt is P1: the browser-like offer, any version.
var browserLikeAttempt = attempt{minVersion: tls.VersionTLS10, maxVersion: tls.VersionTLS13, groups: BrowserLikeOffer}

// browserLikeAccepted records an accepted browser-like handshake.
func (s *session) browserLikeAccepted(p1 outcome) (outcome, uint16, bool) {
	if p1.group != 0 {
		name := groupName(p1.group)
		s.r.PQ.DefaultGroup = &name
	}
	s.r.Flags.LargeClientHelloIntolerance = model.No
	s.setVersion(p1.version, model.Yes, EngineStd)
	return p1, p1.version, true
}

// reviewIntolerance withdraws a large-ClientHello conclusion that the group
// probes contradict: if a probe with a ClientHello larger than the
// browser-like one was answered (accepted, or refused with an alert), the
// path passes ClientHellos of that size, so size isn't why the browser-like
// handshake failed. Only probes that were sent count: groups set "no"
// because TLS 1.3 was ruled out say nothing about the path.
func (s *session) reviewIntolerance() {
	if s.r.Flags.LargeClientHelloIntolerance != model.Yes || !s.largerAnswered {
		return
	}
	s.r.Flags.LargeClientHelloIntolerance = model.Inconclusive
	s.noteUnsure(browserLikeLabel, s.p1Cause)
}

// groupTasks returns the PQ group probes as tasks, recording the results
// it already knows (P1's group; "no" for all when TLS 1.3 is ruled out)
// before returning. TLS 1.2 and earlier can't do PQ key exchange, so if
// the server chose a lower version the groups are "no" without probing.
//
// With --quick the groups are one sequential task that stops at
// the first supported group, because the others can't change the verdict;
// if P1 already got a PQ group, none run.
func (s *session) groupTasks(p1 outcome, negotiated uint16) []func() {
	if negotiated != 0 && negotiated < tls.VersionTLS13 {
		s.setVersion(tls.VersionTLS13, model.No, "")
		for _, g := range PQGroups() {
			s.setGroup(g, model.No)
		}
		return nil
	}
	var todo []Group
	for _, g := range PQGroups() {
		switch {
		case !g.Probe:
		case p1.ok && p1.group == g.ID:
			s.setGroup(g, model.Yes)
		default:
			todo = append(todo, g)
		}
	}
	if !s.p.o.Quick {
		tasks := make([]func(), len(todo))
		for i, g := range todo {
			tasks[i] = func() { s.probeGroup(g) }
		}
		return tasks
	}
	if p1.ok && isPQ(p1.group) {
		return nil // the others stay not_tested
	}
	return []func(){func() {
		for _, g := range todo {
			if s.anyGroupYes() {
				return
			}
			s.probeGroup(g)
		}
	}}
}

// probeGroup tests one PQ group with a TLS 1.3-only, single-group offer.
func (s *session) probeGroup(g Group) {
	o, err := s.try(g.Engine, attempt{minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, groups: []tls.CurveID{g.ID}})
	result := s.tls13Result(g.Name, o, err, g.Engine)
	if g.largerThanBrowserLike() && (result == model.Yes || result == model.No) {
		s.mu.Lock()
		s.largerAnswered = true
		s.mu.Unlock()
	}
	s.setGroup(g, result)
}

// anyGroupYes reports whether some PQ group is already known supported.
func (s *session) anyGroupYes() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.r.PQ.Groups {
		if t == model.Yes {
			return true
		}
	}
	return false
}

// versionTasks returns the TLS 1.2, 1.1 and 1.0 probes as tasks, skipping
// the version P1 already established. A handshake_failure or
// insufficient_security from crypto/tls is retried with zcrypto, which
// still offers some things crypto/tls has dropped, such as SHA-1 signatures
// in TLS 1.2. Neither engine offers finite-field DHE
// suites.
//
// With --quick lower versions are probed only when they can
// change the verdict: not at all if P1 (or P1b) negotiated TLS ≤ 1.2 or a
// classical TLS 1.3 group, or P1b was accepted, since the maximum version
// and classical acceptance are then known; otherwise one sequential task tries TLS 1.2,
// 1.1 and 1.0 in turn until one is accepted, which settles both exactly as
// a full scan would.
func (s *session) versionTasks(p1 outcome, negotiated uint16) []func() {
	var versions []uint16
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
		if v != negotiated {
			versions = append(versions, v)
		}
	}
	if !s.p.o.Quick || s.p.o.LegacyChecks {
		tasks := make([]func(), len(versions))
		for i, v := range versions {
			tasks[i] = func() { s.probeVersion(v) }
		}
		return tasks
	}
	if classicalKnown(p1, negotiated) || s.p1bAccepted {
		return nil
	}
	return []func(){func() {
		for _, v := range versions {
			if s.anyLowerVersion() {
				return
			}
			s.probeVersion(v)
		}
	}}
}

// probeVersion tests one TLS version, with the zcrypto V-fallback.
func (s *session) probeVersion(v uint16) {
	o, err := s.try(EngineStd, attempt{minVersion: v, maxVersion: v, suites: versionProbeSuites})
	result, cause := interpret(o, err)
	engine := EngineStd
	if err == nil && o.fail == failAlert && (o.alert == alertHandshakeFailure || o.alert == alertInsufficientSecurity) {
		zo, zerr := s.try(EngineZcrypto, attempt{minVersion: v, maxVersion: v})
		// Only an alert on the retry too keeps the "no"; if the retry
		// couldn't tell either way, the version is inconclusive.
		if result, cause = interpret(zo, zerr); result == model.Yes {
			engine = EngineZcrypto
		}
		o = zo
	}
	s.mu.Lock()
	if result == model.No && !refusal(o.alert) {
		s.oddRefusal = true
	}
	s.mu.Unlock()
	s.setVersion(v, result, engine)
	s.noteUnsure("TLS "+versionKey[v], cause)
}

// classicalKnown reports whether P1 or P1b already proved the maximum
// version and that classical key exchange is accepted: they negotiated
// TLS ≤ 1.2, or TLS 1.3 with a classical group (P1b offers only classical
// groups, so after P1b p1.group is 0 and counts as classical).
func classicalKnown(p1 outcome, negotiated uint16) bool {
	return negotiated != 0 && (negotiated < tls.VersionTLS13 || !isPQ(p1.group))
}

// classicalAcceptance decides whether classical key exchange is accepted.
// The C probe runs only while that is still unknown.
func (s *session) classicalAcceptance(p1 outcome, negotiated uint16) {
	r := &s.r
	switch {
	case s.p1bAccepted:
		// P1b offers only classical groups, so whatever the browser-like
		// retry then negotiated, classical key exchange was accepted.
		r.PQ.ClassicalAccepted = model.Yes
	case negotiated != 0 && !isPQ(p1.group) && p1.accepted():
		r.PQ.ClassicalAccepted = model.Yes // P1 got a classical group
	case s.anyLowerVersion():
		r.PQ.ClassicalAccepted = model.Yes // TLS ≤ 1.2 is classical by definition
	default:
		o, err := s.try(EngineStd, attempt{minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, groups: ClassicalOffer})
		result := s.tls13Result(classicalLabel, o, err, EngineStd)
		// "No" means every classical door was seen shut: C
		// refused, and TLS 1.2, 1.1 and 1.0 refused. A version probe that
		// was inconclusive or didn't run leaves it unknown.
		if result == model.No && !s.everyLowerVersionRefused() {
			result = model.Inconclusive
		}
		// And shut by a refusal. "No" here makes the endpoint PQ_ONLY, a
		// GOOD verdict, so an alert that doesn't mean the offer was
		// refused (internal_error, say) isn't enough.
		if result == model.No && (!refusal(o.alert) || s.oddRefusalSeen()) {
			result = model.Inconclusive
			s.noteUnsure(classicalLabel, causeOddAlert)
		}
		r.PQ.ClassicalAccepted = result
	}
}

// refusal reports whether alert is one RFC 8446 has a server send when it
// refuses the offer: handshake_failure or insufficient_security when it
// can't agree on parameters (§4.1.1), protocol_version when it doesn't
// support the versions offered (§4.2.1).
func refusal(alert uint8) bool {
	return alert == alertHandshakeFailure || alert == alertInsufficientSecurity || alert == alertProtocolVersion
}

func (s *session) oddRefusalSeen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.oddRefusal
}

// resolveTLS13 settles TLS 1.3 support when no probe established it.
func (s *session) resolveTLS13() {
	if s.r.TLS.Versions["1.3"] != model.NotTested {
		return
	}
	if s.tls13Refused {
		s.r.TLS.Versions["1.3"] = model.No
	} else {
		s.r.TLS.Versions["1.3"] = model.Inconclusive
	}
}

// try makes one attempt on a new connection. A non-nil error means the
// TCP connection couldn't be opened, or ctx ended while waiting for a host
// slot or the rate limiter.
//
// An attempt that isn't made (see declined) returns a failSkipped outcome
// and opens no connection.
func (s *session) try(e Engine, a attempt) (outcome, error) {
	if err := s.ctx.Err(); err != nil {
		return outcome{}, err
	}
	eng := s.p.engines(e)
	if why := s.declined(e, eng); why != nil {
		return outcome{fail: failSkipped, err: why}, nil
	}
	o := s.p.o
	// Take the per-host slot first, so a rate token isn't spent while
	// queued for it; both waits come before the connect timeout starts.
	if o.Acquire != nil {
		release, err := o.Acquire(s.ctx, s.ep.IP)
		if err != nil {
			return outcome{}, err
		}
		defer release() // after the connection is closed
	}
	if o.Wait != nil {
		if err := o.Wait(s.ctx); err != nil {
			return outcome{}, err
		}
	}
	dctx, cancel := context.WithTimeout(s.ctx, o.ConnectTimeout)
	conn, err := o.Dial(dctx, "tcp", s.ep.Addr().String())
	cancel()
	if err != nil {
		return outcome{}, err
	}
	defer conn.Close()
	a.mtlsRead = s.countAttempt()

	a.serverName = s.ep.SNI
	limit := o.HandshakeTimeout + a.mtlsRead
	conn.SetDeadline(time.Now().Add(limit))
	hctx, cancel := context.WithTimeout(s.ctx, limit)
	defer cancel()

	out := eng.handshake(hctx, conn, a)
	s.record(out)
	return out, nil
}

// declined returns why an attempt with engine e isn't made, or nil: a
// zcrypto handshake with this endpoint was already abandoned, or the
// engine itself declines (recorded in r.Zcrypto.Declined).
func (s *session) declined(e Engine, eng engine) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e == EngineZcrypto && s.r.Zcrypto.Abandoned {
		return errors.New(causeAfterAbandon)
	}
	if d, ok := eng.(decliner); ok {
		if err := d.decline(); err != nil {
			s.r.Zcrypto.Declined = true
			return err
		}
	}
	return nil
}

// countAttempt counts a connection and returns the mTLS read window to use
// (only until mTLS has been decided).
func (s *session) countAttempt() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.probes++
	if s.mtls == "" {
		return s.p.o.MTLSRead
	}
	return 0
}

// record observes an attempt's outcome under the lock.
func (s *session) record(o outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observeLocked(o)
}

// observeLocked records what every attempt can tell us, whatever its
// purpose. The caller holds s.mu.
func (s *session) observeLocked(o outcome) {
	if o.accepted() {
		s.anyAccepted = true
	} else {
		s.lastErr = describeFailure(o)
		if o.fail == failAlert {
			s.lastAlert = s.lastErr
		}
		if o.fail != failTimeout && o.fail != failAbandoned {
			s.onlyTimeouts = false
		}
		if o.fail == failAbandoned {
			s.r.Zcrypto.Abandoned = true
		}
	}
	if o.accepted() && s.r.Cert == nil && len(o.certs) > 0 {
		c := certInfo(o.certs[0])
		if s.ep.SNI != "" { // with no name sent, coverage doesn't apply
			covers := model.No
			if coversName(o.certs[0], s.ep.SNI) {
				covers = model.Yes
			}
			c.CoversName = &covers
		}
		s.r.Cert = &c
		s.r.CertKeys = certKeys(o.certs) // the same handshake's chain
	}
	if o.certRequested {
		s.certRequested = true
		if s.mtls == "" {
			switch {
			case o.ok && o.version == tls.VersionTLS13:
				s.mtls = model.No
				if o.postAlertSeen {
					s.mtls = model.Yes
				}
			case !o.ok && o.fail == failAlert:
				s.mtls = model.Yes // TLS ≤ 1.2: refused after asking for a certificate
			}
		}
	}
}

// tls13Result interprets a TLS 1.3-only attempt (a P-group or C probe),
// recording TLS 1.3 support or refusal, and why an inconclusive probe (named
// by label) was inconclusive, as side effects. It takes s.mu.
func (s *session) tls13Result(label string, o outcome, err error, e Engine) model.TriState {
	result, cause := interpret(o, err)
	s.noteUnsure(label, cause)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case result == model.Yes && s.r.TLS.Versions["1.3"] != model.Yes:
		s.setVersionLocked(tls.VersionTLS13, model.Yes, e)
	case result == model.No && o.alert == alertProtocolVersion:
		s.tls13Refused = true
	}
	return result
}

// Why a follow-up probe was inconclusive, as recorded in the result's error.
const (
	causeClosed       = "connection closed or reset without a TLS alert"
	causeTimeout      = "timed out"
	causeOddAlert     = "TLS alert other than a refusal"
	causeAbandoned    = "zcrypto handshake overran the timeout and was abandoned"
	causeAfterAbandon = "not attempted, as an earlier zcrypto handshake with this endpoint was abandoned"
	causeZcryptoBusy  = "not attempted, as too many abandoned zcrypto handshakes are still running"
	causeNoConnect    = "couldn't connect"
	causeOther        = "handshake error"
)

// causeOrder is the order causes are listed in.
var causeOrder = []string{causeClosed, causeTimeout, causeOddAlert, causeAbandoned, causeAfterAbandon, causeZcryptoBusy, causeNoConnect, causeOther}

// Names for P1 and the C probe among the inconclusive probes.
const (
	browserLikeLabel = "browser-like offer"
	classicalLabel   = "classical"
)

// interpret is the outcome table for every follow-up probe (P-group, C and
// V): accepted is "yes" and a TLS alert is "no" (classicalAcceptance asks
// more of a "no": see refusal).
// Anything else is inconclusive, with the cause. That includes a connection
// closed or reset without an alert: a load balancer, rate limiter or busy
// device on the path closes connections too, so it says nothing about what
// the server supports.
func interpret(o outcome, err error) (result model.TriState, cause string) {
	switch {
	case err != nil:
		return model.Inconclusive, causeNoConnect
	case o.accepted():
		return model.Yes, ""
	case o.fail == failAlert:
		return model.No, ""
	case o.fail == failClosed:
		return model.Inconclusive, causeClosed
	case o.fail == failTimeout:
		return model.Inconclusive, causeTimeout
	case o.fail == failAbandoned:
		return model.Inconclusive, causeAbandoned
	case o.fail == failSkipped && o.err != nil:
		return model.Inconclusive, o.err.Error()
	}
	return model.Inconclusive, causeOther
}

// noteUnsure records why the probe named by label was inconclusive.
func (s *session) noteUnsure(label, cause string) {
	if cause == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unsure == nil {
		s.unsure = map[string]string{}
	}
	s.unsure[label] = cause
}

// unsureText lists the inconclusive follow-up probes by cause, in a fixed
// order (causes as in causeOrder; probes in registry order, then C, then
// versions), or "" if there are none. With status "ok" this is the record's
// error: the signal that a "not known" isn't a "no", and why.
func (s *session) unsureText() string {
	labels := []string{browserLikeLabel}
	for _, g := range PQGroups() {
		labels = append(labels, g.Name)
	}
	labels = append(labels, classicalLabel, "TLS 1.2", "TLS 1.1", "TLS 1.0")
	var parts []string
	for _, cause := range causeOrder {
		var hit []string
		for _, l := range labels {
			if s.unsure[l] == cause {
				hit = append(hit, l)
			}
		}
		if len(hit) > 0 {
			parts = append(parts, cause+" ("+strings.Join(hit, ", ")+")")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "inconclusive probes: " + strings.Join(parts, "; ")
}

func (s *session) setVersion(v uint16, t model.TriState, e Engine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setVersionLocked(v, t, e)
}

func (s *session) setVersionLocked(v uint16, t model.TriState, e Engine) {
	k := versionKey[v]
	s.r.TLS.Versions[k] = t
	if t == model.Yes {
		s.r.TLS.ConfirmedBy[k] = string(e)
	}
}

func (s *session) setGroup(g Group, t model.TriState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.r.PQ.Groups[g.Name] = t
	if t == model.Yes {
		s.r.PQ.ConfirmedBy[g.Name] = string(g.Engine)
	}
}

func (s *session) everyLowerVersionRefused() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []string{"1.2", "1.1", "1.0"} {
		if s.r.TLS.Versions[k] != model.No {
			return false
		}
	}
	return true
}

func (s *session) anyLowerVersion() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []string{"1.2", "1.1", "1.0"} {
		if s.r.TLS.Versions[k] == model.Yes {
			return true
		}
	}
	return false
}

// finish sets the status and the summary fields after a full sequence.
func (s *session) finish() {
	r := &s.r
	if !s.anyAccepted {
		s.finishFailed()
		return
	}
	r.Status = model.StatusOK
	if msg := s.unsureText(); msg != "" {
		r.Error = &msg
	}
	for _, v := range versionOrder {
		if k := versionKey[v]; r.TLS.Versions[k] == model.Yes {
			r.TLS.MaxVersion = &k
			break
		}
	}
	v11, v10 := r.TLS.Versions["1.1"], r.TLS.Versions["1.0"]
	switch { // from what was observed, in either mode
	case v11 == model.Yes || v10 == model.Yes:
		r.Flags.LegacyTLS = model.Yes
	case v11 == model.No && v10 == model.No:
		r.Flags.LegacyTLS = model.No
	case v11 == model.NotTested && v10 == model.NotTested:
		r.Flags.LegacyTLS = model.NotTested
	default:
		r.Flags.LegacyTLS = model.Inconclusive
	}
	switch {
	case s.mtls != "":
		r.Flags.MTLSRequired = s.mtls
	case s.certRequested:
		r.Flags.MTLSRequired = model.Inconclusive
	default:
		r.Flags.MTLSRequired = model.No
	}
}

// finishFailed sets the status when no attempt was accepted.
func (s *session) finishFailed() {
	s.r.Status = model.StatusHandshakeFailed
	if s.onlyTimeouts {
		s.r.Status = model.StatusTimeout
	}
	err := s.lastErr
	if s.lastAlert != nil {
		err = s.lastAlert // the last alert is the one recorded
	}
	if err != nil {
		msg := err.Error()
		if s.r.Zcrypto.Abandoned && msg != causeAbandoned {
			// Not the error recorded, but it says why the endpoint cost
			// so much CPU, and that a probe was left undecided.
			msg += "; " + causeAbandoned
		}
		if s.r.Zcrypto.Declined {
			// A probe left undecided, which might have been accepted.
			msg += "; zcrypto probes " + causeZcryptoBusy
		}
		s.r.Error = &msg
	}
}

// connectFailed sets the status when P1's TCP connection failed; no
// further probes run.
func (s *session) connectFailed(err error) {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		s.r.Status = model.StatusClosed
	case errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded):
		s.r.Status = model.StatusTimeout
		s.r.Cause.Kind = model.CauseConnectTimeout // not a handshake that timed out
	default:
		s.r.Status = model.StatusError
	}
	msg := err.Error()
	s.r.Error = &msg
}

func describeFailure(o outcome) error {
	switch o.fail {
	case failAlert:
		desc := strings.TrimPrefix(tls.AlertError(o.alert).Error(), "tls: ")
		return fmt.Errorf("received TLS alert: %s (%d)", desc, o.alert)
	case failTimeout:
		return errors.New("TLS handshake timed out")
	case failClosed:
		return errors.New("connection closed or reset by the server")
	}
	if o.err != nil {
		return o.err
	}
	return fmt.Errorf("handshake failed (%v)", o.fail)
}

func errText(o outcome) *string {
	msg := describeFailure(o).Error()
	return &msg
}

func groupName(id tls.CurveID) string {
	if g, ok := GroupByID(id); ok {
		return g.Name
	}
	return id.String()
}

func isPQ(id tls.CurveID) bool {
	g, ok := GroupByID(id)
	return ok && g.PQ
}

// Limits on the names recorded from one certificate. A certificate can
// carry thousands of names, each of any length; a real one rarely has more
// than maxSANs, and a DNS name has at most 253 bytes. A record of hundreds
// of kilobytes breaks line-based consumers.
const (
	maxSANs    = 100     // subject alternative names listed
	maxSANText = 8 << 10 // bytes of them, as printed (model.SafeText)
	maxNameLen = 255     // bytes of each name, and of each common name
)

// certInfo records the leaf certificate's metadata (recorded, not
// assessed). A name longer than maxNameLen is cut, and ends in "…". Names
// beyond maxSANs, or beyond maxSANText of text, are counted, not listed:
// the last entry then says how many were left out. The text is the
// server's own, and is made safe to print where the record is finalised
// (model.SafeText); the limit on the total is on that printed form, in
// which an unprintable byte takes four.
func certInfo(c *x509.Certificate) model.Cert {
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	sans := []string{} // [] in JSON when there are none, not null
	text := 0
	for i, n := range names {
		n = clip(n)
		text += len(model.SafeText(n))
		if i == maxSANs || text > maxSANText {
			sans = append(sans, fmt.Sprintf("… (%d more not recorded)", len(names)-i))
			break
		}
		sans = append(sans, n)
	}
	sum := sha256.Sum256(c.Raw)
	return model.Cert{
		SubjectCN:    clip(c.Subject.CommonName),
		IssuerCN:     clip(c.Issuer.CommonName),
		SHA256:       hex.EncodeToString(sum[:]),
		SANs:         sans,
		NotAfter:     c.NotAfter.UTC(),
		PublicKeyAlg: PublicKeyAlg(c),
		SignatureAlg: c.SignatureAlgorithm.String(),
	}
}

// clip cuts s to at most maxNameLen bytes and marks the cut with "…". It
// cuts before a character, not inside one, so that valid UTF-8 stays
// valid and isn't then escaped as invalid bytes (model.SafeText).
func clip(s string) string {
	if len(s) <= maxNameLen {
		return s
	}
	cut := maxNameLen
	for cut > maxNameLen-utf8.UTFMax && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// PublicKeyAlg names a certificate's public key algorithm as the output
// does: "ECDSA-P256", "RSA-2048", "Ed25519".
func PublicKeyAlg(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA-" + strings.ReplaceAll(k.Curve.Params().Name, "-", "") // "ECDSA-P256"
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}
