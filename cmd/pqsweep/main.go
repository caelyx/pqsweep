// Command pqsweep inventories TLS versions and post-quantum key-exchange
// group support across endpoints you are authorised to assess.
//
// This package only parses flags, wires the internal packages together and
// maps outcomes to exit codes.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/discover"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/opensslchain"
	"github.com/caelyx/pqsweep/internal/pipeline"
	"github.com/caelyx/pqsweep/internal/probe"
	"github.com/caelyx/pqsweep/internal/report"
	"github.com/caelyx/pqsweep/internal/scope"
	"github.com/caelyx/pqsweep/internal/target"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes.
const (
	exitOK              = 0
	exitUsage           = 1
	exitFailOn          = 2
	exitAborted         = 3
	exitNothingAssessed = 4
	// A second signal stops pqsweep at once with 128 plus the signal's
	// number (stopNow): 130 for a second Ctrl-C. Documented in --help and
	// the README.
)

// stopSignals stop a run. A hangup (the terminal or SSH session went away)
// and SIGQUIT stop it as Ctrl-C and SIGTERM do, so the external tools are
// stopped and cleaned up after rather than left running.
var stopSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

func main() {
	// A closed stdout ('| head') becomes a write error, so the run stops
	// cleanly and the file outputs are still written.
	signal.Ignore(syscall.SIGPIPE)
	// The first signal cancels the run; a second, of any of these kinds,
	// stops pqsweep at once.
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, stopSignals...)
	go func() {
		<-signals
		cancel()
		stopNow((<-signals).(syscall.Signal))
	}()
	tty := terminals{
		stdout: term.IsTerminal(int(os.Stdout.Fd())),
		stderr: term.IsTerminal(int(os.Stderr.Fd())),
		stdin:  term.IsTerminal(int(os.Stdin.Fd())),
		size: func() (int, int) {
			if w, h, err := term.GetSize(int(os.Stderr.Fd())); err == nil {
				return w, h
			}
			return 80, 24
		},
		width: func() int {
			w, _, err := term.GetSize(int(os.Stdout.Fd()))
			if err != nil {
				return 0
			}
			return w
		},
	}
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv, tty))
}

// stopNow ends pqsweep at once, after a second signal, with the status a
// shell gives a process that signal killed: 128 plus its number. Where it
// can, the signal itself kills pqsweep, so a shell script that runs it
// stops too. SIGQUIT can't: left to Go, it would print every goroutine's
// stack and exit 2, the --fail-on status. pqsweep exits with the status
// instead.
func stopNow(sig syscall.Signal) {
	if sig != syscall.SIGQUIT {
		signal.Reset(sig)
		syscall.Kill(syscall.Getpid(), sig)
		time.Sleep(500 * time.Millisecond) // the signal is on its way; this is in case it was ignored
	}
	os.Exit(128 + int(sig))
}

type terminals struct {
	stdout, stderr, stdin bool
	size                  func() (width, height int) // stderr's; nil means 80×24
	width                 func() int                 // stdout's, in columns; nil or 0 means unknown
}

// clampConcurrency is pipeline.ClampConcurrency (aliased for the tests).
var clampConcurrency = pipeline.ClampConcurrency

// opensslCandidates is where --openssl looks for openssl (replaced in the
// tests).
var opensslCandidates = opensslchain.DefaultCandidates

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string, tty terminals) int {
	fs, f, err := parseFlags(args)
	// "pqsweep help" is --help: nothing is ever scanned under that name
	// alone (host:help still probes a host called help).
	if errors.Is(err, errHelp) || (err == nil && fs.NArg() == 1 && fs.Arg(0) == "help") {
		fmt.Fprint(stdout, helpText(fs))
		return exitOK
	}
	usage := func(err error) int {
		fmt.Fprintf(stderr, "pqsweep: %s\nRun 'pqsweep --help' for usage.\n", model.SafeText(err.Error()))
		return exitUsage
	}
	if err != nil {
		return usage(err)
	}
	if f.quiet && f.verbose {
		return usage(errors.New("--quiet and --verbose can't be used together"))
	}
	if f.showVersion {
		fmt.Fprintf(stdout, "pqsweep %s (%s)\n", versionString(), runtime.Version())
		return exitOK
	}
	// Flags.
	ports, err := target.ParsePorts(f.ports)
	if err != nil {
		return usage(fmt.Errorf("--ports: %w", err))
	}
	format, err := report.ResolveFormat(f.format, tty.stdout)
	if err != nil {
		return usage(err)
	}
	colour, err := report.ColourEnabled(f.colour, getenv, tty.stdout)
	if err != nil {
		return usage(err)
	}
	order, err := report.ParseOrder(f.sort)
	if err != nil {
		return usage(err)
	}
	failOn, err := assess.ParseFailOn(f.failOn)
	if err != nil {
		return usage(err)
	}

	// The live view. Log messages go through it, so they
	// print above it.
	var live *report.Live
	logOut := stderr
	if report.LiveEnabled(tty.stderr, tty.stdout, format, f.quiet, f.noProgress, getenv) {
		liveColour, _ := report.ColourEnabled(f.colour, getenv, true) // --colour was checked above
		live = report.NewLive(stderr, report.LiveOptions{Colour: liveColour, AllIPs: f.allIPs, Size: tty.size, Tick: 100 * time.Millisecond})
		defer live.Stop()
		logOut = live
	}
	log := newLogger(logOut, f)

	switch {
	case f.active && f.wordlist == "":
		return usage(errors.New("--active needs --wordlist"))
	case f.wordlist != "" && !f.active:
		return usage(errors.New("--wordlist is only used with --active"))
	case f.active && f.noEnum:
		return usage(errors.New("--active and --no-enum contradict each other"))
	case f.prescan != "" && f.prescan != "naabu":
		return usage(fmt.Errorf("--prescan: unknown scanner %q (only naabu is supported)", f.prescan))
	case f.concurrency < 1:
		return usage(errors.New("-c/--concurrency must be 1 or more"))
	case f.perHost < 1:
		return usage(errors.New("--per-host must be 1 or more"))
	case f.parallelProbes < 1:
		return usage(errors.New("--parallel-probes must be 1 or more"))
	case f.rate < 0 || math.IsNaN(f.rate) || math.IsInf(f.rate, 0):
		return usage(errors.New("--rate must be 0 (no limit) or a positive number"))
	case f.rate > maxRate:
		return usage(fmt.Errorf("--rate must be at most %d (new connections per second), or 0 for no limit", maxRate))
	case f.timeout <= 0:
		return usage(errors.New("--timeout must be more than 0, e.g. 5s"))
	case f.connectTimeout <= 0:
		return usage(errors.New("--connect-timeout must be more than 0, e.g. 2s"))
	case fs.NArg() == 0 && f.file == "":
		return usage(errors.New("no targets given; e.g. pqsweep www.example.com, or pqsweep -f targets.txt"))
	}

	// From here on the first signal is acknowledged at once, whatever the
	// run is doing. The notice runs on its own goroutine; settleNotice
	// waits for it if it has started, so it comes before what follows it.
	var probing atomic.Bool
	noticeDone := make(chan struct{})
	stopNotice := context.AfterFunc(ctx, func() {
		defer close(noticeDone)
		live.Interrupted()
		if probing.Load() {
			log.Warn(fmt.Sprintf("interrupted: finishing the probes already running (up to %s); press Ctrl-C again to stop now, which discards the table and CSV (JSON Lines already written are kept)", f.timeout))
		} else {
			log.Warn("interrupted: stopping; press Ctrl-C again to stop now")
		}
	})
	settleNotice := sync.OnceFunc(func() {
		if !stopNotice() {
			<-noticeDone
		}
	})
	defer settleNotice()
	// A usage error is written straight to stderr, so after the notice.
	usageNow := usage
	usage = func(err error) int {
		settleNotice()
		return usageNow(err)
	}
	// interruptedEarly ends a run interrupted before its outputs are open.
	interruptedEarly := func() int {
		live.Stop()
		settleNotice()
		log.Warn("interrupted before any endpoint was probed")
		return exitAborted
	}

	// Inputs.
	targets, invalid, err := readTargets(ctx, fs.Args(), f.file, stdin, tty.stdin, log, f.strict)
	if err != nil {
		if ctx.Err() != nil {
			return interruptedEarly()
		}
		return usage(err)
	}
	if err := target.CheckLimits(targets, ports, f.maxHosts, f.force); err != nil {
		return usage(err)
	}
	inScope, err := readScope(f.scopePath, targets)
	if err != nil {
		return usage(err)
	}
	enumerating, err := pipeline.EnumerationTargets(targets, f.noEnum, f.scopePath != "", f.includeOutOfScope)
	if err != nil {
		return usage(err)
	}
	var servers []string
	if f.resolvers != "" {
		if servers, err = readResolvers(f.resolvers); err != nil {
			return usage(err)
		}
	}
	var verifier *pipeline.Verifier
	var verifyServer string
	if f.verifyDNS != "" {
		if verifyServer, err = pipeline.ParseVerifyDNS(f.verifyDNS); err != nil {
			return usage(err)
		}
		verifier = pipeline.NewVerifier(discover.NewResolver([]string{verifyServer}, f.ipv6, 0), verifyServer)
	}
	if f.active {
		if err := checkWordlist(f.wordlist); err != nil {
			return usage(err)
		}
	}
	if err := toolsAvailable(len(enumerating) > 0, f.active, f.prescan != ""); err != nil {
		return usage(err)
	}
	// openssl is looked up, and run, only with --openssl.
	var openssl opensslchain.Tool
	if f.openssl {
		if openssl, err = opensslchain.Find(ctx, opensslCandidates); err != nil {
			if ctx.Err() != nil {
				return interruptedEarly()
			}
			return usage(err)
		}
		log.Info(fmt.Sprintf("--openssl: cross-checking served certificate chains with %s (%s)", openssl.Path, openssl.Version))
	}
	// dnsx gets the same resolvers as pqsweep's own lookups: --resolvers,
	// or else the system's.
	dnsxServers := servers
	if f.active && len(enumerating) > 0 && len(dnsxServers) == 0 {
		if dnsxServers, err = systemResolvers(resolvConfPath); err != nil {
			return usage(err)
		}
	}
	warnOutputExtensions(log, f.jsonl, f.csv)
	concurrency := f.concurrency
	var rl syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl) == nil {
		perEndpoint := min(f.parallelProbes, f.perHost)
		if f.openssl {
			// After its probes, an endpoint holds openssl's stdout and
			// stderr pipes and, briefly, /dev/null for its stdin.
			perEndpoint = max(perEndpoint, 3)
		}
		if c, lowered := clampConcurrency(concurrency, perEndpoint, uint64(rl.Cur)); lowered {
			log.Warn(fmt.Sprintf("-c %d needs more open files than the limit (%d) allows; using %d (raise the limit with 'ulimit -n')", concurrency, rl.Cur, c))
			concurrency = c
		}
	}

	if err := checkOutputsDiffer(stdout, f.jsonl, f.csv); err != nil {
		return usage(err)
	}
	// Outputs: opened now, so a bad path fails before any work. The files
	// keep what they hold until the plan is accepted.
	table := report.TableOptions{
		Colour: colour, Order: order, AllIPs: f.allIPs,
		HideUnassessedEnumerated: !f.showUnassessed,
		FullOutputs:              fullOutputs(f.csv, f.jsonl),
		QuickNote:                quickNote(f.quick, failOn.Legacy()),
		OpenSSL:                  openssl.Version,
	}
	// On a terminal the table fits its width; anywhere else it is whole.
	if tty.stdout && tty.width != nil {
		table.Width = tty.width()
	}
	outs, err := openOutputs(stdout, format, table, f.openssl, f.jsonl, f.csv)
	if err != nil {
		return usage(err)
	}
	start := time.Now()
	// abort ends a run that stopped before any endpoint was probed: a
	// signal, or an error while enumerating or prescanning.
	abort := func(err error) int {
		live.Stop() // before the table goes to the same terminal
		settleNotice()
		// The summary says which it was: a signal, or the error logged.
		signalled := ctx.Err() != nil
		if signalled {
			log.Debug(err.Error())
		} else {
			log.Error(err.Error())
		}
		outs.finish(report.Finish{Elapsed: time.Since(start), Interrupted: signalled, Failed: !signalled})
		if signalled {
			log.Warn("interrupted before any endpoint was probed")
		}
		return exitAborted
	}
	// refuse is for a plan that turns out too large once names have been
	// enumerated and resolved: a usage error, with nothing probed and the
	// output files left as they were.
	refuse := func(err error) int {
		live.Stop()
		outs.closeFiles()
		return usage(err)
	}

	// Plan.
	if len(enumerating) > 0 {
		how := "subfinder (passive sources)"
		if f.active {
			how += " and dnsx (wordlist brute-forcing)"
		}
		log.Warn(fmt.Sprintf("enumerating subdomains of %s with %s; only scan systems you are authorised to assess",
			strings.Join(enumerating, ", "), how))
		if discover.SubfinderKeyless(runtime.GOOS, getenv) {
			log.Info("subfinder has no API keys configured, so it will use keyless sources only")
		}
		live.Stage("enumerating subdomains of " + strings.Join(enumerating, ", "))
	}
	tools := discover.ToolOptions{Wordlist: f.wordlist, Resolvers: dnsxServers, Rate: f.rate, Warn: func(msg string) { log.Warn(msg) }}
	nameOpts := pipeline.NameOptions{
		Resolver:          discover.NewResolver(servers, f.ipv6, 0),
		Enumerator:        discover.EnumeratorFor(f.active, tools),
		Scope:             inScope,
		Ports:             ports,
		NoEnum:            f.noEnum,
		IncludeOutOfScope: f.includeOutOfScope,
		AllIPs:            f.allIPs,
		OnResolve:         func(n int) { live.Stage("resolving " + report.FormatCount(uint64(n)) + " names") },
		Warn:              func(msg string) { log.Warn(msg) },
		Verify:            verifier,
	}
	nameJobs, err := pipeline.PlanNames(ctx, targets, nameOpts)
	if errors.Is(err, pipeline.ErrTooLarge) {
		return refuse(err)
	}
	if err == nil {
		// Lookups cut short by a signal: the plan isn't the one asked for.
		err = ctx.Err()
	}
	if err != nil {
		return abort(err)
	}
	addrJobs, addrCount := pipeline.PlanAddresses(targets, ports)
	planned := target.AddSaturating(addrCount, uint64(pipeline.ProbeCount(nameJobs)))
	if err := pipeline.CheckPlanned(addrCount, uint64(pipeline.ProbeCount(nameJobs)), f.maxHosts, f.force); err != nil {
		return refuse(err)
	}
	jobs := concat(addrJobs, slices.Values(nameJobs))
	// Saturating: with --force, an address range can be as wide as IPv6.
	count := target.AddSaturating(addrCount, uint64(len(nameJobs)))
	log.Debug(fmt.Sprintf("planned %s (%d from names)", plural(count, "endpoint"), len(nameJobs)))
	if f.prescan != "" {
		live.Stage("checking " + report.FormatCount(count) + " endpoints for open ports with naabu")
		scanned, err := pipeline.Prescan(ctx, jobs, discover.Naabu{Rate: f.rate, Warn: tools.Warn})
		if err != nil {
			return abort(err)
		}
		jobs, count = slices.Values(scanned), uint64(len(scanned))
	} else if planned > pipeline.PrescanHint {
		log.Info(fmt.Sprintf("tip: this sweep has %s endpoints; --prescan naabu (https://github.com/projectdiscovery/naabu) skips closed ports much faster, and --quick needs fewer handshakes per endpoint",
			report.FormatCount(planned)))
	}
	// Only now, with the plan and the prescan done, are the results of an
	// earlier run replaced.
	outs.begin()

	// Probe.
	// Every connection, openssl's included, waits for --rate and the
	// --per-host cap.
	acquire, wait := pipeline.NewHostLimiter(f.perHost).Acquire, pipeline.RateLimiter(f.rate)
	prober := probe.New(probe.Options{
		ConnectTimeout:   f.connectTimeout,
		HandshakeTimeout: f.timeout,
		Quick:            f.quick,
		LegacyChecks:     failOn.Legacy(),
		ParallelProbes:   f.parallelProbes,
		Acquire:          acquire,
		Wait:             wait,
	})
	var crossCheck func(context.Context, model.Endpoint, model.Result) model.Result
	if f.openssl {
		crossCheck = opensslchain.New(opensslchain.Options{
			Tool:             openssl,
			ConnectTimeout:   f.connectTimeout,
			HandshakeTimeout: f.timeout,
			Acquire:          acquire,
			Wait:             wait,
		}).Check
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	probing.Store(true)
	live.Start(count)
	assessed, hidden, failed := 0, 0, false
	var zcrypto report.ZcryptoTally // zcrypto probes cut short by a server's handshake
	// Every record reaches the outputs, the live view and --fail-on
	// through the grouper, once, with its final status: records that may
	// be in a suspect shared-certificate group are held until their
	// address is finished.
	write := func(r model.Result) {
		live.Add(r)
		if outs.write(r) != nil {
			cancelRun() // an output is gone: stop, and write what we have to the others
		}
		if r.Assessment.Tier == model.TierNotAssessed {
			log.Debug(report.HostCell(r, true) + ": " + r.Assessment.Reason)
			if table.Hides(r) {
				hidden++
			}
		} else {
			assessed++
		}
		failed = failed || failOn.Triggered(r)
		if zcrypto.Add(r) {
			log.Warn(report.ZcryptoDeclinedNow)
		}
	}
	// With --verify-dns, names the probes show were intercepted wait for
	// the second resolver.
	var pending []model.Result
	grouper := pipeline.NewGrouper(nameJobs, inScope, func(r model.Result) {
		if verifier != nil && r.Status == model.StatusIntercepted {
			pending = append(pending, r)
			return
		}
		write(r)
	})
	runOpts := pipeline.Options{
		Concurrency: concurrency,
		PerHost:     f.perHost,
		Grace:       f.timeout,
		Tool:        model.Tool{Version: versionString(), Go: runtime.Version()},
		CrossCheck:  crossCheck,
	}
	interrupted := pipeline.Run(runCtx, jobs, prober, runOpts, func(r model.Result) {
		grouper.Add(r)
		live.Held(grouper.Held() + len(pending))
	})
	grouper.Flush() // a run cut short: decide on what came in
	live.Held(len(pending))
	if len(pending) > 0 {
		if interrupted {
			for _, r := range pending {
				write(r)
			}
		} else {
			// Ask the second resolver, then probe what it answered:
			// through a grouper of its own, but never asked again.
			live.Stage(fmt.Sprintf("asking --verify-dns about %s", plural(uint64(len(pending)), "intercepted endpoint")))
			now, again := verifier.Recheck(runCtx, pending, nameOpts)
			if verifier.GaveUp() {
				log.Warn("--verify-dns: the second resolver didn't answer several lookups in a row, so it wasn't asked about the rest; they stay intercepted")
			}
			// The second round counts towards --max-hosts too. The
			// first has produced results by now, so a name whose new
			// answer doesn't fit isn't probed, rather than the run
			// being refused: it stays intercepted, and says why.
			room := uint64(math.MaxUint64)
			if !f.force {
				room = f.maxHosts - min(planned, f.maxHosts)
			}
			again, over := fitMaxHosts(again, room)
			kept := keepOverMaxHosts(pending, over, verifyServer, f.maxHosts)
			if len(over) > 0 {
				log.Warn(fmt.Sprintf("--verify-dns: %s left intercepted, because probing the second resolver's answer would go over --max-hosts %d; raise --max-hosts or use --force to allow it",
					plural(len(over), "name"), f.maxHosts))
			}
			live.Held(0)
			live.Expect(len(now) + len(again) + len(kept) - len(pending))
			var done []model.Result
			record := func(r model.Result) {
				done = append(done, r)
				write(r)
			}
			for _, r := range now {
				record(r)
			}
			for _, r := range kept {
				record(r)
			}
			second := pipeline.NewGrouper(again, inScope, record)
			interrupted = pipeline.Run(runCtx, slices.Values(again), prober, runOpts, second.Add)
			second.Flush()
			// Cut short: names whose replacement was never written keep
			// their intercepted records.
			for _, r := range pipeline.Leftover(pending, done) {
				write(r)
			}
		}
	}
	live.Held(0)
	live.Stop()
	settleNotice()
	// A run cut short without a signal was stopped by a failed output.
	signalled := ctx.Err() != nil
	outs.finish(report.Finish{Elapsed: time.Since(start), Interrupted: interrupted && signalled, Failed: interrupted && !signalled})

	if invalid > 0 {
		log.Warn(fmt.Sprintf("%s skipped (see above); use --strict to stop on invalid targets", plural(invalid, "invalid target")))
	}
	if s := zcrypto.Warning(); s != "" {
		log.Warn(s)
	}
	switch {
	case outs.err != nil:
		log.Error(fmt.Sprintf("%v; stopped early, and the other outputs were written", outs.err))
		return exitAborted
	case interrupted:
		log.Warn("interrupted: partial results written")
		return exitAborted
	case assessed == 0 && hidden > 0 && format == report.FormatTable:
		log.Error("no endpoint could be assessed; use --show-unassessed (or -v) to see why for the ones the table leaves out")
	case assessed == 0:
		log.Error("no endpoint could be assessed; the reason for each is in the output")
	}
	// A met --fail-on condition comes before nothing assessed: every
	// endpoint intercepted is what --fail-on intercepted is for.
	switch {
	case failed:
		return exitFailOn
	case assessed == 0:
		return exitNothingAssessed
	}
	return exitOK
}

// fitMaxHosts takes the jobs of the --verify-dns second round, a whole name
// at a time and in order, while their probes fit in room: what --max-hosts
// leaves after the first round. Records that need no probe (a name that
// doesn't exist) always fit. It returns the jobs kept and, for each name
// left out, the addresses it would have been probed at.
func fitMaxHosts(jobs []pipeline.Job, room uint64) ([]pipeline.Job, map[string][]string) {
	var order []string
	byName := map[string][]pipeline.Job{}
	for _, j := range jobs {
		host := ""
		if j.Base.FQDN != nil {
			host = *j.Base.FQDN
		}
		if _, ok := byName[host]; !ok {
			order = append(order, host)
		}
		byName[host] = append(byName[host], j)
	}
	var fit []pipeline.Job
	over := map[string][]string{}
	for _, host := range order {
		js := byName[host]
		n := uint64(pipeline.ProbeCount(js))
		if n <= room {
			room -= n
			fit = append(fit, js...)
			continue
		}
		for _, j := range js {
			if a := j.Endpoint.IP.String(); !slices.Contains(over[host], a) {
				over[host] = append(over[host], a)
			}
		}
	}
	return fit, over
}

// keepOverMaxHosts is the intercepted records, of those --verify-dns was
// asked about, of the names fitMaxHosts left out, saying why they weren't
// probed at their new address.
func keepOverMaxHosts(pending []model.Result, over map[string][]string, server string, maxHosts uint64) []model.Result {
	var kept []model.Result
	for _, r := range pending {
		if r.FQDN == nil || r.Interception == nil {
			continue
		}
		addrs, ok := over[*r.FQDN]
		if !ok {
			continue
		}
		ic := *r.Interception
		ic.VerifyDNS = fmt.Sprintf("%s answered %s, not probed: over --max-hosts %d", server, strings.Join(addrs, ", "), maxHosts)
		r.Interception = &ic
		r.Assessment = assess.Assess(r)
		kept = append(kept, r)
	}
	return kept
}

func newLogger(w io.Writer, f flags) *slog.Logger {
	level := slog.LevelInfo
	switch {
	case f.quiet:
		level = slog.LevelError
	case f.verbose:
		level = slog.LevelDebug
	}
	return slog.New(report.NewLogHandler(w, level))
}

// versionString is the -ldflags version, or the module version for
// 'go install ...@vX.Y.Z' builds.
func versionString() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

// fullOutputs names the files that keep every record, for the table's note.
// The paths are the operator's, but they reach the terminal on standard
// output, so control characters in them are escaped as in messages.
func fullOutputs(csvPath, jsonlPath string) string {
	var files []string
	for _, p := range []string{csvPath, jsonlPath} {
		if p != "" {
			files = append(files, model.SafeText(p))
		}
	}
	return strings.Join(files, " and ")
}

// quickNote qualifies the table summary under --quick.
func quickNote(quick, legacyChecks bool) string {
	switch {
	case !quick:
		return ""
	case legacyChecks:
		return "quick: unneeded groups not checked"
	}
	return "quick: TLS 1.0/1.1 and unneeded groups not checked"
}

// toolsAvailable checks the external tools a run needs before any work.
func toolsAvailable(enumerate, active, prescan bool) error {
	if enumerate {
		if err := (discover.Subfinder{}).Available(); err != nil {
			return err
		}
		if active {
			if err := (discover.DNSX{}).Available(); err != nil {
				return err
			}
		}
	}
	if prescan {
		return discover.Naabu{}.Available()
	}
	return nil
}

func warnOutputExtensions(log *slog.Logger, jsonlPath, csvPath string) {
	if strings.HasSuffix(strings.ToLower(jsonlPath), ".csv") {
		log.Warn(fmt.Sprintf("-o/--jsonl writes JSON Lines, but %s ends in .csv; for CSV use --csv %s", jsonlPath, jsonlPath))
	}
	if l := strings.ToLower(csvPath); strings.HasSuffix(l, ".jsonl") || strings.HasSuffix(l, ".json") {
		log.Warn(fmt.Sprintf("--csv writes CSV, but %s looks like a JSON file; for JSON Lines use -o %s", csvPath, csvPath))
	}
}

// fileError describes a failure to open the file given to a flag.
func fileError(flag, path string, err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return fmt.Errorf("%s %s: %v", flag, path, err)
}

// readTargets merges command-line targets with the targets file. Invalid
// targets are logged and skipped, or are fatal with --strict.
func readTargets(ctx context.Context, args []string, file string, stdin io.Reader, stdinTTY bool, log *slog.Logger, strict bool) ([]model.Target, int, error) {
	var targets []model.Target
	var errs []error
	if file == "" {
		targets, errs = target.Collect(args, nil, "")
	} else {
		if file == "-" && stdinTTY {
			log.Info("reading targets from standard input (press Ctrl-D to finish)")
		}
		// Opening and reading can wait indefinitely (a terminal, a pipe or a
		// named pipe), so they are done aside, and a signal stops the run
		// at once. Whatever is still waiting ends with pqsweep.
		type read struct {
			targets []model.Target
			errs    []error
			err     error
		}
		done := make(chan read, 1)
		go func() {
			r, name := stdin, "standard input"
			if file != "-" {
				fh, err := os.Open(file)
				if err != nil {
					done <- read{err: fileError("--file", file, err)}
					return
				}
				defer fh.Close()
				r, name = fh, file
			}
			ts, es := target.Collect(args, r, name)
			done <- read{targets: ts, errs: es}
		}()
		select {
		case r := <-done:
			if r.err != nil {
				return nil, 0, r.err
			}
			targets, errs = r.targets, r.errs
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	for _, e := range errs {
		log.Warn(e.Error())
	}
	for _, w := range target.Warnings(targets) {
		log.Warn(w)
	}
	switch {
	case strict && len(errs) > 0:
		return nil, 0, fmt.Errorf("%s and --strict is set", plural(len(errs), "invalid target"))
	case len(targets) == 0:
		return nil, 0, errors.New("no valid targets")
	}
	return targets, len(errs), nil
}

// readScope builds the in-scope set from the --scope file plus the address
// targets. Any invalid scope line is an error: scope is a safety control.
func readScope(path string, targets []model.Target) (scope.Set, error) {
	var entries []model.Target
	if path != "" {
		fh, err := os.Open(path)
		if err != nil {
			return scope.Set{}, fileError("--scope", path, err)
		}
		defer fh.Close()
		var errs []target.LineError
		entries, errs = target.ParseList(fh)
		if len(errs) > 0 {
			return scope.Set{}, fmt.Errorf("--scope %s: %w", path, errs[0])
		}
	}
	s, err := scope.Build(entries, targets)
	if err != nil {
		return scope.Set{}, fmt.Errorf("--scope %s: %w", path, err)
	}
	return s, nil
}

// checkWordlist makes sure --wordlist is a file that can be read. dnsx
// takes a path that isn't an existing file as a literal list of words and
// queries it, so a typing mistake would otherwise go unnoticed.
func checkWordlist(path string) error {
	fh, err := os.Open(path)
	if err != nil {
		return fileError("--wordlist", path, err)
	}
	defer fh.Close()
	if st, err := fh.Stat(); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("--wordlist %s: not a regular file", path)
	}
	return nil
}

// resolvConfPath is the system's resolver configuration.
var resolvConfPath = "/etc/resolv.conf"

// systemResolvers reads the name servers the system uses, for dnsx: left
// alone, dnsx would send every guessed name to its built-in list of public
// resolvers instead.
func systemResolvers(path string) ([]string, error) {
	var servers []string
	if fh, err := os.Open(path); err == nil {
		servers = discover.ParseResolvConf(fh)
		fh.Close()
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("--active: couldn't read the system's DNS resolvers from %s for dnsx; give them with --resolvers", path)
	}
	return servers, nil
}

func readResolvers(path string) ([]string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, fileError("--resolvers", path, err)
	}
	defer fh.Close()
	servers, err := discover.ParseResolvers(fh)
	if err != nil {
		return nil, fmt.Errorf("--resolvers %s: %w", path, err)
	}
	return servers, nil
}

// checkOutputsDiffer refuses two outputs on one file, which would interleave
// into a file that is neither format: --jsonl and --csv naming the same
// file (by path, or through a link), or either naming the file standard
// output is already going to.
func checkOutputsDiffer(stdout io.Writer, jsonlPath, csvPath string) error {
	if jsonlPath != "" && csvPath != "" && samePath(jsonlPath, csvPath) {
		return fmt.Errorf("--jsonl %s and --csv %s are the same file; give each output its own file", jsonlPath, csvPath)
	}
	out, ok := stdout.(*os.File)
	if !ok {
		return nil
	}
	outInfo, err := out.Stat()
	if err != nil {
		return nil
	}
	for _, o := range []struct{ flag, path string }{{"--jsonl", jsonlPath}, {"--csv", csvPath}} {
		if info, err := os.Stat(o.path); o.path != "" && err == nil && os.SameFile(info, outInfo) && !isNullDevice(info) {
			return fmt.Errorf("%s %s is the same file as standard output; use --format to choose what standard output gets, or give %s its own file", o.flag, o.path, o.flag)
		}
	}
	return nil
}

// samePath reports whether two paths name one file: the same file on disk
// if both exist, otherwise the same place once symbolic links are followed.
func samePath(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(ia, ib) && !isNullDevice(ia)
	}
	wd, err := os.Getwd()
	if err != nil {
		return false
	}
	// Not filepath.Abs, which would apply a ".." before following the link
	// in front of it.
	abs := func(path string) string {
		if filepath.IsAbs(path) {
			return path
		}
		return wd + string(filepath.Separator) + path
	}
	return resolveLinks(abs(a), maxLinks) == resolveLinks(abs(b), maxLinks)
}

// maxLinks is how many symbolic links resolveLinks follows before it
// takes the path to be a loop.
const maxLinks = 255

// resolveLinks follows the symbolic links in an absolute path, as far as
// the path exists: a link to a file that isn't there yet is still followed,
// since creating the link's name creates that file. What is missing beyond
// that is kept as written. A loop of links comes back unresolved, which
// still matches the same loop.
func resolveLinks(path string, links int) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	sep := string(filepath.Separator)
	dir, base := filepath.Split(strings.TrimRight(path, sep))
	if base == "" {
		return path // the root
	}
	if dir != sep {
		dir = strings.TrimRight(dir, sep)
	}
	dir = resolveLinks(dir, links)
	// Join applies ".." to dir only now that dir's own links are resolved.
	path = filepath.Join(dir, base)
	target, err := os.Readlink(path)
	if err != nil || links == 0 {
		return path
	}
	if !filepath.IsAbs(target) {
		target = dir + sep + target // relative to the link's directory; not cleaned, so ".." waits for the links before it
	}
	return resolveLinks(target, links-1)
}

// isNullDevice reports whether info is the null device, which can take any
// number of outputs.
func isNullDevice(info os.FileInfo) bool {
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(info, null)
}

// outputs is the set of result writers. A writer that fails is dropped and
// its error kept; the others carry on.
type outputs struct {
	writers []report.Writer
	names   []string // for messages: "standard output", "--csv results.csv"
	failed  []bool
	toFile  []bool // the writer is for --jsonl or --csv
	files   []*os.File
	begun   bool
	err     error
}

func openOutputs(stdout io.Writer, format report.Format, topts report.TableOptions, opensslColumns bool, jsonlPath, csvPath string) (*outputs, error) {
	o := &outputs{}
	add := func(w report.Writer, name string) {
		o.writers = append(o.writers, w)
		o.names = append(o.names, name)
		o.failed = append(o.failed, false)
		o.toFile = append(o.toFile, name != "standard output")
	}
	switch format {
	case report.FormatTable:
		add(report.NewTable(stdout, topts), "standard output")
	case report.FormatCSV:
		add(report.NewCSV(stdout, report.CSVOptions{Order: topts.Order, OpenSSL: opensslColumns}), "standard output")
	default:
		add(report.NewJSONL(stdout), "standard output")
	}
	open := func(flag, path string) (*os.File, error) {
		// Not truncated yet (see begin): a run that is refused once its
		// names are known must not empty the results of an earlier one.
		fh, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o666)
		if err != nil {
			o.closeFiles()
			return nil, fileError(flag, path, err)
		}
		o.files = append(o.files, fh)
		return fh, nil
	}
	if jsonlPath != "" {
		fh, err := open("--jsonl", jsonlPath)
		if err != nil {
			return nil, err
		}
		add(report.NewJSONL(fh), "--jsonl "+jsonlPath)
	}
	if csvPath != "" {
		fh, err := open("--csv", csvPath)
		if err != nil {
			return nil, err
		}
		add(report.NewCSV(fh, report.CSVOptions{Order: topts.Order, OpenSSL: opensslColumns}), "--csv "+csvPath)
	}
	return o, nil
}

func (o *outputs) fail(i int, err error) {
	o.failed[i] = true
	if o.err == nil {
		o.err = fmt.Errorf("couldn't write to %s (%v)", o.names[i], err)
	}
}

// write sends r to every working writer; it returns an error if one failed.
func (o *outputs) write(r model.Result) error {
	var failed error
	for i, w := range o.writers {
		if o.failed[i] {
			continue
		}
		if err := w.Write(r); err != nil {
			o.fail(i, err)
			failed = err
		}
	}
	return failed
}

// begin empties the output files, ready for this run's results: called
// once the plan is accepted and the prescan has run. Only regular files
// are emptied; a device or pipe has nothing to empty.
func (o *outputs) begin() {
	if o.begun {
		return
	}
	o.begun = true
	for _, fh := range o.files {
		if info, err := fh.Stat(); err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := fh.Truncate(0); err != nil && o.err == nil {
			o.err = fmt.Errorf("couldn't empty %s (%v)", fh.Name(), err)
		}
	}
}

// finish flushes every working writer and closes the files. A run that
// ends before its plan is accepted (enumeration or the prescan failed or
// was interrupted) has written nothing, and must not empty the results of
// an earlier one: only standard output gets its summary, and the files are
// closed as they were.
func (o *outputs) finish(fin report.Finish) {
	for i, w := range o.writers {
		if !o.failed[i] && (o.begun || !o.toFile[i]) {
			if err := w.Flush(fin); err != nil {
				o.fail(i, err)
			}
		}
	}
	o.closeFiles()
}

func (o *outputs) closeFiles() {
	for _, fh := range o.files {
		if err := fh.Close(); err != nil && !errors.Is(err, os.ErrClosed) && o.err == nil {
			o.err = fmt.Errorf("closing %s: %v", fh.Name(), err)
		}
	}
	o.files = nil
}

func concat[T any](seqs ...iter.Seq[T]) iter.Seq[T] {
	return func(yield func(T) bool) {
		for _, seq := range seqs {
			for v := range seq {
				if !yield(v) {
					return
				}
			}
		}
	}
}

// plural is "1 endpoint" or "3 endpoints".
func plural[N int | uint64](n N, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
