package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/pipeline"
	"github.com/caelyx/pqsweep/internal/probe"
	"github.com/caelyx/pqsweep/internal/target"
)

var errHelp = pflag.ErrHelp

// maxRate is the largest --rate. No machine opens anywhere near this many
// TLS connections a second (each needs its own socket and source port), so
// it refuses no rate that could be reached; and naabu's and dnsx's rates,
// which are integers, take it on any platform.
const maxRate = 1_000_000

type flags struct {
	file, ports, format, jsonl, csv, sort, colour, failOn string
	scopePath, resolvers, wordlist, prescan, verifyDNS    string
	includeOutOfScope, noEnum, ipv6, allIPs, active       bool
	concurrency, perHost, parallelProbes                  int
	rate                                                  float64
	connectTimeout, timeout                               time.Duration
	maxHosts                                              uint64
	quick, force, strict, quiet, verbose, showVersion     bool
	showUnassessed, noProgress, openssl                   bool
}

// parseFlags defines the CLI. Back-quoted words in usage strings
// are the placeholders shown in --help. The flags are defined in the order
// --help lists them, group by group (helpGroups).
func parseFlags(args []string) (*pflag.FlagSet, flags, error) {
	var f flags
	fs := pflag.NewFlagSet("pqsweep", pflag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors are reported by run, once
	fs.Usage = func() {}
	// --color is accepted as an alias of --colour.
	fs.SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if name == "color" {
			name = "colour"
		}
		return pflag.NormalizedName(name)
	})
	fs.SortFlags = false
	fs.StringVarP(&f.file, "file", "f", "", "read targets from `FILE` (\"-\" for standard input)")
	fs.StringVarP(&f.ports, "ports", "p", "443", "ports to probe, as a `LIST` such as 443,8443,9000-9010")
	fs.StringVar(&f.scopePath, "scope", "", "`FILE` of in-scope IP addresses, CIDRs and ranges")
	fs.BoolVar(&f.includeOutOfScope, "include-out-of-scope", false, "also probe enumerated names outside --scope (except at loopback, private and other special-purpose addresses)")
	fs.BoolVar(&f.noEnum, "no-enum", false, "never enumerate subdomains of domain targets")
	fs.BoolVar(&f.active, "active", false, "also brute-force subdomains with dnsx (needs --wordlist)")
	fs.StringVar(&f.wordlist, "wordlist", "", "wordlist `FILE` for --active")
	fs.StringVar(&f.resolvers, "resolvers", "", "`FILE` of DNS resolvers to use instead of the system's, for pqsweep's own lookups and for dnsx")
	fs.StringVar(&f.verifyDNS, "verify-dns", "", "off by default. Ask a second DNS `RESOLVER` (ip or ip:port, plain DNS) about the names marked intercepted, and only those; probe what it answers instead, within --max-hosts; after 3 lookups in a row get no answer, it isn't asked again. Those names are sent to it, including names you typed. Use a resolver that doesn't filter: some public resolvers do (Quad9's default service answers NXDOMAIN for names it blocks). A filter on the network path can rewrite plain DNS to any resolver, so the same answer from both doesn't prove it genuine")
	fs.BoolVar(&f.ipv6, "ipv6", false, "also resolve and probe IPv6 (AAAA) addresses of names")
	fs.BoolVar(&f.allIPs, "all-ips", false, "probe every resolved address, not just the first of each family")
	fs.Uint64Var(&f.maxHosts, "max-hosts", target.DefaultMaxHosts, "refuse to probe more than `N` endpoints (addresses × ports, names included)")
	fs.BoolVar(&f.force, "force", false, "lift --max-hosts and allow IPv6 prefixes wider than /112")
	fs.BoolVar(&f.strict, "strict", false, "stop on any invalid target")
	fs.IntVarP(&f.concurrency, "concurrency", "c", pipeline.DefaultConcurrency, "probe `N` endpoints at once")
	fs.IntVar(&f.perHost, "per-host", pipeline.DefaultPerHost, "open at most `N` connections at once to one IP address")
	fs.IntVar(&f.parallelProbes, "parallel-probes", 1, "run up to `N` probes at once for one endpoint (1 is safest: some devices reset a second connection)")
	fs.Float64Var(&f.rate, "rate", pipeline.DefaultRate, "open at most `N` new connections per second, up to "+fmt.Sprint(maxRate)+"; also the rate given to naabu and dnsx (0: no limit, and those tools use their own defaults)")
	fs.DurationVar(&f.connectTimeout, "connect-timeout", probe.DefaultConnectTimeout, "give up on a TCP connection after `DUR`")
	fs.DurationVar(&f.timeout, "timeout", probe.DefaultHandshakeTimeout, "give up on a TLS handshake after `DUR`")
	fs.BoolVar(&f.quick, "quick", false, "same verdict, fewer handshakes: skip probes that can't change it (TLS 1.0/1.1 and spare key-exchange groups are reported not_tested)")
	fs.StringVar(&f.prescan, "prescan", "", "find open ports first with an external `SCANNER` (naabu)")
	fs.BoolVar(&f.openssl, "openssl", false, "also fetch each completed endpoint's served certificate chain with openssl s_client (one more connection), and cross-check pqsweep's reading of it; disagreements are noted. It confirms what was served, not the path Chrome would build, and changes no verdict")
	fs.StringVar(&f.format, "format", "auto", "standard output `MODE`: auto (a table on a terminal, JSON Lines when piped), table, jsonl or csv")
	fs.StringVarP(&f.jsonl, "jsonl", "o", "", "also write JSON Lines to `FILE`")
	fs.StringVar(&f.csv, "csv", "", "also write CSV to `FILE`")
	fs.StringVar(&f.sort, "sort", "best", "table and CSV `ORDER`: best or worst first")
	fs.BoolVar(&f.showUnassessed, "show-unassessed", false, "when enumerating, also show endpoints that couldn't be assessed in the table (CSV and JSON Lines always include them)")
	fs.StringVar(&f.colour, "colour", "auto", "colour the table: `MODE` is auto, always or never; NO_COLOR is respected")
	fs.StringVar(&f.failOn, "fail-on", "", "exit with status 2 if any endpoint meets one of these comma-separated `CONDITIONS`: amber or reconfigure (RECONFIGURE or worse), red or upgrade (UPGRADE), legacy (TLS 1.0/1.1 enabled), p256-ca (the certificate chain has, or for its root looks to have, an ECDSA P-256 CA key, which Chrome intends to distrust from "+assess.ChromeP256Distrust+"), intercepted (a name wasn't assessed because its DNS answer looks like a filter's: a block-page or sinkhole address, the answer for names that can't exist, or one certificate covering none of 10 or more names at one address, which may instead be a front end's default certificate). Apart from intercepted, a condition is never met by an endpoint that couldn't be assessed, or by an inconclusive check, so status 0 doesn't mean every endpoint passed")
	fs.BoolVar(&f.noProgress, "no-progress", false, "don't show the progress bar and running results on a terminal")
	fs.BoolVarP(&f.quiet, "quiet", "q", false, "only report errors on standard error")
	fs.BoolVarP(&f.verbose, "verbose", "v", false, "explain each endpoint that couldn't be assessed")
	fs.BoolVar(&f.showVersion, "version", false, "print the version and exit")
	err := fs.Parse(args)
	return fs, f, err
}

const helpHeader = `Usage: pqsweep [flags] TARGET...
       pqsweep [flags] -f targets.txt

Reports TLS versions and post-quantum (PQ) key-exchange group support for
endpoints you are authorised to assess.

A TARGET is an IP address, CIDR, range (a-b), host name or domain, optionally
with :port. A registrable domain such as example.com is enumerated: its
subdomains are looked up in public sources and probed too, which needs --scope
or --include-out-of-scope. To choose yourself, write host:example.com (probe
only that name) or domain:NAME (enumerate it).

Some features run an external tool, which must be on PATH:
  subfinder  enumerating a domain target (not with --no-enum or host:)
  dnsx       --active
  naabu      --prescan naabu
  openssl    --openssl (Homebrew's is used first if installed, then PATH's)
IP addresses, ranges and host names need no external tool.
`

// helpGroups gives the heading printed above the first flag of each group.
// The README's Flags section uses the same groups (a test compares them).
var helpGroups = map[string]string{
	"file":        "Targets and discovery",
	"concurrency": "Speed and politeness",
	"openssl":     "Certificate chains",
	"format":      "Output",
}

const helpExamples = `
Examples:
  pqsweep www.example.com
  pqsweep 203.0.113.0/24 -p 443,8443 --csv results.csv
  pqsweep example.com --scope our-ranges.txt

Exit status:
  0    done
  1    usage or configuration error (including a missing external tool)
  2    a --fail-on condition was met
  3    interrupted, an output failed, or a fatal error (the results so far
       are written; a run stopped while it reads targets, enumerates,
       resolves names or prescans has none, and leaves existing output files
       as they were)
  4    nothing could be assessed
  130  stopped at once by a second Ctrl-C: no table or CSV is written (JSON
       Lines already written are kept); a second SIGTERM, SIGHUP or SIGQUIT
       stops it the same way, with 143, 129 or 131
When more than one applies, 3 takes precedence over 2, and 2 over 4.
`

// verdictHelp is the legend of the verdicts and the caveat that goes with
// them. The wording is internal/assess's; this only lays it out.
func verdictHelp() string {
	var b strings.Builder
	b.WriteString("\nVerdicts (the table's RESULT column; tier in CSV and JSON Lines):\n")
	const indent = len("  NOT_ASSESSED  ")
	for _, e := range assess.Legend() {
		for i, line := range wrap(e.Meaning, helpWidth-indent) {
			left := ""
			if i == 0 {
				left = "  " + string(e.Tier)
			}
			b.WriteString(left + strings.Repeat(" ", indent-len(left)) + line + "\n")
		}
	}
	b.WriteString("\n")
	for _, line := range wrap(assess.Caveat, helpWidth) {
		b.WriteString(line + "\n")
	}
	return b.String()
}

const helpWidth = 80

// helpText lays the flags out within 80 columns.
func helpText(fs *pflag.FlagSet) string {
	type row struct{ group, left, desc string }
	var rows []row
	width := 0
	fs.VisitAll(func(fl *pflag.Flag) {
		if fl.Hidden {
			return
		}
		varname, usage := pflag.UnquoteUsage(fl)
		left := "      --" + fl.Name
		if fl.Shorthand != "" {
			left = "  -" + fl.Shorthand + ", --" + fl.Name
		}
		if fl.Value.Type() != "bool" {
			left += " " + varname
			if fl.DefValue != "" && fl.DefValue != "0" {
				usage += fmt.Sprintf(" (default %s)", fl.DefValue)
			}
		}
		rows = append(rows, row{helpGroups[fl.Name], left, usage})
		width = max(width, len([]rune(left)))
	})
	width += 2
	var b strings.Builder
	b.WriteString(helpHeader)
	for _, r := range rows {
		if r.group != "" {
			b.WriteString("\n" + r.group + ":\n")
		}
		b.WriteString(r.left + strings.Repeat(" ", width-len([]rune(r.left))))
		for i, line := range wrap(r.desc, helpWidth-width) {
			if i > 0 {
				b.WriteString(strings.Repeat(" ", width))
			}
			b.WriteString(line + "\n")
		}
	}
	b.WriteString(verdictHelp())
	b.WriteString(helpExamples)
	return b.String()
}

// wrap breaks s into lines of at most n characters at spaces.
func wrap(s string, n int) []string {
	var lines []string
	line := ""
	for _, w := range strings.Fields(s) {
		switch {
		case line == "":
			line = w
		case len([]rune(line))+1+len([]rune(w)) <= n:
			line += " " + w
		default:
			lines = append(lines, line)
			line = w
		}
	}
	return append(lines, line)
}
