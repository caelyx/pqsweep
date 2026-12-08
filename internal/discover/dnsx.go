package discover

// Adapter for the dnsx binary, used only for --active wordlist
// brute-forcing with wildcard filtering.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"

	"github.com/caelyx/pqsweep/internal/model"
)

const dnsxHint = "install it (https://github.com/projectdiscovery/dnsx) or drop --active"

// DNSX brute-forces subdomains of a domain from a wordlist.
type DNSX struct {
	Path      string       // empty means "dnsx" on PATH
	Wordlist  string       // --wordlist
	Resolvers []string     // DNS servers as ip:port; required (see Enumerate)
	Rate      float64      // --rate, rounded up for -rl; 0 leaves dnsx's default (no limit)
	Warn      func(string) // receives warnings for the operator; may be nil
}

// Available reports whether dnsx can be run (ErrNotInstalled if not).
func (d DNSX) Available() error {
	_, err := lookTool(d.Path, "dnsx", dnsxHint)
	return err
}

// Enumerate runs "dnsx -d domain-file -w wordlist -a -aaaa -auto-wildcard
// -silent -json -duc -r resolver-file". dnsx asks for A records only unless
// told otherwise, which loses IPv6-only names; and it emits a line for every
// word tried when only A is asked for, so only answered names count.
//
// dnsx reads each of -d, -r and -w as a file path if a file of that name
// exists, and as the value itself otherwise. Given "-d example.com" in a
// directory holding a file named example.com, it would brute-force the
// domains listed in that file. So the domain and the resolvers are written
// to temporary files that pqsweep owns, and those are what dnsx is given,
// with the wordlist's absolute path: each argument names a file that
// exists, wherever dnsx runs, and there is nothing left to guess.
func (d DNSX) Enumerate(ctx context.Context, domain string) ([]Name, error) {
	if len(d.Resolvers) == 0 {
		// Without -r, dnsx sends every guess to its built-in list of public
		// resolvers, not to the system's.
		return nil, errors.New("dnsx needs DNS resolvers: give --resolvers")
	}
	wordlist, err := filepath.Abs(d.Wordlist)
	if err != nil {
		return nil, err
	}
	domains, err := tempList("pqsweep-dnsx-domain-*.txt", []string{domain})
	if err != nil {
		return nil, err
	}
	defer os.Remove(domains)
	resolvers, err := tempList("pqsweep-dnsx-resolvers-*.txt", d.Resolvers)
	if err != nil {
		return nil, err
	}
	defer os.Remove(resolvers)
	args := []string{"-d", domains, "-w", wordlist, "-a", "-aaaa", "-auto-wildcard", "-silent", "-json", noUpdateCheck}
	args = append(args, "-r", resolvers)
	if d.Rate > 0 {
		args = append(args, "-rl", strconv.Itoa(int(math.Ceil(d.Rate))))
	}
	c := newNameCollector(model.SourceDNSX, domain, true)
	if err := runTool(ctx, d.Path, "dnsx", dnsxHint, d.Warn, c.add, args...); err != nil {
		return nil, err
	}
	c.report(d.Warn)
	if len(c.names) == 0 && d.Warn != nil {
		// dnsx exits 0 with no output both when nothing exists and when
		// every query failed (seen with a dead resolver), so say so.
		d.Warn(fmt.Sprintf("dnsx found no names under %s: either no word in the wordlist exists there, or its DNS queries failed (check the resolvers, and any dnsx message above)", domain))
	}
	return c.names, nil
}
