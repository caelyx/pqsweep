package discover

// Adapter for the dnsx binary, used only for --active wordlist
// brute-forcing with wildcard filtering.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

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

// Enumerate runs "dnsx -d domain -w wordlist -a -aaaa -auto-wildcard
// -silent -json -duc -r resolvers". dnsx asks for A records only unless told
// otherwise, which loses IPv6-only names; and it emits a line for every word
// tried when only A is asked for, so only answered names count.
func (d DNSX) Enumerate(ctx context.Context, domain string) ([]Name, error) {
	if len(d.Resolvers) == 0 {
		// Without -r, dnsx sends every guess to its built-in list of public
		// resolvers, not to the system's.
		return nil, errors.New("dnsx needs DNS resolvers: give --resolvers")
	}
	args := []string{"-d", domain, "-w", d.Wordlist, "-a", "-aaaa", "-auto-wildcard", "-silent", "-json", noUpdateCheck}
	args = append(args, "-r", strings.Join(d.Resolvers, ","))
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
