// Package report writes results as JSON Lines, CSV or a terminal table.
// Writers only format: the verdict comes from internal/assess.
package report

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/caelyx/pqsweep/internal/model"
)

// Format is a stdout format (--format).
type Format string

const (
	FormatTable Format = "table"
	FormatJSONL Format = "jsonl"
	FormatCSV   Format = "csv"
)

// ResolveFormat applies --format: "auto" is a table on a terminal and
// JSON Lines when stdout is piped or redirected.
func ResolveFormat(mode string, stdoutTTY bool) (Format, error) {
	switch mode {
	case "auto":
		if stdoutTTY {
			return FormatTable, nil
		}
		return FormatJSONL, nil
	case "table", "jsonl", "csv":
		return Format(mode), nil
	}
	return "", fmt.Errorf("--format: unknown mode %q (want auto, table, jsonl or csv)", mode)
}

// ColourEnabled applies --colour to an output stream. In "auto"
// mode colour is off when NO_COLOR is set and non-empty, when TERM=dumb, or
// when the stream isn't a terminal.
func ColourEnabled(mode string, getenv func(string) string, tty bool) (bool, error) {
	switch mode {
	case "always":
		return true, nil
	case "never":
		return false, nil
	case "auto":
		return tty && getenv("NO_COLOR") == "" && getenv("TERM") != "dumb", nil
	}
	return false, fmt.Errorf("--colour: unknown mode %q (want auto, always or never)", mode)
}

// Order is the table and CSV row order (--sort).
type Order int

const (
	OrderBest  Order = iota // GOOD first
	OrderWorst              // UPGRADE first; NOT_ASSESSED stays last either way
)

// ParseOrder parses --sort.
func ParseOrder(s string) (Order, error) {
	switch s {
	case "best":
		return OrderBest, nil
	case "worst":
		return OrderWorst, nil
	}
	return 0, fmt.Errorf("--sort: unknown order %q (want best or worst)", s)
}

// sortResults orders by tier, then host (names before addresses, names
// label by label from the right, addresses numerically), then port, then IP.
func sortResults(rs []model.Result, o Order) {
	tierKey := func(r model.Result) int {
		if o == OrderWorst && r.Assessment.Tier != model.TierNotAssessed {
			return -r.Assessment.TierRank
		}
		return r.Assessment.TierRank
	}
	slices.SortStableFunc(rs, func(a, b model.Result) int {
		return cmp.Or(
			cmp.Compare(tierKey(a), tierKey(b)),
			compareHosts(a, b),
			cmp.Compare(a.Port, b.Port),
			compareIPs(a.IP, b.IP),
		)
	})
}

func fqdn(r model.Result) string {
	if r.FQDN == nil {
		return ""
	}
	return *r.FQDN
}

func compareHosts(a, b model.Result) int {
	na, nb := fqdn(a), fqdn(b)
	switch {
	case na != "" && nb != "":
		return compareNames(na, nb)
	case na != "":
		return -1
	case nb != "":
		return 1
	}
	return compareIPs(a.IP, b.IP)
}

// compareNames compares DNS names label by label from the right, so names
// group by top-level domain, then by domain, and a domain comes before its
// subdomains: d.c.b.a.com < a.b.c.d.com < a.a.a.a.edu, and
// example.com < www.example.com. This is DNSSEC's canonical name order
// (RFC 4034, section 6.1). Names arrive normalised by target.Parse:
// lower-case A-labels with no trailing dot and no empty labels.
func compareNames(a, b string) int {
	for a != "" && b != "" {
		var la, lb string
		a, la = cutLastLabel(a)
		b, lb = cutLastLabel(b)
		if c := strings.Compare(la, lb); c != 0 {
			return c
		}
	}
	// All labels compared so far are equal: the name with labels left over
	// is the subdomain, and sorts after.
	return cmp.Compare(len(a), len(b))
}

// cutLastLabel splits a name into everything before its last label and
// that label.
func cutLastLabel(name string) (rest, label string) {
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return "", name
	}
	return name[:i], name[i+1:]
}

func compareIPs(a, b string) int {
	pa, errA := netip.ParseAddr(a)
	pb, errB := netip.ParseAddr(b)
	if errA != nil || errB != nil {
		return strings.Compare(a, b)
	}
	return pa.Compare(pb)
}

const maxNameWidth = 60

// HostCell is the table's Host column: the FQDN if there is
// one, otherwise the IP; ":port" unless 443; " (ip)" with --all-ips;
// names longer than 60 characters middle-truncated.
func HostCell(r model.Result, allIPs bool) string {
	name := fqdn(r)
	cell := truncateMiddle(name, maxNameWidth)
	if name == "" {
		cell = r.IP
	}
	if r.Port != 443 {
		if name == "" && strings.Contains(r.IP, ":") {
			cell = "[" + r.IP + "]"
		}
		cell += ":" + strconv.Itoa(r.Port)
	}
	if allIPs && name != "" && r.IP != "" {
		cell += " (" + r.IP + ")"
	}
	return cell
}

func truncateMiddle(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	head := max / 2 // characters kept before the ellipsis
	tail := max - 1 - head
	return string(runes[:head]) + "…" + string(runes[len(runes)-tail:])
}

// formatElapsed renders a run time for the summary line.
func formatElapsed(d time.Duration) string {
	s := int(d.Round(time.Second).Seconds())
	if s < 60 {
		return fmt.Sprintf("%d s", s)
	}
	return fmt.Sprintf("%d min %d s", s/60, s%60)
}

func runeWidth(s string) int { return utf8.RuneCountInString(s) }

// FormatCount writes n with thousands separators, e.g. 8,192.
func FormatCount(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
