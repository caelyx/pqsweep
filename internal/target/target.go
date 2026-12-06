// Package target parses target arguments and files into
// model.Target values and expands address targets. It is pure: it does no
// I/O beyond the reader it is given, and no DNS.
package target

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"go4.org/netipx"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/caelyx/pqsweep/internal/model"
)

// DefaultMaxHosts is the default --max-hosts: a /16.
const DefaultMaxHosts = 65536

// minIPv6Bits is the widest IPv6 prefix allowed without --force.
const minIPv6Bits = 112

// Parse parses one target. Surrounding whitespace
// is ignored; Input holds the trimmed text.
func Parse(s string) (model.Target, error) {
	in := strings.TrimSpace(s)
	t, err := parse(in)
	if err != nil {
		return model.Target{}, fmt.Errorf("target %q: %w", in, err)
	}
	t.Input = in
	return t, nil
}

func parse(s string) (model.Target, error) {
	if s == "" {
		return model.Target{}, errors.New("empty target")
	}
	if strings.Contains(s, "://") {
		return model.Target{}, errors.New("looks like a URL; give the host and an optional port, e.g. www.example.com:8443")
	}
	if strings.ContainsAny(s, " \t,;") {
		return model.Target{}, errors.New("contains a space, comma or semicolon; put one target per line")
	}

	// An explicit "domain:" or "host:" prefix applies only when a name, not
	// a port number, follows it; "host:443" is the host "host" on port 443.
	var forced model.TargetKind
	for _, ep := range explicitPrefixes {
		if len(s) > len(ep.text) && strings.EqualFold(s[:len(ep.text)], ep.text) && !isDigits(s[len(ep.text):]) {
			s, forced = s[len(ep.text):], ep.kind
			break
		}
	}

	host, port, err := splitPort(s)
	if err != nil {
		return model.Target{}, err
	}

	prefixes, isAddr, err := parseAddrs(host)
	if isAddr {
		if forced != 0 {
			return model.Target{}, fmt.Errorf("the %s: prefix needs a name, not an address", forcedLabel(forced))
		}
		if err != nil {
			return model.Target{}, err
		}
		return model.Target{Kind: model.KindAddrs, Prefixes: prefixes, Port: port}, nil
	}

	name, kind, err := parseName(host)
	if err != nil {
		return model.Target{}, err
	}
	if forced != 0 {
		kind = forced
	}
	return model.Target{Kind: kind, Name: name, Port: port}, nil
}

var explicitPrefixes = []struct {
	text string
	kind model.TargetKind
}{
	{"domain:", model.KindDomain},
	{"host:", model.KindFQDN},
}

func forcedLabel(k model.TargetKind) string {
	for _, ep := range explicitPrefixes {
		if ep.kind == k {
			return strings.TrimSuffix(ep.text, ":")
		}
	}
	return "unknown"
}

// splitPort separates an optional ":port". Bare IPv6 addresses contain
// several colons and never carry a port; "[addr]:port" is the IPv6 form.
func splitPort(s string) (string, uint16, error) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return "", 0, errors.New("missing ]")
		}
		host, rest := s[1:end], s[end+1:]
		if rest == "" {
			return host, 0, nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", 0, errors.New("unexpected text after ]")
		}
		port, err := parsePort(rest[1:])
		return host, port, err
	}
	if strings.Count(s, ":") != 1 {
		return s, 0, nil
	}
	host, p, _ := strings.Cut(s, ":")
	port, err := parsePort(p)
	return host, port, err
}

func parsePort(s string) (uint16, error) {
	if s == "" {
		return 0, errors.New("missing port after ':'")
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 || !isDigits(s) {
		return 0, fmt.Errorf("invalid port %q (want 1–65535)", s)
	}
	return uint16(n), nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// parseAddrs reports whether host is an address form (IP, CIDR or dash
// range) and, if so, its canonical prefixes.
func parseAddrs(host string) ([]netip.Prefix, bool, error) {
	if strings.Contains(host, "%") {
		return nil, true, errors.New("IPv6 zones (%) aren't supported")
	}
	if strings.Contains(host, "/") {
		p, err := netip.ParsePrefix(host)
		if err != nil {
			// The library's error names its own functions: say it plainly.
			return nil, true, errors.New("not a valid CIDR (an address, a slash and a prefix length, such as 192.0.2.0/24)")
		}
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96) // as single addresses are unmapped
		}
		return []netip.Prefix{p.Masked()}, true, nil
	}
	if lo, hi, ok := strings.Cut(host, "-"); ok {
		start, errStart := netip.ParseAddr(lo)
		end, errEnd := netip.ParseAddr(hi)
		if errStart == nil && errEnd != nil && !strings.Contains(hi, ".") && !strings.Contains(hi, ":") {
			// nmap's "10.0.0.1-254". Left alone it would pass as a host
			// name and be sent to DNS.
			return nil, true, errors.New("looks like an nmap-style short range, which isn't supported; write both ends in full (10.0.0.1-10.0.0.254) or use CIDR notation (10.0.0.0/24)")
		}
		if errStart != nil || errEnd != nil {
			return nil, false, nil // not a range; perhaps a hyphenated name
		}
		start, end = start.Unmap(), end.Unmap()
		if start.Is4() != end.Is4() {
			return nil, true, errors.New("range start and end must be the same address family")
		}
		if end.Less(start) {
			return nil, true, errors.New("range start is after end")
		}
		return netipx.IPRangeFrom(start, end).Prefixes(), true, nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		return []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}, true, nil
	}
	return nil, false, nil
}

// parseName normalises a host name to its lower-case A-label form and
// applies the domain-vs-FQDN heuristic: a name equal to its registrable
// domain (eTLD+1) is a domain to enumerate.
func parseName(host string) (string, model.TargetKind, error) {
	name, err := normaliseName(strings.TrimSuffix(host, "."))
	if err != nil {
		return "", 0, err
	}
	suffix, icann := publicsuffix.PublicSuffix(name)
	if suffix == name {
		if icann {
			return "", 0, fmt.Errorf("%s is a public suffix, not a domain or host", name)
		}
		return name, model.KindFQDN, nil // e.g. a single-label internal name
	}
	// Only registrable domains under real ICANN suffixes are enumerated: names
	// under .lan, .local, .internal, home.arpa or private suffixes are
	// internal or third-party hosts, and must not be sent to public
	// enumeration sources.
	if icann && suffix != "home.arpa" {
		if apex, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil && apex == name {
			return name, model.KindDomain, nil
		}
	}
	return name, model.KindFQDN, nil
}

// normaliseName returns the lower-case A-label form of a host name. ASCII
// names are checked as DNS host names (letters, digits, hyphens and
// underscores, which names in real use contain), so valid names such as
// a---b.example.com pass; IDNA rules apply only to non-ASCII
// names and to xn-- labels.
func normaliseName(host string) (string, error) {
	name := strings.ToLower(host)
	if !isASCII(host) {
		var err error
		if name, err = idna.Lookup.ToASCII(host); err != nil {
			return "", fmt.Errorf("invalid name: %w", err)
		}
	}
	if err := checkLabels(name); err != nil {
		return "", err
	}
	return name, nil
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func checkLabels(name string) error {
	if name == "" || len(name) > 253 {
		return errors.New("invalid name: empty or longer than 253 characters")
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return errors.New("invalid name: empty label or label longer than 63 characters")
		}
		for i := range len(l) {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return fmt.Errorf("invalid name: %q contains %q (use letters, digits, hyphens and underscores)", l, c)
			}
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("invalid name: label %q starts or ends with a hyphen", l)
		}
		if strings.HasPrefix(l, "xn--") {
			if _, err := idna.Punycode.ToUnicode(l); err != nil {
				return fmt.Errorf("invalid name: label %q isn't valid punycode", l)
			}
		}
	}
	if isDigits(labels[len(labels)-1]) {
		return errors.New("invalid name: the last label is numeric (not an IP address either)")
	}
	return nil
}

// ParsePorts parses a --ports list such as "443,8443,9000-9010". Ports are
// de-duplicated and kept in first-seen order.
func ParsePorts(s string) ([]uint16, error) {
	if strings.TrimSpace(s) == "" {
		return nil, errors.New("empty port list")
	}
	var out []uint16
	seen := map[uint16]bool{}
	add := func(p uint16) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty entry in port list %q", s)
		}
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			p, err := parsePort(part)
			if err != nil {
				return nil, err
			}
			add(p)
			continue
		}
		from, err := parsePort(lo)
		if err != nil {
			return nil, err
		}
		to, err := parsePort(hi)
		if err != nil {
			return nil, err
		}
		if from > to {
			return nil, fmt.Errorf("invalid port range %q: start is after end", part)
		}
		for p := int(from); p <= int(to); p++ {
			add(uint16(p))
		}
	}
	return out, nil
}

// LineError is an invalid line in a targets file.
type LineError struct {
	Line int
	Text string
	Err  error
}

func (e LineError) Error() string { return fmt.Sprintf("line %d: %v", e.Line, e.Err) }

func (e LineError) Unwrap() error { return e.Err }

// ParseList parses a targets file: one target per line; blank lines and
// "#" comments (whole-line or trailing) are ignored, as is a UTF-8
// byte-order mark at the start of the file. Invalid lines are
// returned as errors and skipped, so the caller decides whether to abort.
func ParseList(r io.Reader) ([]model.Target, []LineError) {
	var (
		targets []model.Target
		errs    []LineError
		line    int
	)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line++
		text := sc.Text()
		if line == 1 {
			text = strings.TrimPrefix(text, "\xef\xbb\xbf") // a UTF-8 byte-order mark
		}
		text, _, _ = strings.Cut(text, "#")
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		t, err := Parse(text)
		if err != nil {
			errs = append(errs, LineError{Line: line, Text: text, Err: err})
			continue
		}
		t.Line = line
		targets = append(targets, t)
	}
	if err := sc.Err(); err != nil {
		errs = append(errs, LineError{Line: line + 1, Err: err})
	}
	return targets, errs
}

// Collect parses command-line targets and, if file is non-nil, a targets
// file called fileName. It returns the valid targets and one error per
// invalid target, naming the file and line; the caller decides whether
// invalid targets are fatal (--strict).
func Collect(args []string, file io.Reader, fileName string) ([]model.Target, []error) {
	var targets []model.Target
	var errs []error
	for _, a := range args {
		t, err := Parse(a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		targets = append(targets, t)
	}
	if file != nil {
		ts, lineErrs := ParseList(file)
		for _, e := range lineErrs {
			errs = append(errs, fmt.Errorf("%s %w", fileName, e))
		}
		targets = append(targets, ts...)
	}
	return targets, errs
}

// Warnings returns a message for each target that is valid but may not
// mean what its author intended. So far that is one case: an unbracketed
// IPv6 literal is always an address, but if dropping its last
// group leaves a valid address and that group reads as a port number, the
// author may have meant address:port.
func Warnings(ts []model.Target) []string {
	var out []string
	for _, t := range ts {
		if addr, port, ok := ipv6WithPortLook(t.Input); ok {
			out = append(out, fmt.Sprintf("%s is read as the IPv6 address %s, with no port; if you meant port %s on %s, write [%s]:%s",
				describe(t), t.Input, port, addr, addr, port))
		}
	}
	return out
}

// ipv6WithPortLook reports whether s is a bare IPv6 address that could
// also be read as addr:port.
func ipv6WithPortLook(s string) (addr, port string, ok bool) {
	if strings.ContainsAny(s, "[]/-") {
		return "", "", false
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() {
		return "", "", false
	}
	i := strings.LastIndex(s, ":")
	addr, port = s[:i], s[i+1:]
	if strings.HasPrefix(port, "0") {
		return "", "", false
	}
	if _, err := parsePort(port); err != nil {
		return "", "", false
	}
	if b, err := netip.ParseAddr(addr); err != nil || !b.Is6() {
		return "", "", false
	}
	return addr, port, true
}

// CheckLimits enforces the expansion limits: the total number of endpoints
// (addresses × ports) across all targets may not exceed maxHosts, and no
// IPv6 prefix may be wider than /112. A name target counts as one address
// here, before it is resolved or enumerated; pipeline.CheckPlanned applies
// the limit again to what was actually planned. A target with an explicit
// port counts that port only. force lifts both limits.
func CheckLimits(ts []model.Target, ports []uint16, maxHosts uint64, force bool) error {
	if force {
		return nil
	}
	var total uint64
	for _, t := range ts {
		perAddr := uint64(len(ports))
		if t.Port != 0 {
			perAddr = 1
		}
		if t.Kind != model.KindAddrs {
			total = AddSaturating(total, perAddr)
		}
		for _, p := range t.Prefixes {
			if p.Addr().Is6() && p.Bits() < minIPv6Bits {
				return fmt.Errorf("%s: IPv6 prefix %s is wider than /%d; use --force to allow it", describe(t), p, minIPv6Bits)
			}
			total = AddSaturating(total, mulSaturating(PrefixSize(p), perAddr))
		}
		if total > maxHosts {
			noun := "endpoints"
			if total == 1 {
				noun = "endpoint"
			}
			return fmt.Errorf("%s brings the total to %d %s (addresses × ports), over --max-hosts %d; use --force to allow it", describe(t), total, noun, maxHosts)
		}
	}
	return nil
}

func describe(t model.Target) string {
	if t.Line > 0 {
		return fmt.Sprintf("target %q (line %d)", t.Input, t.Line)
	}
	return fmt.Sprintf("target %q", t.Input)
}

// PrefixSize is the number of addresses in p, saturating at MaxUint64.
func PrefixSize(p netip.Prefix) uint64 {
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits >= 64 {
		return math.MaxUint64
	}
	return 1 << hostBits
}

func mulSaturating(a, b uint64) uint64 {
	if b != 0 && a > math.MaxUint64/b {
		return math.MaxUint64
	}
	return a * b
}

// AddSaturating adds without overflowing past MaxUint64.
func AddSaturating(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}
