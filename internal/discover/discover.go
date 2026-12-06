// Package discover finds endpoints: it resolves names with the Go stdlib
// resolver, enumerates subdomains with subfinder (and dnsx with --active),
// and finds open ports with naabu for --prescan.
package discover

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
)

// Lookup is the result of resolving one name.
type Lookup struct {
	Addrs     []netip.Addr // IPv4 first, then IPv6, each in resolver order
	Canonical string       // end of the CNAME chain, if different from the name
	Status    model.Status // "" on success, else nxdomain or dns_error
	Err       error
	Detail    string // with dns_error, how the lookup failed, without the name ("timed out")
}

// Resolver resolves names with bounded concurrency.
type Resolver struct {
	Timeout time.Duration // per name, covering every retry (DefaultLookupTimeout)
	r       *net.Resolver
	network string
	sem     chan struct{}
}

// DefaultConcurrency is the number of lookups in flight.
const DefaultConcurrency = 50

// DefaultLookupTimeout bounds one name's lookups, so a dead resolver costs
// seconds per name rather than the resolver library's full retry budget.
const DefaultLookupTimeout = 10 * time.Second

// NewResolver uses the system's resolver configuration, or round-robins
// through servers ("ip:port") if any are given (--resolvers). With ipv6 it
// resolves AAAA as well as A.
func NewResolver(servers []string, ipv6 bool, concurrency int) *Resolver {
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	r := &net.Resolver{PreferGo: true}
	if len(servers) > 0 {
		var next atomic.Uint64
		r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			server := servers[(next.Add(1)-1)%uint64(len(servers))]
			var d net.Dialer
			return d.DialContext(ctx, network, server)
		}
	}
	network := "ip4"
	if ipv6 {
		network = "ip"
	}
	return &Resolver{Timeout: DefaultLookupTimeout, r: r, network: network, sem: make(chan struct{}, concurrency)}
}

// Resolve looks up host's addresses and canonical name.
func (r *Resolver) Resolve(ctx context.Context, host string) Lookup {
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return Lookup{Status: model.StatusDNSError, Err: ctx.Err()}
	}
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	fq := host + "." // absolute: no search-domain expansion
	ips, err := r.r.LookupNetIP(ctx, r.network, fq)
	if err != nil {
		// Go names the system resolver even when --resolvers is used, so
		// describe the failure by name only.
		var de *net.DNSError
		detail := err.Error()
		switch {
		case errors.As(err, &de) && de.IsNotFound:
			return Lookup{Status: model.StatusNXDomain, Err: fmt.Errorf("lookup %s: no such host", host)}
		case errors.As(err, &de) && de.IsTimeout, errors.Is(err, context.DeadlineExceeded):
			detail = "timed out"
		case errors.As(err, &de):
			detail = de.Err
		}
		return Lookup{Status: model.StatusDNSError, Err: fmt.Errorf("lookup %s: %s", host, detail), Detail: detail}
	}
	var l Lookup
	for _, ip := range ips {
		l.Addrs = append(l.Addrs, ip.Unmap())
	}
	slices.SortStableFunc(l.Addrs, func(a, b netip.Addr) int {
		switch {
		case a.Is4() == b.Is4():
			return 0
		case a.Is4():
			return -1
		}
		return 1
	})
	if cname, err := r.r.LookupCNAME(ctx, fq); err == nil {
		if c := strings.ToLower(strings.TrimSuffix(cname, ".")); c != host {
			l.Canonical = c
		}
	}
	return l
}

// Select returns the addresses to probe: the first of each family, or
// every address with --all-ips.
func Select(addrs []netip.Addr, all bool) []netip.Addr {
	if all {
		return addrs
	}
	var out []netip.Addr
	seen4, seen6 := false, false
	for _, a := range addrs {
		switch {
		case a.Is4() && !seen4:
			seen4 = true
			out = append(out, a)
		case a.Is6() && !seen6:
			seen6 = true
			out = append(out, a)
		}
	}
	return out
}

// ParseResolvers reads a --resolvers file: one IP or IP:port per line
// (port 53 by default); blank lines and # comments are ignored.
func ParseResolvers(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		text, _, _ := strings.Cut(sc.Text(), "#")
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		if ap, err := netip.ParseAddrPort(text); err == nil {
			out = append(out, ap.String())
			continue
		}
		a, err := netip.ParseAddr(text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %q isn't an IP address or IP:port", line, text)
		}
		out = append(out, netip.AddrPortFrom(a, 53).String())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("the resolvers file lists no resolvers")
	}
	return out, nil
}

// ParseResolvConf returns the name servers in resolv.conf text, as ip:53,
// in order and without duplicates. Lines it can't use are skipped, as are
// link-local servers with a zone (fe80::1%eth0), which can't be passed on
// to dnsx.
func ParseResolvConf(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil || a.Zone() != "" {
			continue
		}
		if s := netip.AddrPortFrom(a, 53).String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
