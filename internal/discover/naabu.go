package discover

// Adapter for the naabu binary, used only for --prescan naabu.
// naabu applies every -p port to every listed host, so it runs once per
// port with only the hosts that need that port: nothing is scanned that
// the user didn't ask for.

import (
	"context"
	"encoding/json"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
)

const naabuHint = "install it (https://github.com/projectdiscovery/naabu) or drop --prescan"

// Naabu runs a TCP connect scan.
type Naabu struct {
	Path string       // empty means "naabu" on PATH
	Rate float64      // --rate, rounded up for -rate; 0 leaves naabu's default (1,000 packets/s)
	Warn func(string) // receives warnings for the operator; may be nil
}

// Available reports whether naabu can be run (ErrNotInstalled if not).
func (n Naabu) Available() error {
	_, err := lookTool(n.Path, "naabu", naabuHint)
	return err
}

// Open returns which of eps have an open TCP port.
func (n Naabu) Open(ctx context.Context, eps []netip.AddrPort) (map[netip.AddrPort]bool, error) {
	byPort := map[uint16][]netip.Addr{}
	seen := map[netip.AddrPort]bool{}
	var ports []uint16
	for _, ep := range eps {
		if seen[ep] {
			continue
		}
		seen[ep] = true
		if _, ok := byPort[ep.Port()]; !ok {
			ports = append(ports, ep.Port())
		}
		byPort[ep.Port()] = append(byPort[ep.Port()], ep.Addr())
	}
	slices.Sort(ports)

	open := map[netip.AddrPort]bool{}
	for _, p := range ports {
		if err := n.scan(ctx, byPort[p], p, func(ep netip.AddrPort) {
			if seen[ep] { // ignore anything we didn't ask about
				open[ep] = true
			}
		}); err != nil {
			return nil, err
		}
	}
	return open, nil
}

func (n Naabu) scan(ctx context.Context, hosts []netip.Addr, port uint16, found func(netip.AddrPort)) error {
	addrs := make([]string, len(hosts))
	for i, h := range hosts {
		addrs[i] = h.String()
	}
	list, err := tempList("pqsweep-naabu-*.txt", addrs)
	if err != nil {
		return err
	}
	defer os.Remove(list)

	args := []string{"-list", list, "-p", strconv.Itoa(int(port)), "-s", "c", "-json", "-silent", noUpdateCheck}
	if n.Rate > 0 {
		args = append(args, "-rate", strconv.Itoa(int(math.Ceil(n.Rate)))) // naabu rejects 0
	}
	return runTool(ctx, n.Path, "naabu", naabuHint, n.Warn, func(line []byte) bool {
		var rec struct {
			IP   string `json:"ip"`
			Port int    `json:"port"`
		}
		if json.Unmarshal(line, &rec) != nil {
			return false
		}
		a, err := netip.ParseAddr(rec.IP)
		if err != nil || rec.Port <= 0 || rec.Port > 65535 {
			return false
		}
		found(netip.AddrPortFrom(a.Unmap(), uint16(rec.Port)))
		return true
	}, args...)
}
