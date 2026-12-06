package model

import "net/netip"

// Endpoint is what one probe sequence targets: (ip, port, sni). The same
// (ip, port) with different SNI values are different endpoints.
type Endpoint struct {
	IP   netip.Addr
	Port uint16
	SNI  string // empty: no SNI is sent
}

// Addr is the endpoint's dialable address.
func (e Endpoint) Addr() netip.AddrPort { return netip.AddrPortFrom(e.IP, e.Port) }
