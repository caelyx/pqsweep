// Package fakedns is a test fixture: a tiny authoritative DNS server on
// 127.0.0.1 (UDP and TCP) answering from an in-memory zone. Only tests
// import it, so it is never linked into pqsweep.
package fakedns

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Zone maps lower-case names (no trailing dot) to records. "*.example.test"
// answers any name under example.test that has no records of its own, as
// wildcard DNS does; "*" answers every name, as a resolver that answers
// names that don't exist does.
type Zone map[string]Records

// Records for one name. CNAME, if set, is followed for address queries.
type Records struct {
	A     []string
	AAAA  []string
	CNAME string
	// ServFail makes every query for the name fail with SERVFAIL.
	ServFail bool
}

// Server is a running fake DNS server.
type Server struct {
	Addr    string // "127.0.0.1:port", the same for UDP and TCP
	zone    Zone
	queries atomic.Int64
}

// Queries is how many queries the server has answered.
func (s *Server) Queries() int64 { return s.queries.Load() }

// Start runs a server for zone until the test ends.
func Start(t testing.TB, zone Zone) *Server {
	t.Helper()
	ln, pc := Listen(t)
	s := &Server{Addr: pc.LocalAddr().String(), zone: zone}

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := s.answer(buf[:n]); resp != nil {
				pc.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				for {
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					msg := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, msg); err != nil {
						return
					}
					resp := s.answer(msg)
					out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
					c.Write(append(out, resp...))
				}
			}()
		}
	}()
	return s
}

// Listen binds TCP and UDP on one free 127.0.0.1 port, both closed when the
// test ends. Fixtures that need the pair use this rather than binding it
// themselves (see listen).
func Listen(t testing.TB) (net.Listener, net.PacketConn) {
	t.Helper()
	ln, pc, err := listen(func(addr string) (net.PacketConn, error) { return net.ListenPacket("udp", addr) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	return ln, pc
}

// listenAttempts is how many ports listen tries before giving up.
const listenAttempts = 8

// listen binds TCP and UDP on one loopback port. TCP picks the port: a UDP
// ":0" bind knows nothing about TCP state, so the UDP-first order landed on
// TCP ports still in use or in TIME_WAIT a few times in a hundred. If the UDP
// bind on the TCP port fails, a fresh port is tried.
func listen(listenUDP func(addr string) (net.PacketConn, error)) (net.Listener, net.PacketConn, error) {
	var err error
	for range listenAttempts {
		var ln net.Listener
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			continue
		}
		var pc net.PacketConn
		if pc, err = listenUDP(ln.Addr().String()); err != nil {
			ln.Close()
			continue
		}
		return ln, pc, nil
	}
	return nil, nil, err
}

func (s *Server) answer(query []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	s.queries.Add(1)
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))

	rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionAvailable: true}
	var answers []dnsmessage.Resource
	rec, ok := s.lookup(name)
	switch {
	case !ok:
		rh.RCode = dnsmessage.RCodeNameError
	case rec.ServFail:
		rh.RCode = dnsmessage.RCodeServerFailure
	default:
		answers = s.records(name, q.Type, 0)
	}

	b := dnsmessage.NewBuilder(nil, rh)
	b.EnableCompression()
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	for _, a := range answers {
		switch body := a.Body.(type) {
		case *dnsmessage.AResource:
			b.AResource(a.Header, *body)
		case *dnsmessage.AAAAResource:
			b.AAAAResource(a.Header, *body)
		case *dnsmessage.CNAMEResource:
			b.CNAMEResource(a.Header, *body)
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// lookup finds name's records: its own, else the nearest wildcard above
// it, else the catch-all.
func (s *Server) lookup(name string) (Records, bool) {
	if rec, ok := s.zone[name]; ok {
		return rec, true
	}
	for rest := name; ; {
		_, parent, ok := strings.Cut(rest, ".")
		if !ok {
			break
		}
		if rec, ok := s.zone["*."+parent]; ok {
			return rec, true
		}
		rest = parent
	}
	rec, ok := s.zone["*"]
	return rec, ok
}

func (s *Server) records(name string, qt dnsmessage.Type, depth int) []dnsmessage.Resource {
	rec, ok := s.lookup(name)
	if !ok || depth > 8 {
		return nil
	}
	hdr := func(t dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Type: t, Class: dnsmessage.ClassINET, TTL: 60}
	}
	if rec.CNAME != "" {
		out := []dnsmessage.Resource{{Header: hdr(dnsmessage.TypeCNAME),
			Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(rec.CNAME + ".")}}}
		if qt == dnsmessage.TypeCNAME {
			return out
		}
		return append(out, s.records(rec.CNAME, qt, depth+1)...)
	}
	var out []dnsmessage.Resource
	switch qt {
	case dnsmessage.TypeA:
		for _, a := range rec.A {
			out = append(out, dnsmessage.Resource{Header: hdr(dnsmessage.TypeA),
				Body: &dnsmessage.AResource{A: netip.MustParseAddr(a).As4()}})
		}
	case dnsmessage.TypeAAAA:
		for _, a := range rec.AAAA {
			out = append(out, dnsmessage.Resource{Header: hdr(dnsmessage.TypeAAAA),
				Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(a).As16()}})
		}
	}
	return out
}
