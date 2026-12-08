package fakedns

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
)

// The TCP listener picks the port and UDP follows it. If the UDP bind on
// that port fails, listen starts again with a fresh port rather than
// failing the test.
func TestListenRetriesWithAFreshPortWhenUDPBindFails(t *testing.T) {
	var tried []string
	udp := func(addr string) (net.PacketConn, error) {
		tried = append(tried, addr)
		if len(tried) == 1 {
			return nil, &net.OpError{Op: "listen", Err: syscall.EADDRINUSE}
		}
		return net.ListenPacket("udp", addr)
	}
	ln, pc, err := listen(udp)
	if err != nil {
		t.Fatalf("listen = %v, want a retry to succeed", err)
	}
	defer ln.Close()
	defer pc.Close()
	if len(tried) != 2 || tried[0] == tried[1] {
		t.Errorf("UDP binds tried = %v, want two different ports", tried)
	}
	if ln.Addr().String() != pc.LocalAddr().String() || ln.Addr().String() != tried[1] {
		t.Errorf("TCP %v and UDP %v must share the second port %v", ln.Addr(), pc.LocalAddr(), tried[1])
	}
}

func TestListenGivesUpAfterRepeatedFailures(t *testing.T) {
	n := 0
	want := &net.OpError{Op: "listen", Err: syscall.EADDRINUSE}
	_, _, err := listen(func(string) (net.PacketConn, error) { n++; return nil, want })
	if !errors.Is(err, syscall.EADDRINUSE) || n != listenAttempts {
		t.Errorf("listen = %v after %d attempts, want EADDRINUSE after %d", err, n, listenAttempts)
	}
}

// "*.example.test" answers any name under example.test with no records
// of its own (wildcard DNS); "*" answers every name (a resolver that
// answers names that don't exist).
func TestWildcards(t *testing.T) {
	s := Start(t, Zone{
		"*.example.test":   {A: []string{"192.0.2.9"}},
		"www.example.test": {A: []string{"192.0.2.1"}},
	})
	r := resolverFor(s)
	for name, want := range map[string]string{"www.example.test": "192.0.2.1", "zz.example.test": "192.0.2.9", "a.b.example.test": "192.0.2.9"} {
		got, err := r.LookupHost(context.Background(), name)
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("%s: %v %v; want %s", name, got, err, want)
		}
	}
	if _, err := r.LookupHost(context.Background(), "other.test"); err == nil {
		t.Error("a name outside the wildcard resolved")
	}
	all := resolverFor(Start(t, Zone{"*": {A: []string{"203.0.113.9"}}}))
	if got, err := all.LookupHost(context.Background(), "qwzxkjvbn"); err != nil || got[0] != "203.0.113.9" {
		t.Errorf("catch-all: %v %v", got, err)
	}
}

func resolverFor(s *Server) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, s.Addr)
	}}
}
