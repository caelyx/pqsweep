package fakedns

import (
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
