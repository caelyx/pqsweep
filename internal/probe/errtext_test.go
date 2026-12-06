package probe

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
)

// A front end seen in practice: the large browser-like ClientHello is
// reset, the small fallback hangs.
func TestErrorExplainsBothBrowserLikeAndFallbackFailures(t *testing.T) {
	addr := rawServer(t, func(c net.Conn) {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		if binary.BigEndian.Uint16(hdr[3:5]) > 1024 {
			c.(*net.TCPConn).SetLinger(0)
			return
		}
		io.Copy(io.Discard, c) // silent
	})
	o := testOptions()
	o.HandshakeTimeout = 300 * time.Millisecond
	r := probeWith(t, o, addr)

	checkStatus(t, r, model.StatusHandshakeFailed)
	want := "browser-like offer: connection closed or reset by the server; classical fallback: TLS handshake timed out"
	if r.Error == nil || *r.Error != want {
		t.Errorf("error = %q\nwant    %q", str(r.Error), want)
	}
}
