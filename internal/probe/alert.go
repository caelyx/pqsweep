package probe

import (
	"crypto/tls"
	"errors"
	"net"
)

// alertByText maps an alert's description, as crypto/tls prints it, back to
// its code. crypto/tls doesn't expose received alerts as tls.AlertError
// (that type is only used for QUIC): it returns *net.OpError{Op: "remote
// error", Err: alert(n)} with an unexported alert type. tls.AlertError(n)
// prints exactly as alert(n) does, so this reverse table recovers the code
// using public API only. TestEnginesReportReceivedAlertCodes
// fails if a Go release breaks this.
var alertByText = func() map[string]uint8 {
	m := make(map[string]uint8, 256)
	for i := range 256 {
		m[tls.AlertError(uint8(i)).Error()] = uint8(i)
	}
	return m
}()

// stdRemoteAlert returns the code of an alert received from the server.
func stdRemoteAlert(err error) (uint8, bool) {
	var oe *net.OpError
	if !errors.As(err, &oe) || oe.Op != "remote error" || oe.Err == nil {
		return 0, false
	}
	code, ok := alertByText[oe.Err.Error()]
	return code, ok
}
