package probe

// Thin aliases for the shared loopback fixtures (internal/testutil/tlsfixture).

import "github.com/caelyx/pqsweep/internal/testutil/tlsfixture"

const fixtureCN = tlsfixture.CN

var (
	fixtureCert    = tlsfixture.Cert
	goServer       = tlsfixture.GoServer
	zServer        = tlsfixture.ZServer
	zServerWith    = tlsfixture.ZServerWith
	rawServer      = tlsfixture.RawServer
	closedPort     = tlsfixture.ClosedPort
	sizeLimitProxy = tlsfixture.SizeLimitProxy
	listen         = tlsfixture.Listen
	serveConns     = tlsfixture.ServeConns
	delayProxy     = tlsfixture.DelayProxy
	front          = tlsfixture.Front
)
