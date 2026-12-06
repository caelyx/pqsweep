package probe

import (
	"context"
	"crypto/tls"
	"testing"
	"time"
)

func benchProbe(b *testing.B, o Options, addr string) {
	b.Helper()
	p := New(o)
	ep := endpoint(b, addr, "")
	handshakes := 0
	for b.Loop() {
		handshakes += p.Probe(context.Background(), ep).Probes
	}
	b.ReportMetric(float64(handshakes)/float64(b.N), "handshakes/op")
	b.ReportMetric(float64(handshakes)/b.Elapsed().Seconds(), "handshakes/s")
}

// BenchmarkProbeEndpoint measures one full probe sequence against a
// loopback Go server.
func BenchmarkProbeEndpoint(b *testing.B) {
	benchProbe(b, Options{}, goServer(b, &tls.Config{}))
}

// BenchmarkProbeEndpointQuick is the same with --quick.
func BenchmarkProbeEndpointQuick(b *testing.B) {
	benchProbe(b, Options{Quick: true}, goServer(b, &tls.Config{}))
}

// BenchmarkProbeOverLatency simulates 25 ms each way and compares one probe
// at a time (the default) with --parallel-probes 4 --per-host 4.
func BenchmarkProbeOverLatency(b *testing.B) {
	addr := delayProxy(b, goServer(b, &tls.Config{}), 25*time.Millisecond)
	for _, c := range []struct {
		name string
		cap  int
	}{{"parallel-probes=1", 1}, {"parallel-probes=4", 4}} {
		b.Run(c.name, func(b *testing.B) {
			benchProbe(b, Options{ParallelProbes: c.cap, Acquire: capAcquire(c.cap)}, addr)
		})
	}
}
