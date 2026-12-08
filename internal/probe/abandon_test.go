package probe

// A zcrypto handshake that overruns its deadline is abandoned: zcrypto does
// CPU work (RSA with a public exponent the server chooses) that no deadline
// interrupts, so the probe stops waiting for it instead.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/model"
)

// hostileExponentBits is the size of the hostile certificate's RSA public
// exponent; the work is proportional to it. The handshake costs about 3 s
// of CPU with it on a 2020s x86 core: long enough to overrun the 600 ms
// the test below allows it (timeout, mTLS read and grace) by five times
// there, and still by about three on a core twice as fast; short enough
// that the abandoned handshake finishes soon after the test.
const hostileExponentBits = 80000

// hugeExponentCert is a self-signed certificate whose RSA key has an
// 8192-bit modulus and a public exponent of hostileExponentBits bits.
// zcrypto checks a self-signed certificate's signature while parsing it
// (one modular exponentiation with the exponent), and doesn't bound the
// exponent's size.
func hugeExponentCert(t *testing.T) (der []byte, modulusLen int) {
	t.Helper()
	b := make([]byte, 1024)
	rand.Read(b)
	b[0] |= 0x80
	b[len(b)-1] |= 1 // any odd 8192-bit number will do
	n := new(big.Int).SetBytes(b)
	e := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), hostileExponentBits), big.NewInt(1))
	pub, err := asn1.Marshal(struct{ N, E *big.Int }{n, e})
	if err != nil {
		t.Fatal(err)
	}
	name, err := asn1.Marshal(pkix.Name{CommonName: "hostile"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	sha256RSA := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, Parameters: asn1.NullRawValue}
	rsaKey := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.NullRawValue}
	type spki struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	type tbsCert struct {
		Serial   *big.Int
		SigAlg   pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity struct{ NotBefore, NotAfter time.Time }
		Subject  asn1.RawValue
		SPKI     spki
	}
	tbs := tbsCert{
		Serial: big.NewInt(1), SigAlg: sha256RSA,
		Issuer: asn1.RawValue{FullBytes: name}, Subject: asn1.RawValue{FullBytes: name},
		SPKI: spki{rsaKey, asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)}},
	}
	tbs.Validity.NotBefore = time.Now().Add(-time.Hour).UTC()
	tbs.Validity.NotAfter = time.Now().Add(time.Hour).UTC()
	sig := make([]byte, len(b))
	sig[len(sig)-1] = 2 // a "signature" smaller than the modulus
	der, err = asn1.Marshal(struct {
		TBS    tbsCert
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}{tbs, sha256RSA, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	return der, len(b)
}

// offersRSASHA1 reports whether a TLS 1.2 ClientHello body lists
// rsa_pkcs1_sha1 (0x0201) in signature_algorithms: zcrypto does,
// crypto/tls doesn't.
func offersRSASHA1(b []byte) bool {
	if len(b) < 4+2+32 {
		return false
	}
	p := b[4+2+32:]
	skip := func(lenBytes int) bool { // a length-prefixed field
		if len(p) < lenBytes {
			return false
		}
		n := 0
		for i := range lenBytes {
			n = n<<8 | int(p[i])
		}
		if len(p) < lenBytes+n {
			return false
		}
		p = p[lenBytes+n:]
		return true
	}
	// Session ID, cipher suites, compression methods, then the extensions' length.
	if !skip(1) || !skip(2) || !skip(1) || len(p) < 2 {
		return false
	}
	p = p[2:]
	for len(p) >= 4 {
		typ, n := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if len(p) < 4+n {
			return false
		}
		if typ == 0x000d && n >= 2 { // signature_algorithms
			for l := p[6 : 4+n]; len(l) >= 2; l = l[2:] {
				if l[0] == 2 && l[1] == 1 {
					return true
				}
			}
		}
		p = p[4+n:]
	}
	return false
}

func handshakeMsg(typ byte, body []byte) []byte {
	return append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// hugeExponentServer refuses every ClientHello with handshake_failure
// except one offering rsa_pkcs1_sha1 (zcrypto's), which gets a TLS 1.2
// ECDHE_RSA flight with hugeExponentCert, signed with that key.
func hugeExponentServer(t *testing.T) string {
	der, modulusLen := hugeExponentCert(t)
	sh := []byte{3, 3}
	sh = append(sh, make([]byte, 32)...)
	sh = append(sh, 0, 0xc0, 0x2f, 0) // no session ID, ECDHE_RSA_WITH_AES_128_GCM_SHA256, no compression
	certs := append([]byte{byte(len(der) >> 16), byte(len(der) >> 8), byte(len(der))}, der...)
	certMsg := append([]byte{byte(len(certs) >> 16), byte(len(certs) >> 8), byte(len(certs))}, certs...)
	ske := []byte{3, 0, 0x1d, 32} // named curve X25519, a 32-byte share
	ske = append(ske, make([]byte, 32)...)
	ske[4] = 9
	ske = append(ske, 2, 1, byte(modulusLen>>8), byte(modulusLen)) // rsa_pkcs1_sha1
	sig := make([]byte, modulusLen)
	sig[modulusLen-1] = 3
	ske = append(ske, sig...)
	var flight []byte
	for _, m := range [][]byte{handshakeMsg(2, sh), handshakeMsg(11, certMsg), handshakeMsg(12, ske), handshakeMsg(14, nil)} {
		flight = append(flight, m...)
	}
	return rawServer(t, func(c net.Conn) {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		if !offersRSASHA1(body) {
			c.Write([]byte{21, 3, 3, 0, 2, 2, alertHandshakeFailure})
			return
		}
		for f := flight; len(f) > 0; {
			n := min(len(f), 16384)
			c.Write(append([]byte{22, 3, 3, byte(n >> 8), byte(n)}, f[:n]...))
			f = f[n:]
		}
		io.Copy(io.Discard, c)
	})
}

// waitForAbandoned waits until no abandoned handshake counted by h is
// still running: the count must come down when they finish, and later
// tests must not find the process-wide limit taken.
func waitForAbandoned(t *testing.T, h *abandonedHandshakes, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for h.n.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d abandoned handshakes still counted after %v", h.n.Load(), within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A hostile server's zcrypto handshake costs seconds of CPU; the probe
// gives up on it at the deadline, and reports the version inconclusive and
// why.
func TestProbeAbandonsAZcryptoHandshakeThatOverrunsTheTimeout(t *testing.T) {
	o := testOptions()
	o.HandshakeTimeout = 300 * time.Millisecond
	o.MTLSRead = 50 * time.Millisecond
	addr := hugeExponentServer(t)
	start := time.Now()
	r := New(o).Probe(context.Background(), endpoint(t, addr, ""))
	took := time.Since(start)
	defer waitForAbandoned(t, &zcryptoAbandoned, time.Minute)
	t.Logf("took %v; probes %d; versions %v; error %q", took, r.Probes, r.TLS.Versions, str(r.Error))
	// About a dozen attempts, each refused at once but the zcrypto one,
	// which takes the whole deadline and the grace period. The allowance
	// is for slow, busy CI runners: that the probe didn't wait for the
	// handshake is shown by the outcome and the count below.
	if limit := o.HandshakeTimeout + o.MTLSRead + abandonGrace + 1500*time.Millisecond; took > limit {
		t.Errorf("Probe took %v with a %v timeout, want under %v", took, o.HandshakeTimeout, limit)
	}
	checkStatus(t, r, model.StatusHandshakeFailed)
	checkTri(t, "TLS 1.2", r.TLS.Versions["1.2"], inc)
	if !strings.HasSuffix(str(r.Error), "; "+causeAbandoned) {
		t.Errorf("error = %q, want it to end %q", str(r.Error), "; "+causeAbandoned)
	}
	if zcryptoAbandoned.n.Load() == 0 {
		t.Error("no abandoned zcrypto handshake counted while it still runs")
	}
	if want := (model.ZcryptoCutShort{Abandoned: true}); r.Zcrypto != want {
		t.Errorf("Zcrypto = %+v, want %+v", r.Zcrypto, want)
	}

	// With two CPUs, the handshake left running takes the whole limit:
	// another endpoint's zcrypto probes are declined while it runs, and
	// its record says so.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	classical := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	other := New(o).Probe(context.Background(), endpoint(t, classical, ""))
	if zcryptoAbandoned.n.Load() == 0 && !other.Zcrypto.Declined {
		t.Log("the abandoned handshake finished before the other endpoint's zcrypto probes; nothing more to check")
		return
	}
	checkStatus(t, other, model.StatusOK)
	checkTri(t, "MLKEM768", other.PQ.Groups["MLKEM768"], inc)
	if want := (model.ZcryptoCutShort{Declined: true}); other.Zcrypto != want {
		t.Errorf("other endpoint's Zcrypto = %+v, want %+v (error %q)", other.Zcrypto, want, str(other.Error))
	}
}

// blockingHandshake stands in for zcrypto's handshake: it ignores its
// context and deadline and returns only when release is closed, like a
// handshake stuck in CPU work.
type blockingHandshake struct {
	release chan struct{}
	calls   atomic.Int32
}

func (b *blockingHandshake) handshake(context.Context, net.Conn, attempt) outcome {
	b.calls.Add(1)
	<-b.release
	return outcome{fail: failAlert, alert: alertHandshakeFailure}
}

// withBlockingZcrypto is a prober whose zcrypto engine runs b's handshakes,
// counted in h.
func withBlockingZcrypto(b *blockingHandshake, h *abandonedHandshakes) func(Engine) engine {
	return func(e Engine) engine {
		if e == EngineZcrypto {
			return zcryptoEngine{inner: b, abandoned: h}
		}
		return stdEngine{}
	}
}

func shortTimeouts() Options {
	o := testOptions()
	o.HandshakeTimeout = 200 * time.Millisecond
	o.MTLSRead = 50 * time.Millisecond
	return o
}

// The engine returns at the deadline, counts the handshake it left running
// and stops counting it when it finishes.
func TestZcryptoEngineAbandonsAtTheDeadline(t *testing.T) {
	b := &blockingHandshake{release: make(chan struct{})}
	h := &abandonedHandshakes{limit: func() int64 { return 1 }}
	z := zcryptoEngine{inner: b, abandoned: h}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	o := z.handshake(ctx, nil, attempt{})
	if took := time.Since(start); took > time.Second {
		t.Errorf("handshake returned after %v, want about 100ms and the grace period", took)
	}
	if o.fail != failAbandoned || o.err == nil || o.err.Error() != causeAbandoned {
		t.Errorf("outcome = %+v, want abandoned", o)
	}
	if got := h.n.Load(); got != 1 {
		t.Errorf("abandoned count = %d, want 1", got)
	}
	if z.decline() == nil {
		t.Error("a new attempt isn't declined with the limit reached")
	}
	close(b.release)
	waitForAbandoned(t, h, 5*time.Second)
	if err := z.decline(); err != nil {
		t.Errorf("decline() = %v after the abandoned handshake finished", err)
	}
	// One that finishes in time is returned as it is, and not counted.
	o = z.handshake(context.Background(), nil, attempt{})
	if o.fail != failAlert || h.n.Load() != 0 {
		t.Errorf("outcome = %+v, count %d; want the handshake's own alert, none counted", o, h.n.Load())
	}
}

// waitingHandshake returns a timeout soon after its context ends, as a
// handshake waiting on the network does.
type waitingHandshake struct{}

func (waitingHandshake) handshake(ctx context.Context, _ net.Conn, _ attempt) outcome {
	<-ctx.Done()
	time.Sleep(20 * time.Millisecond)
	return outcome{fail: failTimeout, err: ctx.Err()}
}

// A handshake that ends just after its deadline, like one waiting on a
// silent server, is a timeout: it isn't abandoned.
func TestZcryptoEngineDoesNotAbandonAHandshakeThatEndsAtTheDeadline(t *testing.T) {
	h := &abandonedHandshakes{limit: func() int64 { return 1 }}
	z := zcryptoEngine{inner: waitingHandshake{}, abandoned: h}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if o := z.handshake(ctx, nil, attempt{}); o.fail != failTimeout || h.n.Load() != 0 {
		t.Errorf("outcome = %+v, count %d; want a timeout, none counted", o, h.n.Load())
	}
}

// After one zcrypto handshake with an endpoint is abandoned, no more are
// attempted on it: the second pure ML-KEM group isn't probed, and both are
// inconclusive, with why.
func TestNoMoreZcryptoAttemptsOnAnEndpointAfterOneIsAbandoned(t *testing.T) {
	b := &blockingHandshake{release: make(chan struct{})}
	h := &abandonedHandshakes{limit: func() int64 { return 100 }}
	defer waitForAbandoned(t, h, 5*time.Second)
	defer close(b.release)
	// Classical TLS 1.3 only: the zcrypto attempts are the two pure ML-KEM
	// group probes (TLS 1.2 is refused with protocol_version, which isn't
	// retried with zcrypto).
	addr := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	r := newProber(shortTimeouts(), withBlockingZcrypto(b, h)).Probe(context.Background(), endpoint(t, addr, ""))
	checkStatus(t, r, model.StatusOK)
	if got := b.calls.Load(); got != 1 {
		t.Errorf("zcrypto handshakes = %d, want 1", got)
	}
	checkTri(t, "MLKEM512", r.PQ.Groups["MLKEM512"], inc)
	checkTri(t, "MLKEM768", r.PQ.Groups["MLKEM768"], inc)
	checkTri(t, "classical_accepted", r.PQ.ClassicalAccepted, yes)
	want := "inconclusive probes: " + causeAbandoned + " (MLKEM512); " + causeAfterAbandon + " (MLKEM768)"
	if str(r.Error) != want {
		t.Errorf("error = %q, want %q", str(r.Error), want)
	}
	if r.Probes != 9 { // P1, 6 groups less the one not attempted, 3 versions
		t.Errorf("probes = %d, want 9", r.Probes)
	}
	if want := (model.ZcryptoCutShort{Abandoned: true}); r.Zcrypto != want {
		t.Errorf("Zcrypto = %+v, want %+v", r.Zcrypto, want)
	}
}

// While the process-wide limit of abandoned handshakes is reached, zcrypto
// attempts aren't made, and are inconclusive, never "no": the pure ML-KEM
// group probes, and the V-fallback for TLS 1.2.
func TestZcryptoAttemptsAreDeclinedAtTheAbandonedLimit(t *testing.T) {
	b := &blockingHandshake{release: make(chan struct{})}
	close(b.release)
	h := &abandonedHandshakes{limit: func() int64 { return 2 }}
	h.n.Store(2) // two abandoned handshakes still running elsewhere
	p := newProber(shortTimeouts(), withBlockingZcrypto(b, h))

	classical := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	r := p.Probe(context.Background(), endpoint(t, classical, ""))
	checkStatus(t, r, model.StatusOK)
	checkTri(t, "MLKEM512", r.PQ.Groups["MLKEM512"], inc)
	checkTri(t, "MLKEM768", r.PQ.Groups["MLKEM768"], inc)
	if want := "inconclusive probes: " + causeZcryptoBusy + " (MLKEM512, MLKEM768)"; str(r.Error) != want {
		t.Errorf("error = %q, want %q", str(r.Error), want)
	}
	if want := (model.ZcryptoCutShort{Declined: true}); r.Zcrypto != want {
		t.Errorf("Zcrypto = %+v, want %+v", r.Zcrypto, want)
	}
	// With no handshake accepted, the error is the last failure's, and
	// says too that a probe was declined.
	r = p.Probe(context.Background(), endpoint(t, noCommonSuiteServer(t), ""))
	checkStatus(t, r, model.StatusHandshakeFailed)
	checkTri(t, "TLS 1.2", r.TLS.Versions["1.2"], inc)
	if got := b.calls.Load(); got != 0 {
		t.Errorf("zcrypto handshakes = %d, want none", got)
	}
	if !strings.HasSuffix(str(r.Error), "; zcrypto probes "+causeZcryptoBusy) {
		t.Errorf("error = %q, want it to end %q", str(r.Error), "; zcrypto probes "+causeZcryptoBusy)
	}
	if want := (model.ZcryptoCutShort{Declined: true}); r.Zcrypto != want {
		t.Errorf("Zcrypto = %+v, want %+v", r.Zcrypto, want)
	}

	// Below the limit, they are made again.
	h.n.Store(1)
	r = p.Probe(context.Background(), endpoint(t, noCommonSuiteServer(t), ""))
	if b.calls.Load() == 0 {
		t.Errorf("no zcrypto handshake below the limit (error %q)", str(r.Error))
	}
	checkTri(t, "TLS 1.2", r.TLS.Versions["1.2"], no)
	if r.Zcrypto != (model.ZcryptoCutShort{}) {
		t.Errorf("Zcrypto = %+v, want nothing cut short", r.Zcrypto)
	}
}

// The limit is half the CPUs, and at least one.
func TestZcryptoAbandonedLimit(t *testing.T) {
	if got, want := zcryptoAbandoned.limit(), int64(max(1, runtime.GOMAXPROCS(0)/2)); got != want {
		t.Errorf("limit = %d, want %d", got, want)
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	if got := zcryptoAbandoned.limit(); got != 1 {
		t.Errorf("limit with one CPU = %d, want 1", got)
	}
}
