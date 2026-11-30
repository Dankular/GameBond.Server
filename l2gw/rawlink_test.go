package l2gw

import (
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// memLink is one end of an in-process frame link, modelled on a NIC's descriptor ring: Send copies the frame into the
// peer's ring and publishes it with one atomic store, and waits (lossless, the way a zero-loss throughput search backs
// off) when the ring is full. Recv is single-consumer.
type memLink struct {
	slots  [][]byte
	lens   []int
	mask   uint64
	head   atomic.Uint64 // next slot to read (owned by Recv)
	tail   atomic.Uint64 // next slot to write (owned by the peer's Send)
	sendMu sync.Mutex
	peer   *memLink
	closed atomic.Bool
}

func memPair(depth int) (*memLink, *memLink) {
	mk := func() *memLink {
		l := &memLink{slots: make([][]byte, depth), lens: make([]int, depth), mask: uint64(depth - 1)}
		for i := range l.slots {
			l.slots[i] = make([]byte, 2048)
		}
		return l
	}
	a, b := mk(), mk()
	a.peer, b.peer = b, a
	return a, b
}

func (l *memLink) Send(f []byte) error {
	r := l.peer
	l.sendMu.Lock()
	defer l.sendMu.Unlock()
	t := r.tail.Load()
	for t-r.head.Load() > r.mask {
		if r.closed.Load() {
			return net.ErrClosed
		}
		runtime.Gosched()
	}
	idx := t & r.mask
	r.lens[idx] = copy(r.slots[idx], f)
	r.tail.Store(t + 1)
	return nil
}

func (l *memLink) Recv(buf []byte) (int, bool, error) {
	if l.closed.Load() {
		return 0, false, net.ErrClosed
	}
	deadline := time.Now().Add(20 * time.Millisecond)
	for spins := 0; ; spins++ {
		h := l.head.Load()
		if h < l.tail.Load() {
			idx := h & l.mask
			n := copy(buf, l.slots[idx][:l.lens[idx]])
			l.head.Store(h + 1)
			return n, false, nil
		}
		switch {
		case spins < 200:
			runtime.Gosched()
		case time.Now().After(deadline):
			return 0, false, nil
		default:
			time.Sleep(20 * time.Microsecond)
		}
	}
}

func (l *memLink) Close() error { l.closed.Store(true); return nil }

var (
	gwPublicIP = netip.MustParseAddr("198.51.100.1")
	peerIP     = netip.MustParseAddr("203.0.113.9")
)

// rawRig is a gateway whose raw path runs over an in-process link to a simulated remote host.
type rawRig struct {
	*tpRig
	peer     *memLink
	peerTX   *rawTX
	peerGot  atomic.Int64
	peerEcho atomic.Bool
}

func newRawRig(t testing.TB) *rawRig {
	t.Helper()
	gwSide, peerSide := memPair(4096)
	rawLinkHook = func() (frameLink, rawParams, bool) {
		return gwSide, rawParams{SrcMAC: [6]byte{2, 0, 0, 0, 0, 1}, DstMAC: [6]byte{2, 0, 0, 0, 0, 2}, SrcIP: gwPublicIP}, true
	}
	t.Cleanup(func() { rawLinkHook = nil })
	rr := &rawRig{peer: peerSide}
	rr.peerTX = newRawTX(peerSide, rawParams{SrcMAC: [6]byte{2, 0, 0, 0, 0, 2}, DstMAC: [6]byte{2, 0, 0, 0, 0, 1}, SrcIP: peerIP})
	rr.tpRig = newTPRig(t, false)
	if rr.g.rawTX == nil || rr.g.rawRX == nil {
		t.Fatal("raw path did not start")
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() { // the remote host: count what arrives and optionally answer it
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, _, _ := peerSide.Recv(buf)
			if n < 14+28 || buf[12] != 0x08 || buf[23] != 17 {
				continue
			}
			rr.peerGot.Add(1)
			if rr.peerEcho.Load() {
				sport := uint16(buf[34])<<8 | uint16(buf[35])
				dport := uint16(buf[36])<<8 | uint16(buf[37])
				rr.peerTX.send(dport, netip.AddrPortFrom(gwPublicIP, sport), buf[42:n])
			}
		}
	}()
	return rr
}

// establish opens the flow through the normal path and has the remote speak once, so it becomes fast-path eligible,
// then sends until the mapping has moved to the raw path.
func (rr *rawRig) establish(t testing.TB, size int) []byte {
	t.Helper()
	f := tpUDPFrame(size, 40000, 7)
	rr.g.Inbound(f)
	tpWait(func() bool { return rr.pc.sunk.Load() >= 1 }, &rr.last)
	rr.pc.feed <- 64 // the remote's first datagram creates the device endpoint
	src := netip.AddrPortFrom(netip.MustParseAddr("10.78.0.50"), 40000)
	var m *udpMapping
	for i := 0; i < 500; i++ {
		time.Sleep(5 * time.Millisecond)
		rr.g.udpMu.Lock()
		m = rr.g.udpMaps[src]
		rr.g.udpMu.Unlock()
		if m != nil {
			m.mu.Lock()
			ready := len(m.eps) > 0
			m.mu.Unlock()
			if ready {
				break
			}
		}
		rr.g.Inbound(f)
	}
	for i := 0; i < 500 && (m == nil || !m.rawRx.Load()); i++ {
		rr.g.Inbound(f)
		time.Sleep(2 * time.Millisecond)
	}
	if m == nil || !m.rawRx.Load() {
		t.Fatal("flow never moved to the raw path")
	}
	return f
}

func TestRawRoundTripInProcess(t *testing.T) {
	rr := newRawRig(t)
	f := rr.establish(t, 200)
	// Upstream: every datagram arrives at the remote as a valid frame, exactly once.
	base := rr.peerGot.Load()
	for i := 0; i < 100; i++ {
		rr.g.Inbound(f)
	}
	tpWait(func() bool { return rr.peerGot.Load() >= base+100 }, &rr.last)
	time.Sleep(50 * time.Millisecond)
	if got := rr.peerGot.Load() - base; got != 100 {
		t.Fatalf("remote saw %d of 100 upstream datagrams", got)
	}
	// Downstream: replies from the remote reach the device through the raw receiver, exactly once each.
	before := rr.g.udpFastDown.Load()
	for i := 0; i < 100; i++ {
		rr.peerTX.send(7, netip.AddrPortFrom(gwPublicIP, 4242), make([]byte, 150))
	}
	deadline := time.Now().Add(2 * time.Second)
	for rr.g.udpFastDown.Load()-before < 100 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := rr.g.udpFastDown.Load() - before; got != 100 {
		t.Fatalf("device received %d of 100 replies", got)
	}
}

// BenchmarkRawUp is the zero-loss throughput of the upstream raw path (RFC 2544 section 26.1 method: the highest
// rate at which nothing is lost, here found by backpressure) at the frame sizes of RFC 2544 section 9.1.
func BenchmarkRawUp(b *testing.B) {
	for _, size := range []int{64, 512, 1024, 1400} {
		b.Run(sizeName(size), func(b *testing.B) {
			rr := newRawRig(b)
			f := rr.establish(b, size-14)
			base, sent := rr.peerGot.Load(), 0
			b.ReportAllocs()
			b.ResetTimer()
			start := time.Now()
			for i := 0; i < b.N; i++ {
				rr.g.Inbound(f)
				sent++
			}
			tpWait(func() bool { return rr.peerGot.Load() >= base+int64(sent) }, &rr.last)
			el := time.Since(start)
			b.StopTimer()
			got := rr.peerGot.Load() - base
			b.ReportMetric(float64(got)/el.Seconds()/1e6, "Mpps")
			b.ReportMetric(float64(got)*float64(size)*8/el.Seconds()/1e9, "Gbit/s")
			b.ReportMetric(float64(int64(sent)-got)/float64(sent)*100, "loss%")
		})
	}
}

// BenchmarkRawDown is the same for the downstream raw receive path.
func BenchmarkRawDown(b *testing.B) {
	for _, size := range []int{64, 512, 1024, 1400} {
		b.Run(sizeName(size), func(b *testing.B) {
			rr := newRawRig(b)
			rr.establish(b, 100)
			payload := make([]byte, size-42)
			before := rr.g.udpFastDown.Load()
			b.ReportAllocs()
			b.ResetTimer()
			start := time.Now()
			for i := 0; i < b.N; i++ {
				rr.peerTX.send(7, netip.AddrPortFrom(gwPublicIP, 4242), payload)
			}
			for rr.g.udpFastDown.Load()-before < uint64(b.N) && time.Since(start) < 30*time.Second {
				time.Sleep(time.Millisecond)
			}
			el := time.Since(start)
			b.StopTimer()
			got := rr.g.udpFastDown.Load() - before
			b.ReportMetric(float64(got)/el.Seconds()/1e6, "Mpps")
			b.ReportMetric(float64(got)*float64(size)*8/el.Seconds()/1e9, "Gbit/s")
			b.ReportMetric(float64(int64(b.N)-int64(got))/float64(b.N)*100, "loss%")
		})
	}
}

func sizeName(n int) string {
	switch n {
	case 64:
		return "64B"
	case 512:
		return "512B"
	case 1024:
		return "1024B"
	}
	return "1400B"
}
