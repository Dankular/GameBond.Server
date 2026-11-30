package l2gw

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// realPC is a public socket that sends through a real kernel UDP socket to a loopback sink, so the benchmark pays
// the per-datagram syscall that the in-memory rig hides.
type realPC struct {
	*tpPC
	c    *net.UDPConn
	sent atomic.Int64
}

func (p *realPC) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.sent.Add(1)
	return p.c.Write(b)
}

// BenchmarkFastUpReal: device -> internet through the fast path over many flows, with real loopback sockets.
func BenchmarkFastUpReal(b *testing.B) {
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer sink.Close()
	sink.SetReadBuffer(8 << 20)
	var got atomic.Int64
	for i := 0; i < 8; i++ { // several readers: one would cap the benchmark, not the gateway
		go func() {
			buf := make([]byte, 2048)
			for {
				if _, err := sink.Read(buf); err != nil {
					return
				}
				got.Add(1)
			}
		}()
	}
	r := newTPRig(b, false)
	var mu sync.Mutex
	r.g.cfg.Listen = func() (net.PacketConn, error) {
		mu.Lock()
		defer mu.Unlock()
		c, err := net.DialUDP("udp4", nil, sink.LocalAddr().(*net.UDPAddr))
		if err != nil {
			return nil, err
		}
		return &realPC{tpPC: newTPPC(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 7}), c: c}, nil
	}
	const flows = 32
	for i := 0; i < flows; i++ {
		sp := uint16(40000 + i)
		r.g.Inbound(tpUDPFrame(1400, sp, 7))
		src := netip.AddrPortFrom(netip.MustParseAddr("10.78.0.50"), sp)
		for t := 0; t < 400; t++ {
			time.Sleep(5 * time.Millisecond)
			r.g.udpMu.Lock()
			m := r.g.udpMaps[src]
			r.g.udpMu.Unlock()
			if m != nil {
				m.mu.Lock()
				n := len(m.eps)
				m.mu.Unlock()
				if n > 0 {
					break
				}
			}
			r.g.Inbound(tpUDPFrame(1400, sp, 7))
		}
	}
	frames := make([][]byte, flows)
	for i := range frames {
		frames[i] = tpUDPFrame(1400, uint16(40000+i), 7)
	}
	base, gotBase := r.g.udpFastUp.Load(), got.Load()
	b.ReportAllocs()
	b.SetBytes(1400)
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		r.g.Inbound(frames[i%flows])
	}
	for last, idle := got.Load(), 0; idle < 20; { // let the workers and the sink drain
		time.Sleep(5 * time.Millisecond)
		if now := got.Load(); now != last {
			last, idle = now, 0
		} else {
			idle++
		}
	}
	el := time.Since(start) - 100*time.Millisecond
	b.StopTimer()
	fast, delivered := int64(r.g.udpFastUp.Load()-base), got.Load()-gotBase
	b.ReportMetric(float64(delivered)/el.Seconds()/1e6, "Mpps-delivered")
	b.ReportMetric(float64(delivered)*1400*8/el.Seconds()/1e9, "Gbit/s-delivered")
	b.ReportMetric(float64(fast-delivered)/float64(fast)*100, "loss%")
}
