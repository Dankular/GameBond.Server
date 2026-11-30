package l2gw

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// BenchmarkFastUpReal: device -> internet through the fast path over many flows, with real loopback sockets.
func BenchmarkFastUpReal(b *testing.B) {
	var hostIP net.IP // the gateway refuses loopback destinations, so aim at one of this machine's own addresses
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				hostIP = ipn.IP.To4()
				break
			}
		}
	}
	if hostIP == nil {
		b.Skip("no non-loopback IPv4 address")
	}
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: hostIP})
	if err != nil {
		b.Fatal(err)
	}
	defer sink.Close()
	sink.SetReadBuffer(8 << 20)
	var got atomic.Int64
	var warm atomic.Bool
	warm.Store(true)
	for i := 0; i < 8; i++ { // several readers: one would cap the benchmark, not the gateway
		go func() {
			buf := make([]byte, 2048)
			for {
				_, from, err := sink.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if warm.Load() { // a flow takes the fast path once its remote has been heard from
					sink.WriteToUDP([]byte{1}, from)
				}
				got.Add(1)
			}
		}()
	}
	if os.Getenv("GAMEBOND_BENCH_RAW") == "1" { // raw-frame upstream transmit over lo, delivered locally
		os.Setenv("GAMEBOND_RAW_TX", "lo,00:00:00:00:00:00,192.0.2.77")
		defer os.Unsetenv("GAMEBOND_RAW_TX")
	}
	r := newTPRig(b, false)
	var mu sync.Mutex
	r.g.cfg.Listen = func() (net.PacketConn, error) {
		mu.Lock()
		defer mu.Unlock()
		return net.ListenUDP("udp4", &net.UDPAddr{}) // unconnected, like the exit's mappings
	}
	const flows = 32
	sinkPort := uint16(sink.LocalAddr().(*net.UDPAddr).Port)
	mk := func(sp uint16) []byte {
		f := tpUDPFrame(benchSize(), sp, sinkPort)
		copy(f[14+16:14+20], hostIP.To4())
		f[14+10], f[14+11] = 0, 0
		var sum uint32
		for i := 14; i < 34; i += 2 {
			sum += uint32(f[i])<<8 | uint32(f[i+1])
		}
		for sum>>16 != 0 {
			sum = sum&0xffff + sum>>16
		}
		f[14+10], f[14+11] = byte(^sum>>8), byte(^sum)
		return f
	}
	for i := 0; i < flows; i++ {
		sp := uint16(40000 + i)
		r.g.Inbound(mk(sp))
		src := netip.AddrPortFrom(netip.MustParseAddr("10.78.0.50"), sp)
		for t := 0; t < 40; t++ {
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
			r.g.Inbound(mk(sp))
		}
	}
	r.g.udpMu.Lock()
	nm, ne := len(r.g.udpMaps), 0
	for _, m := range r.g.udpMaps {
		m.mu.Lock()
		ne += len(m.eps)
		m.mu.Unlock()
	}
	r.g.udpMu.Unlock()
	b.Logf("hostIP=%v mappings=%d withEndpoints=%d sinkGot=%d fastUp=%d blocked=%d", hostIP, nm, ne, got.Load(), r.g.udpFastUp.Load(), r.g.blocked.Load())
	warm.Store(false)
	time.Sleep(200 * time.Millisecond)
	frames := make([][]byte, flows)
	for i := range frames {
		frames[i] = mk(uint16(40000 + i))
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

// benchSize is the frame payload for the real-socket benchmark; GAMEBOND_BENCH_SIZE selects an RFC 2544 frame size.
func benchSize() int {
	if n, err := strconv.Atoi(os.Getenv("GAMEBOND_BENCH_SIZE")); err == nil && n >= 64 && n <= 1500 {
		return n - 14
	}
	return 1400
}
