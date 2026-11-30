//go:build linux

package l2gw

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

// TestRawRoundTrip needs root and a prepared loopback (192.0.2.77 local on lo, accept_local=1, rp_filter off), so
// it only runs when GAMEBOND_RAW_TEST=1:
//
//	ip addr add 192.0.2.77/32 dev lo; sysctl -w net.ipv4.conf.lo.accept_local=1 net.ipv4.conf.lo.rp_filter=0 net.ipv4.conf.all.rp_filter=0
func TestRawRoundTrip(t *testing.T) {
	if os.Getenv("GAMEBOND_RAW_TEST") != "1" {
		t.Skip("set GAMEBOND_RAW_TEST=1 on a prepared host")
	}
	t.Setenv("GAMEBOND_RAW_TX", "lo,00:00:00:00:00:00,192.0.2.77")
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 77)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sinkPort := uint16(sink.LocalAddr().(*net.UDPAddr).Port)
	r := newTPRig(t, false)
	if r.g.rawTX == nil || r.g.rawRX == nil {
		t.Fatal("raw tx/rx did not start")
	}
	r.g.cfg.Listen = func() (net.PacketConn, error) { return net.ListenUDP("udp4", &net.UDPAddr{}) }
	mk := func() []byte {
		f := tpUDPFrame(200, 41000, sinkPort)
		copy(f[14+16:14+20], []byte{192, 0, 2, 77})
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
	// First datagram takes the normal path; the sink answers so the flow becomes eligible for the fast path.
	buf := make([]byte, 2048)
	r.g.Inbound(mk())
	sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, from, err := sink.ReadFromUDP(buf)
	if err != nil {
		t.Fatal("first datagram never reached the sink:", err)
	}
	sink.WriteToUDP([]byte("hello"), from)
	src := netip.AddrPortFrom(netip.MustParseAddr("10.78.0.50"), 41000)
	var m *udpMapping
	for i := 0; i < 200 && m == nil; i++ {
		time.Sleep(10 * time.Millisecond)
		r.g.udpMu.Lock()
		m = r.g.udpMaps[src]
		r.g.udpMu.Unlock()
		if m != nil {
			m.mu.Lock()
			if len(m.eps) == 0 {
				m = nil
			}
			m.mu.Unlock()
		}
	}
	if m == nil {
		t.Fatal("no established mapping")
	}
	for i := 0; i < 50 && !m.rawRx.Load(); i++ { // a raw send claims the mapping
		r.g.Inbound(mk())
		time.Sleep(10 * time.Millisecond)
	}
	if !m.rawRx.Load() {
		t.Fatal("mapping never moved to the raw path")
	}
	// A reply addressed to the mapping's public port must reach the device through the raw receiver.
	before := r.g.udpFastDown.Load()
	sink.SetReadDeadline(time.Now().Add(time.Second))
	for i := 0; i < 20; i++ {
		sink.WriteToUDP([]byte("reply"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 77), Port: int(m.pubPort)})
	}
	time.Sleep(300 * time.Millisecond)
	if got := r.g.udpFastDown.Load() - before; got != 20 {
		t.Fatalf("raw receiver delivered %d of 20 replies exactly once", got)
	}
}
