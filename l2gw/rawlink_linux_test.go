//go:build linux

package l2gw

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

// TestRawRoundTripAFPacket runs the raw path over a real AF_PACKET socket on the loopback interface. It needs root
// and a prepared loopback (192.0.2.77 local on lo, accept_local=1, rp_filter off), so it only runs when
// GAMEBOND_RAW_TEST=1; see the repository's raw-path notes for the setup and restore commands.
func TestRawRoundTripAFPacket(t *testing.T) {
	if os.Getenv("GAMEBOND_RAW_TEST") != "1" {
		t.Skip("set GAMEBOND_RAW_TEST=1 on a prepared host")
	}
	t.Setenv("GAMEBOND_RAW_TX", "lo,00:00:00:00:00:00,192.0.2.77")
	t.Setenv("GAMEBOND_RAW_TX_RING", "1")
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 77)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sinkPort := uint16(sink.LocalAddr().(*net.UDPAddr).Port)
	r := newTPRig(t, false)
	if r.g.rawTX == nil || r.g.rawRX == nil {
		t.Fatal("raw path did not start")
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
	buf := make([]byte, 2048)
	r.g.Inbound(mk())
	sink.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, from, err := sink.ReadFromUDP(buf)
	if err != nil {
		t.Fatal("first datagram never reached the sink:", err)
	}
	sink.WriteToUDP([]byte("hello"), from)
	src := netip.AddrPortFrom(netip.MustParseAddr("10.78.0.50"), 41000)
	var m *udpMapping
	for i := 0; i < 300 && m == nil; i++ {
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
	for i := 0; i < 100 && !m.rawRx.Load(); i++ { // a raw send claims the mapping
		r.g.Inbound(mk())
		time.Sleep(10 * time.Millisecond)
	}
	if !m.rawRx.Load() {
		t.Fatal("mapping never moved to the raw path")
	}
	// Upstream: datagrams sent after the claim reach the sink as raw frames.
	sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := 0
	for i := 0; i < 20; i++ {
		r.g.Inbound(mk())
	}
	for got < 20 {
		if _, _, err := sink.ReadFromUDP(buf); err != nil {
			break
		}
		got++
	}
	if got < 20 {
		t.Fatalf("sink saw %d of 20 raw upstream datagrams", got)
	}
	// Downstream: replies to the mapping's public port reach the device through the raw receiver.
	before := r.g.udpFastDown.Load()
	for i := 0; i < 20; i++ {
		sink.WriteToUDP([]byte("reply"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 77), Port: int(m.pubPort)})
	}
	time.Sleep(500 * time.Millisecond)
	if d := r.g.udpFastDown.Load() - before; d != 20 {
		t.Fatalf("device received %d of 20 replies", d)
	}
}
