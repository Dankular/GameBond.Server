package l2gw

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestClientServedHostGetsNoReplyButStaysReserved(t *testing.T) {
	cfg := &Config{Address: netip.MustParsePrefix("10.77.0.1/24"), DHCPStart: netip.MustParseAddr("10.77.0.100"), DHCPEnd: netip.MustParseAddr("10.77.0.150"),
		Lease: time.Hour, Hosts: []Host{{MAC: net.HardwareAddr{2, 0x11, 0x22, 0x33, 0x44, 0x55}, IP: netip.MustParseAddr("10.77.0.50"), Name: "ps5", ClientDHCP: true},
			{MAC: net.HardwareAddr{2, 0x11, 0x22, 0x33, 0x44, 0x66}, IP: netip.MustParseAddr("10.77.0.51"), Name: "tv"}}}
	var d dhcpServer
	if err := d.init(cfg); err != nil {
		t.Fatal(err)
	}
	ps5 := [6]byte{2, 0x11, 0x22, 0x33, 0x44, 0x55}
	tv := [6]byte{2, 0x11, 0x22, 0x33, 0x44, 0x66}
	now := time.Now()
	for _, kind := range []byte{dhcpDiscover, dhcpRequest, dhcpRelease, dhcpDecline} {
		if reply := d.handle(dhcpMessage{chaddr: ps5, msgType: kind, reqIP: netip.MustParseAddr("10.77.0.50"), rawHeader: make([]byte, 236)}, now); reply != nil {
			t.Fatalf("the exit answered a client-served device (type %d)", kind)
		}
	}
	if d.stats().discover != 0 || d.stats().request != 0 {
		t.Fatal("a client-served device must not touch the exit's DHCP counters")
	}
	if reply := d.handle(dhcpMessage{chaddr: tv, msgType: dhcpDiscover, rawHeader: make([]byte, 236)}, now); reply == nil {
		t.Fatal("an ordinary fixed host must still be served by the exit")
	}
	if mac, ok := d.macFor(netip.MustParseAddr("10.77.0.50")); !ok || mac != ps5 {
		t.Fatal("the client-served address must stay reserved and resolvable for routing")
	}
	// A pool client must never be handed the reserved address.
	other := [6]byte{2, 9, 9, 9, 9, 9}
	for i := 0; i < 60; i++ {
		other[5] = byte(i)
		if ip, ok := d.pick(dhcpMessage{chaddr: other}, now, netip.Addr{}); ok && (ip == netip.MustParseAddr("10.77.0.50")) {
			t.Fatal("pool allocated a client-served address")
		}
	}
}
