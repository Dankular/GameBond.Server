package l2gw

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestClientAuthoritativeNeverAnswersAnyMAC(t *testing.T) {
	cfg := &Config{Address: netip.MustParsePrefix("10.77.0.1/24"), DHCPStart: netip.MustParseAddr("10.77.0.100"), DHCPEnd: netip.MustParseAddr("10.77.0.150"),
		Lease: time.Hour, ClientAuthoritative: true,
		Hosts: []Host{{MAC: net.HardwareAddr{2, 0x11, 0x22, 0x33, 0x44, 0x66}, IP: netip.MustParseAddr("10.77.0.51"), Name: "tv"}}}
	var d dhcpServer
	if err := d.init(cfg); err != nil {
		t.Fatal(err)
	}
	listed := [6]byte{2, 0x11, 0x22, 0x33, 0x44, 0x66}
	unlisted := [6]byte{0x9e, 0xb8, 0x14, 0xe2, 0x7d, 0x98}
	for _, mac := range [][6]byte{listed, unlisted} {
		for _, kind := range []byte{dhcpDiscover, dhcpRequest, dhcpRelease, dhcpDecline} {
			if reply := d.handle(dhcpMessage{chaddr: mac, msgType: kind, rawHeader: make([]byte, 236)}, time.Now()); reply != nil {
				t.Fatalf("exit answered %x type %d in client-authoritative mode", mac, kind)
			}
		}
	}
	if c := d.stats(); c.discover != 0 || c.request != 0 || c.ack != 0 {
		t.Fatalf("DHCP counters moved: %+v", c)
	}
	// The listed host stays reserved and routable.
	if mac, ok := d.macFor(netip.MustParseAddr("10.77.0.51")); !ok || mac != listed {
		t.Fatal("listed reservation lost")
	}
}

func TestClientAuthoritativeGatewayForwardsDHCPInsteadOfConsumingIt(t *testing.T) {
	g, out := newTestGateway(t, func(cfg *Config) { cfg.ClientAuthoritative = true })
	unlisted := net.HardwareAddr{0x9e, 0xb8, 0x14, 0xe2, 0x7d, 0x98}
	g.Inbound(dhcpFrame(unlisted, dhcpDiscover, 1, netip.Addr{}, netip.Addr{}))
	g.Inbound(dhcpFrame(deviceMAC, dhcpDiscover, 2, netip.Addr{}, netip.Addr{}))
	select {
	case f := <-out:
		t.Fatalf("the exit replied to a DHCP frame in client-authoritative mode: %x", f)
	case <-time.After(400 * time.Millisecond):
	}
	s := g.Stats()
	if !s.ClientAuthoritative || s.DHCPForwarded != 2 || s.DHCPDiscover != 0 || s.Leases != 0 {
		t.Fatalf("DHCP frames were consumed or not counted as forwarded: %+v", s)
	}
}

func TestDefaultGatewayStillAnswersDHCP(t *testing.T) {
	g, out := newTestGateway(t, nil)
	g.Inbound(dhcpFrame(net.HardwareAddr{2, 0, 0, 0, 0, 0x55}, dhcpDiscover, 1, netip.Addr{}, netip.Addr{}))
	if typ, _, _ := awaitDHCP(t, out); typ != dhcpOffer {
		t.Fatalf("default behaviour changed: type %d", typ)
	}
	if g.Stats().ClientAuthoritative {
		t.Fatal("client_authoritative must default to off")
	}
}

func TestIsDHCPv6ClientFrame(t *testing.T) {
	client := []byte{0, 3, 0, 1, 2, 9, 8, 7, 6, 5}
	request := makeDHCPv6Message(dhcpv6Solicit, 0x050607, client, nil, 1, nil, false)
	for _, tagged := range []bool{false, true} {
		if !isDHCPv6ClientFrame(makeDHCPv6EthernetFrame(request, tagged)) {
			t.Fatalf("DHCPv6 solicit not recognised (tagged=%v)", tagged)
		}
	}
	if isDHCPv6ClientFrame(dhcpFrame(deviceMAC, dhcpDiscover, 1, netip.Addr{}, netip.Addr{})) || isDHCPv6ClientFrame(routerSolicitationFrame()) {
		t.Fatal("non-DHCPv6 frame recognised as DHCPv6")
	}
}
