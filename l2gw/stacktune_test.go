package l2gw

import (
	"context"
	"io"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestGatewayTCPDefaultsAreTuned(t *testing.T) {
	g, _ := newTestGateway(t, nil)
	var cc tcpip.CongestionControlOption
	if err := g.stack.TransportProtocolOption(tcp.ProtocolNumber, &cc); err != nil || cc != "reno" {
		t.Fatalf("congestion control = %q, %v; want reno", cc, err)
	}
	var rec tcpip.TCPRecovery
	g.stack.TransportProtocolOption(tcp.ProtocolNumber, &rec)
	if rec&tcpip.TCPRACKLossDetection == 0 {
		t.Fatalf("RACK not enabled: %v", rec)
	}
	var sack tcpip.TCPSACKEnabled
	g.stack.TransportProtocolOption(tcp.ProtocolNumber, &sack)
	var mod tcpip.TCPModerateReceiveBufferOption
	g.stack.TransportProtocolOption(tcp.ProtocolNumber, &mod)
	var rb tcpip.TCPReceiveBufferSizeRangeOption
	g.stack.TransportProtocolOption(tcp.ProtocolNumber, &rb)
	if !bool(sack) || !bool(mod) || rb.Max != 8<<20 {
		t.Fatalf("sack=%v moderate=%v rcvmax=%d", sack, mod, rb.Max)
	}
}

func TestGatewayTCPTuningOverrides(t *testing.T) {
	g, _ := newTestGateway(t, func(c *Config) { c.TCP = TCPTuning{CongestionControl: "cubic", DisableRACK: true} })
	var cc tcpip.CongestionControlOption
	g.stack.TransportProtocolOption(tcp.ProtocolNumber, &cc)
	var rec tcpip.TCPRecovery
	g.stack.TransportProtocolOption(tcp.ProtocolNumber, &rec)
	if cc != "cubic" || rec&tcpip.TCPRACKLossDetection != 0 {
		t.Fatalf("cc=%q rec=%v", cc, rec)
	}
}

func TestStackCountersExposeTCPAfterTraffic(t *testing.T) {
	g, out := newTestGateway(t, func(c *Config) { c.Dial = fakeInternet(t) })
	dev := newDevice(t, g, out, "10.78.0.50")
	conn, err := gonet.DialContextTCP(context.Background(), dev.s, internet, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	c := g.Stats().Stack
	if c["tcp_segments_sent"] == 0 || c["tcp_established"] == 0 {
		t.Fatalf("missing TCP counters: %v", c)
	}
}
