package l2gw

import (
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
