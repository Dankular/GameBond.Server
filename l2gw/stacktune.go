package l2gw

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// TCPTuning is the gateway stack's TCP policy. The zero value selects the defaults below.
type TCPTuning struct {
	CongestionControl string // "reno" (default) or "cubic"; cubic stalls a 100 KB echo in the pinned gVisor, so it is opt-in
	DisableRACK       bool   // RACK loss detection is on by default
	DisableSACK       bool
	MaxBuffer         int // largest send/receive buffer; default 8 MiB
}

// applyTCPTuning configures TCP on s. The gateway terminates device TCP and re-dials the real
// destination, so these settings shape only the device-facing leg: SACK and RACK recover from
// loss in about one RTT instead of waiting for a timeout, and
// receive-buffer moderation lets a fast device ramp past the 1 MiB default.
func applyTCPTuning(s *stack.Stack, t TCPTuning) error {
	set := func(name string, opt tcpip.SettableTransportProtocolOption) error {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, opt); err != nil {
			return fmt.Errorf("l2gw: tcp %s: %v", name, err)
		}
		return nil
	}
	sack := tcpip.TCPSACKEnabled(!t.DisableSACK)
	if err := set("sack", &sack); err != nil {
		return err
	}
	rec := tcpip.TCPRecovery(0) // gVisor enables RACK by default, so disabling must be explicit
	if !t.DisableRACK && !t.DisableSACK {
		rec = tcpip.TCPRACKLossDetection
	}
	if err := set("recovery", &rec); err != nil {
		return err
	}
	cc := tcpip.CongestionControlOption("reno")
	if t.CongestionControl != "" {
		cc = tcpip.CongestionControlOption(t.CongestionControl)
	}
	if err := set("congestion control", &cc); err != nil {
		return err
	}
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	if err := set("receive moderation", &moderate); err != nil {
		return err
	}
	max := t.MaxBuffer
	if max <= 0 {
		max = 8 << 20
	}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultSendBufferSize, Max: max}
	if err := set("send buffer", &snd); err != nil {
		return err
	}
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultReceiveBufferSize, Max: max}
	return set("receive buffer", &rcv)
}
