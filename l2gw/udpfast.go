package l2gw

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// The UDP fast path. A datagram of an established flow (a device endpoint the stack already created for that
// remote, after the new-flow policy decision) is relayed between the Ethernet frame and the mapping's real
// socket without entering the userspace stack, which costs about 5 microseconds a packet. Anything unusual
// (fragments, IP options, VLAN tags, DNS, the gateway's own address, a device whose MAC is not known yet, a
// datagram larger than the MTU) takes the normal path, so behaviour there is unchanged.

var ipID atomic.Uint32

// fastUDPUp relays an upstream IPv4 UDP frame of an established flow. It reports whether it consumed the frame.
func (g *Gateway) fastUDPUp(f []byte) bool {
	if len(f) < 14+20+8 || f[12] != 0x08 || f[13] != 0x00 || f[14] != 0x45 || f[23] != 17 || f[22] <= 1 {
		return false
	}
	if [6]byte(f[0:6]) != [6]byte(g.cfg.MAC) || f[6]&1 == 1 {
		return false
	}
	if binary.BigEndian.Uint16(f[20:22])&0x3fff != 0 { // a fragment
		return false
	}
	total := int(binary.BigEndian.Uint16(f[16:18]))
	ulen := int(binary.BigEndian.Uint16(f[38:40]))
	if total < 28 || 14+total > len(f) || ulen != total-20 || ulen < 8 {
		return false
	}
	dport := binary.BigEndian.Uint16(f[36:38])
	sport := binary.BigEndian.Uint16(f[34:36])
	if dport == 53 || sport == 53 {
		return false
	}
	src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(f[26:30])), sport)
	remote := netip.AddrPortFrom(netip.AddrFrom4([4]byte(f[30:34])), dport)
	if remote.Addr() == g.cfg.Address.Addr() {
		return false
	}
	g.udpMu.Lock()
	m := g.udpMaps[src]
	g.udpMu.Unlock()
	if m == nil {
		return false
	}
	m.mu.Lock()
	if m.closed || m.eps[remote] == nil {
		m.mu.Unlock()
		return false
	}
	if m.fastTo == nil {
		m.fastTo = map[netip.AddrPort]*net.UDPAddr{}
	}
	to := m.fastTo[remote]
	if to == nil {
		to = net.UDPAddrFromAddrPort(remote)
		m.fastTo[remote] = to
	}
	m.devMAC, m.macSet = [6]byte(f[6:12]), true
	m.last = time.Now()
	m.mu.Unlock()
	g.learnNeighbour(f)
	m.pc.WriteTo(f[42:14+total], to)
	g.udpFastUp.Add(1)
	return true
}

// fastDown delivers a datagram that reached the public socket to the device as an Ethernet frame.
func (m *udpMapping) fastDown(remote netip.AddrPort, payload []byte) bool {
	g := m.g
	if !m.src.Addr().Is4() || !remote.Addr().Is4() || remote.Port() == 53 || remote.Addr() == g.cfg.Address.Addr() {
		return false
	}
	n := len(payload)
	if 28+n > g.cfg.MTU || n > 65507 {
		return false
	}
	m.mu.Lock()
	mac, ok := m.devMAC, m.macSet
	m.mu.Unlock()
	if !ok {
		g.nbMu.Lock()
		mac, ok = g.neighbours[m.src.Addr()]
		g.nbMu.Unlock()
		if !ok {
			if mac, ok = g.macForIP(m.src.Addr()); !ok {
				return false
			}
		}
	}
	frame := make([]byte, 14+28+n)
	copy(frame[0:6], mac[:])
	copy(frame[6:12], g.cfg.MAC)
	frame[12], frame[13] = 0x08, 0x00
	srcA, dstA := remote.Addr().As4(), m.src.Addr().As4()
	ip := header.IPv4(frame[14 : 14+20])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(28 + n),
		ID:          uint16(ipID.Add(1)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(srcA),
		DstAddr:     tcpip.AddrFrom4(dstA),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	u := header.UDP(frame[34 : 34+8])
	u.Encode(&header.UDPFields{SrcPort: remote.Port(), DstPort: m.src.Port(), Length: uint16(8 + n)})
	copy(frame[42:], payload)
	x := header.PseudoHeaderChecksum(header.UDPProtocolNumber, tcpip.AddrFrom4(srcA), tcpip.AddrFrom4(dstA), uint16(8+n))
	x = checksum.Checksum(payload, checksum.Checksum(frame[34:42], x))
	if c := ^x; c != 0 {
		u.SetChecksum(c)
	} else {
		u.SetChecksum(0xffff)
	}
	g.framesOut.Add(1)
	g.tap(false, frame)
	g.cfg.Out(frame)
	g.udpFastDown.Add(1)
	return true
}
