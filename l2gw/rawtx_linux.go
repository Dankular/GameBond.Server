//go:build linux

package l2gw

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// rawTX sends upstream UDP datagrams as complete Ethernet frames on the public interface. The host kernel's UDP
// transmit path (socket lookup, routing, conntrack, the qdisc entry) costs about 5.8 microseconds a datagram; a
// frame written straight to a packet socket costs about 1.4. The datagram's source port stays reserved by the
// mapping's ordinary socket, which is only ever read from (replies still arrive through it), so the kernel never
// answers the remote with an unreachable. Enable with GAMEBOND_RAW_TX=<interface>,<next-hop MAC>,<source IPv4>.
type rawTX struct {
	fd      int
	sa      *unix.SockaddrLinklayer
	dstMAC  [6]byte
	srcMAC  [6]byte
	srcIP   [4]byte
	id      atomic.Uint32
	bufPool sync.Pool
}

func newRawTXFromEnv() (*rawTX, error) {
	spec := os.Getenv("GAMEBOND_RAW_TX")
	if spec == "" {
		return nil, nil
	}
	var iface, gw, ip string
	parts := splitComma(spec)
	if len(parts) != 3 {
		return nil, errors.New("GAMEBOND_RAW_TX wants <interface>,<next-hop MAC>,<source IPv4>")
	}
	iface, gw, ip = parts[0], parts[1], parts[2]
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	mac, err := net.ParseMAC(gw)
	if err != nil || len(mac) != 6 {
		return nil, errors.New("GAMEBOND_RAW_TX: next-hop MAC is not an Ethernet address")
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return nil, errors.New("GAMEBOND_RAW_TX: source is not an IPv4 address")
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, err
	}
	r := &rawTX{fd: fd, sa: &unix.SockaddrLinklayer{Protocol: htons16(unix.ETH_P_IP), Ifindex: ifi.Index}, srcIP: a.As4()}
	copy(r.dstMAC[:], mac)
	if len(ifi.HardwareAddr) == 6 {
		copy(r.srcMAC[:], ifi.HardwareAddr)
	}
	r.bufPool.New = func() any { b := make([]byte, 2048); return &b }
	return r, nil
}

func htons16(v uint16) uint16 { return v<<8 | v>>8 }

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

// send builds and writes one datagram. It reports false when it could not, so the caller falls back to the socket.
func (r *rawTX) send(sport uint16, remote netip.AddrPort, payload []byte) bool {
	n := len(payload)
	if n > 1472 {
		return false
	}
	bp := r.bufPool.Get().(*[]byte)
	defer r.bufPool.Put(bp)
	f := (*bp)[:14+28+n]
	copy(f[0:6], r.dstMAC[:])
	copy(f[6:12], r.srcMAC[:])
	f[12], f[13] = 0x08, 0x00
	dst := remote.Addr().As4()
	ip := header.IPv4(f[14:34])
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(28 + n), ID: uint16(r.id.Add(1)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4(r.srcIP), DstAddr: tcpip.AddrFrom4(dst)})
	ip.SetChecksum(^ip.CalculateChecksum())
	binary.BigEndian.PutUint16(f[34:], sport)
	binary.BigEndian.PutUint16(f[36:], remote.Port())
	binary.BigEndian.PutUint16(f[38:], uint16(8+n))
	f[40], f[41] = 0, 0
	copy(f[42:], payload)
	x := header.PseudoHeaderChecksum(header.UDPProtocolNumber, tcpip.AddrFrom4(r.srcIP), tcpip.AddrFrom4(dst), uint16(8+n))
	x = checksum.Checksum(f[34:], x)
	c := ^x
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(f[40:], c)
	return unix.Sendto(r.fd, f, 0, r.sa) == nil
}
