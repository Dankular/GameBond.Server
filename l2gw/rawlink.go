package l2gw

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// frameLink is a path for whole Ethernet frames to and from the public side: a packet socket on a NIC in
// production, an in-process pair in tests and benchmarks.
type frameLink interface {
	Send(frame []byte) error
	// Recv waits briefly for one frame. n is 0 on timeout. outgoing marks frames this host transmitted itself.
	Recv(buf []byte) (n int, outgoing bool, err error)
	Close() error
}

// rawParams addresses the frames the raw transmitter builds.
type rawParams struct {
	SrcMAC, DstMAC [6]byte
	SrcIP          netip.Addr
}

// rawLinkHook lets tests supply the link instead of the GAMEBOND_RAW_TX environment variable.
var rawLinkHook func() (frameLink, rawParams, bool)

// rawTX sends upstream UDP datagrams as complete Ethernet frames on the public link. The host kernel's UDP transmit
// path costs about 2 microseconds a datagram where a frame written to a packet socket costs about 1. The
// datagram's source port stays reserved by the mapping's ordinary socket, which is only ever read from, so the
// kernel never answers the remote with an unreachable.
type rawTX struct {
	link    frameLink
	p       rawParams
	srcIP   [4]byte
	id      atomic.Uint32
	bufPool sync.Pool
}

func newRawTX(link frameLink, p rawParams) *rawTX {
	r := &rawTX{link: link, p: p, srcIP: p.SrcIP.As4()}
	r.bufPool.New = func() any { b := make([]byte, 2048); return &b }
	return r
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
	copy(f[0:6], r.p.DstMAC[:])
	copy(f[6:12], r.p.SrcMAC[:])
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
	return r.link.Send(f) == nil
}

// rawRX receives the replies to raw-transmitted datagrams as frames from the public link and hands them to the
// owning mapping, so the datagram skips the kernel socket read. The mapping's own socket stays bound (it keeps the
// port reserved) and its read loop discards what the kernel queues for it. Frames are matched by UDP destination
// port against the mappings that have sent raw; anything else on the link is ignored.
type rawRX struct {
	link  frameLink
	g     *Gateway
	ports sync.Map // uint16 -> *udpMapping
}

func newRawRX(g *Gateway, ctx context.Context, link frameLink) *rawRX {
	r := &rawRX{link: link, g: g}
	g.done.Add(1)
	go func() { defer g.done.Done(); defer link.Close(); r.loop(ctx) }()
	return r
}

// claim routes the mapping's replies through the raw receiver from now on.
func (r *rawRX) claim(port uint16, m *udpMapping) {
	r.ports.Store(port, m)
	m.rawRx.Store(true)
}

func (r *rawRX) forget(port uint16) { r.ports.Delete(port) }

func (r *rawRX) loop(ctx context.Context) {
	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		n, outgoing, err := r.link.Recv(buf)
		if err != nil {
			return
		}
		if n == 0 || outgoing {
			continue
		}
		r.handle(buf[:n])
	}
}

func (r *rawRX) handle(f []byte) {
	if len(f) < 14+28 || f[12] != 0x08 || f[13] != 0x00 {
		return
	}
	ip := f[14:]
	if ip[0] != 0x45 || ip[9] != 17 || binary.BigEndian.Uint16(ip[6:])&0x3fff != 0 { // options, not UDP, fragments
		return
	}
	total := int(binary.BigEndian.Uint16(ip[2:]))
	if total < 28 || 14+total > len(f) {
		return
	}
	udpLen := int(binary.BigEndian.Uint16(ip[24:]))
	if udpLen < 8 || udpLen > total-20 {
		return
	}
	v, ok := r.ports.Load(binary.BigEndian.Uint16(ip[22:]))
	if !ok {
		return
	}
	m := v.(*udpMapping)
	remote := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip[12:16])), binary.BigEndian.Uint16(ip[20:]))
	m.deliver(remote, ip[28:20+udpLen])
}

// newRawFromEnv builds the raw path from the test hook or GAMEBOND_RAW_TX. It returns nils when the path is off.
func newRawFromEnv() (*rawTX, frameLink, error) {
	if rawLinkHook != nil {
		if link, p, ok := rawLinkHook(); ok {
			return newRawTX(link, p), link, nil
		}
	}
	return openEnvLink()
}
