//go:build linux

package l2gw

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// rawRX receives the replies to raw-transmitted datagrams as frames from the public interface and hands them to
// the owning mapping, so the datagram skips the kernel socket read and its per-packet recvfrom. The mapping's own
// socket stays bound (it keeps the port reserved and the kernel from sending unreachables) and its read loop
// discards what the kernel queues for it. Frames are matched by UDP destination port against the mappings that
// have sent raw; anything else on the interface is ignored.
type rawRX struct {
	fd    int
	g     *Gateway
	ports sync.Map // uint16 -> *udpMapping
}

func newRawRX(g *Gateway, ctx context.Context) (*rawRX, error) {
	spec := splitComma(os.Getenv("GAMEBOND_RAW_TX"))
	if len(spec) != 3 {
		return nil, errors.New("no GAMEBOND_RAW_TX")
	}
	ifi, err := net.InterfaceByName(spec[0])
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons16(unix.ETH_P_IP)))
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons16(unix.ETH_P_IP), Ifindex: ifi.Index}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	// Closing a socket does not wake a thread blocked reading it, so the loop reads with a timeout, checks for
	// shutdown between reads and closes the socket itself on the way out.
	tv := unix.NsecToTimeval(200e6)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	r := &rawRX{fd: fd, g: g}
	g.done.Add(1)
	go func() { defer g.done.Done(); defer unix.Close(fd); r.loop(ctx) }()
	return r, nil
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
		n, from, err := unix.Recvfrom(r.fd, buf, 0)
		if err != nil {
			if err == unix.EINTR || err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				continue
			}
			return
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue // our own transmissions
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
