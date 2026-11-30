//go:build linux

package l2gw

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// afPacketLink is a frameLink on a Linux packet socket bound to one interface.
type afPacketLink struct {
	fd int
	sa *unix.SockaddrLinklayer
}

func htons16(v uint16) uint16 { return v<<8 | v>>8 }

func (l *afPacketLink) Send(f []byte) error { return unix.Sendto(l.fd, f, 0, l.sa) }

func (l *afPacketLink) Recv(buf []byte) (int, bool, error) {
	n, from, err := unix.Recvfrom(l.fd, buf, 0)
	if err != nil {
		if err == unix.EINTR || err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return 0, false, nil
		}
		return 0, false, err
	}
	ll, _ := from.(*unix.SockaddrLinklayer)
	return n, ll != nil && ll.Pkttype == unix.PACKET_OUTGOING, nil
}

func (l *afPacketLink) Close() error { return unix.Close(l.fd) }

// openEnvLink reads GAMEBOND_RAW_TX=<interface>,<next-hop MAC>,<source IPv4>.
func openEnvLink() (*rawTX, frameLink, error) {
	spec := os.Getenv("GAMEBOND_RAW_TX")
	if spec == "" {
		return nil, nil, nil
	}
	parts := strings.Split(spec, ",")
	if len(parts) != 3 {
		return nil, nil, errors.New("GAMEBOND_RAW_TX wants <interface>,<next-hop MAC>,<source IPv4>")
	}
	ifi, err := net.InterfaceByName(parts[0])
	if err != nil {
		return nil, nil, err
	}
	mac, err := net.ParseMAC(parts[1])
	if err != nil || len(mac) != 6 {
		return nil, nil, errors.New("GAMEBOND_RAW_TX: next-hop MAC is not an Ethernet address")
	}
	a, err := netip.ParseAddr(parts[2])
	if err != nil || !a.Is4() {
		return nil, nil, errors.New("GAMEBOND_RAW_TX: source is not an IPv4 address")
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons16(unix.ETH_P_IP)))
	if err != nil {
		return nil, nil, err
	}
	sa := &unix.SockaddrLinklayer{Protocol: htons16(unix.ETH_P_IP), Ifindex: ifi.Index}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	// Closing a socket does not wake a thread blocked reading it, so reads time out and the loop checks for shutdown.
	tv := unix.NsecToTimeval(200e6)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	link := &afPacketLink{fd: fd, sa: sa}
	p := rawParams{DstMAC: [6]byte(mac), SrcIP: a}
	if len(ifi.HardwareAddr) == 6 {
		p.SrcMAC = [6]byte(ifi.HardwareAddr)
	}
	return newRawTX(link, p), link, nil
}
