//go:build linux

package l2gw

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// afPacketLink is a frameLink on a Linux packet socket bound to one interface.
type afPacketLink struct {
	fd int
	sa *unix.SockaddrLinklayer
	// txMap is a TPACKET_V2 transmit ring. Producers publish frames into slots;
	// one timer kick submits the batch to the kernel.
	txMap     []byte
	txEnabled bool
	txNext    uint32
	txMu      sync.Mutex
	txStop    chan struct{}
	txDone    chan struct{}
	txClosing bool
	closeOnce sync.Once
}

const (
	packetRingFrames       = 256
	packetRingFrameSize    = 2048
	packetRingDataOffset   = 32 // TPACKET2_HDRLEN (52) minus sizeof(sockaddr_ll): where a TX frame's data must start
	packetRingKickInterval = 50 * time.Microsecond
)

func htons16(v uint16) uint16 { return v<<8 | v>>8 }

func (l *afPacketLink) Send(f []byte) error {
	if !l.txEnabled {
		return unix.Sendto(l.fd, f, 0, l.sa)
	}
	if len(f) > packetRingFrameSize-packetRingDataOffset {
		return unix.EMSGSIZE
	}
	l.txMu.Lock()
	defer l.txMu.Unlock()
	deadline := time.Now().Add(10 * time.Millisecond)
	for {
		if len(l.txMap) == 0 || l.txClosing {
			return unix.EBADF
		}
		i := l.txNext % packetRingFrames
		slot := l.txMap[int(i)*packetRingFrameSize:]
		status := (*uint32)(unsafe.Pointer(&slot[0]))
		if atomic.LoadUint32(status) == unix.TP_STATUS_AVAILABLE {
			binary.NativeEndian.PutUint32(slot[4:8], uint32(len(f)))
			binary.NativeEndian.PutUint32(slot[8:12], uint32(len(f)))
			binary.NativeEndian.PutUint16(slot[12:14], packetRingDataOffset)
			binary.NativeEndian.PutUint16(slot[14:16], packetRingDataOffset+14)
			copy(slot[packetRingDataOffset:], f)
			atomic.StoreUint32(status, unix.TP_STATUS_SEND_REQUEST)
			l.txNext++
			return nil
		}
		// Ring full: submit already queued frames and wait for kernel ownership
		// to return before reusing the slot.
		if err := unix.Sendto(l.fd, nil, 0, l.sa); err != nil && err != unix.EAGAIN && err != unix.EINTR {
			return err
		}
		if time.Now().After(deadline) {
			return unix.EAGAIN
		}
		time.Sleep(10 * time.Microsecond)
	}
}

func (l *afPacketLink) kickTX() {
	l.txMu.Lock()
	defer l.txMu.Unlock()
	if len(l.txMap) == 0 {
		return
	}
	if err := unix.Sendto(l.fd, nil, 0, l.sa); err != nil && err != unix.EAGAIN && err != unix.EINTR {
		// The packet socket can be closed concurrently during shutdown.
	}
}

func (l *afPacketLink) enableTXRing() error {
	if err := unix.SetsockoptInt(l.fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V2); err != nil {
		return err
	}
	req := unix.TpacketReq{Frame_size: packetRingFrameSize, Block_size: packetRingFrames * packetRingFrameSize,
		Block_nr: 1, Frame_nr: packetRingFrames}
	if err := unix.SetsockoptTpacketReq(l.fd, unix.SOL_PACKET, unix.PACKET_TX_RING, &req); err != nil {
		return err
	}
	m, err := unix.Mmap(l.fd, 0, packetRingFrames*packetRingFrameSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		zero := unix.TpacketReq{}
		_ = unix.SetsockoptTpacketReq(l.fd, unix.SOL_PACKET, unix.PACKET_TX_RING, &zero)
		return err
	}
	l.txMap = m
	l.txEnabled = true
	l.txStop, l.txDone = make(chan struct{}), make(chan struct{})
	go func() {
		defer close(l.txDone)
		t := time.NewTicker(packetRingKickInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				l.kickTX()
			case <-l.txStop:
				l.kickTX()
				return
			}
		}
	}()
	return nil
}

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

func (l *afPacketLink) Close() (err error) {
	l.closeOnce.Do(func() {
		if l.txStop != nil {
			l.txMu.Lock()
			l.txClosing = true
			l.txMu.Unlock()
			close(l.txStop)
			<-l.txDone
			l.txMu.Lock()
			m := l.txMap
			l.txMap = nil
			l.txMu.Unlock()
			if e := unix.Munmap(m); e != nil {
				err = e
			}
			zero := unix.TpacketReq{}
			_ = unix.SetsockoptTpacketReq(l.fd, unix.SOL_PACKET, unix.PACKET_TX_RING, &zero)
		}
		if e := unix.Close(l.fd); err == nil {
			err = e
		}
	})
	return err
}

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
	if os.Getenv("GAMEBOND_RAW_TX_RING") == "1" {
		if err := link.enableTXRing(); err != nil {
			unix.Close(fd)
			return nil, nil, err
		}
	}
	p := rawParams{DstMAC: [6]byte(mac), SrcIP: a}
	if len(ifi.HardwareAddr) == 6 {
		p.SrcMAC = [6]byte(ifi.HardwareAddr)
	}
	return newRawTX(link, p), link, nil
}
