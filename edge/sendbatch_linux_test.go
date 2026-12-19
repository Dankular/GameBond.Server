package edge

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Dankular/GameBond.Core/bond"
	"golang.org/x/sys/unix"
)

func TestSendBatcherDeliversEveryFrameInOrder(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	raw, _ := tx.SyscallConn()
	var fd int
	raw.Control(func(f uintptr) { fd = int(f) })
	_ = unix.SetNonblock(fd, true)
	b := newSendBatcher(fd)
	dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
	const total = 150 // more than one full batch
	for i := 0; i < total; i++ {
		frame := []byte{byte(i), byte(i >> 8), 7, 7, 7}
		if err := b.write(bond.Datagram{Endpoint: dst, Frame: frame}); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < total; i++ {
		n, _, err := rx.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if n != 5 || buf[0] != byte(i) || buf[1] != byte(i>>8) {
			t.Fatalf("frame %d wrong: % x", i, buf[:n])
		}
	}
	if err := b.write(bond.Datagram{Endpoint: netip.MustParseAddrPort("[::1]:9"), Frame: []byte{1}}); err == nil {
		t.Fatal("IPv6 destination must be refused")
	}
}
