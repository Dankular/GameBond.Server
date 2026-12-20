package edge

import (
	"bytes"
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

func TestSendBatcherGSOKeepsEveryFrameInPerDestinationOrder(t *testing.T) {
	mk := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rx1, rx2, tx := mk(), mk(), mk()
	defer rx1.Close()
	defer rx2.Close()
	defer tx.Close()
	raw, _ := tx.SyscallConn()
	var fd int
	raw.Control(func(f uintptr) { fd = int(f) })
	_ = unix.SetNonblock(fd, true)
	b := newSendBatcher(fd)
	b.gso = true
	d1, d2 := rx1.LocalAddr().(*net.UDPAddr).AddrPort(), rx2.LocalAddr().(*net.UDPAddr).AddrPort()

	// Alternate destinations like primary and copy, with equal-size runs, a short tail and odd sizes.
	var want [2][][]byte
	mkFrame := func(i, size int) []byte {
		f := make([]byte, size)
		for j := range f {
			f[j] = byte(i + j)
		}
		f[0], f[1] = byte(i), byte(i>>8)
		return f
	}
	sizes := []int{1300, 1300, 1300, 1300, 600, 1300, 1300, 80, 1300, 1300, 1300, 1300, 1300, 700, 1300, 1300}
	for round := 0; round < 3; round++ { // three flushes, so leftover state would show
		for i, sz := range sizes {
			for dst, ep := range []netip.AddrPort{d1, d2} {
				f := mkFrame(round*1000+i*2+dst, sz)
				want[dst] = append(want[dst], f)
				if err := b.write(bond.Datagram{Endpoint: ep, Frame: f}); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := b.flush(); err != nil {
			t.Fatal(err)
		}
	}
	if b.gsoOff {
		t.Skip("kernel refused UDP_SEGMENT; the fallback path ran")
	}
	if b.gsoCalls == 0 {
		t.Fatal("no frames went out as a GSO group")
	}
	buf := make([]byte, 2000)
	for dst, rx := range []*net.UDPConn{rx1, rx2} {
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		for i, w := range want[dst] {
			n, _, err := rx.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatalf("dest %d frame %d: %v", dst, i, err)
			}
			if !bytes.Equal(buf[:n], w) {
				t.Fatalf("dest %d frame %d differs: got %d bytes, want %d", dst, i, n, len(w))
			}
		}
	}
	t.Logf("%d frames in %d GSO groups", b.gsoSent, b.gsoCalls)
}

// A destination the kernel refuses (port 0) must not crash the batcher, must not cost the other destination a
// frame, and must not switch GSO off: the 2026-12-20 03:45 exit crash was an index of -1 on exactly this path.
func TestSendBatcherGSORefusedDestinationDoesNotCrashOrDisableGSO(t *testing.T) {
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
	b.gso = true
	good := rx.LocalAddr().(*net.UDPAddr).AddrPort()
	bad := netip.MustParseAddrPort("127.0.0.1:0")
	var want [][]byte
	for round := 0; round < 4; round++ {
		for i := 0; i < 12; i++ {
			f := bytes.Repeat([]byte{byte(round*16 + i)}, 1200)
			want = append(want, f)
			b.write(bond.Datagram{Endpoint: good, Frame: f})
			b.write(bond.Datagram{Endpoint: bad, Frame: f})
		}
		if err := b.flush(); err == nil {
			t.Fatal("the refused destination should be reported")
		}
	}
	if b.gsoOff {
		t.Fatal("a refused destination switched GSO off")
	}
	buf := make([]byte, 2000)
	_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i, w := range want {
		n, _, err := rx.ReadFromUDPAddrPort(buf)
		if err != nil || !bytes.Equal(buf[:n], w) {
			t.Fatalf("frame %d lost or changed (%v)", i, err)
		}
	}
}
