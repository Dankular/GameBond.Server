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

// The kernel refusing a whole group (EMSGSIZE for a super-datagram over 64 KiB) must cost nothing: every frame is
// resent on its own, flush reports no error (the engine treats one as fatal: 2026-12-20 03:58 "segment session
// stopped: message too long"), and GSO stays on: the kernel can do it, this group was just too big.
func TestSendBatcherGSOOversizeGroupIsResentFrameByFrameWithoutError(t *testing.T) {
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
	b.maxBytes = 1 << 20 // far over what the kernel takes
	dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
	var want [][]byte
	for i := 0; i < 60; i++ {
		f := bytes.Repeat([]byte{byte(i)}, 1400)
		want = append(want, f)
		b.write(bond.Datagram{Endpoint: dst, Frame: f})
	}
	if err := b.flush(); err != nil {
		t.Fatalf("a recovered group must not be reported as an error: %v", err)
	}
	if b.gsoOff {
		t.Fatal("an oversized group is not a reason to give up GSO")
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

// Reproduces the exit's socket (64 KiB send buffer, no IP fragmentation) so the kernel's real limits show up.
// Run with the loopback MTU lowered to 1500 so the route has a path MTU like a real link.
func TestSendBatcherGSOOnTheExitSocketOptions(t *testing.T) {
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
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 65536); err != nil {
		t.Fatal(err)
	}
	if err := configurePathMTUDiscoverySocket(fd, true); err != nil {
		t.Fatal(err)
	}
	dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, size := range []int{600, 1200, 1394, 1400, 1450, 1472, 1500} {
		for _, count := range []int{2, 8, 20, 40} {
			b := newSendBatcher(fd)
			b.gso = true
			for i := 0; i < count; i++ {
				b.write(bond.Datagram{Endpoint: dst, Frame: bytes.Repeat([]byte{byte(i)}, size)})
			}
			err := b.flush()
			t.Logf("size %4d x %2d: flush err=%v group err=%v gsoCalls=%d off=%v", size, count, err, b.gsoErr, b.gsoCalls, b.gsoOff)
		}
	}
}

// A frame the kernel will not send (here: over 64 KiB, so EMSGSIZE; on a real link: over the path MTU) costs that
// frame only, as it does unbatched. It must not be a flush error, which ends the exit's engine loop.
func TestSendBatcherDropsAnOversizedFrameWithoutAFatalError(t *testing.T) {
	for _, gso := range []bool{false, true} {
		rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := tx.SyscallConn()
		var fd int
		raw.Control(func(f uintptr) { fd = int(f) })
		_ = unix.SetNonblock(fd, true)
		b := newSendBatcher(fd)
		b.gso = gso
		dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
		good := func(i int) []byte { return bytes.Repeat([]byte{byte(i)}, 1200) }
		for i := 0; i < 3; i++ {
			b.write(bond.Datagram{Endpoint: dst, Frame: good(i)})
		}
		b.write(bond.Datagram{Endpoint: dst, Frame: make([]byte, 70000)})
		for i := 3; i < 6; i++ {
			b.write(bond.Datagram{Endpoint: dst, Frame: good(i)})
		}
		if err := b.flush(); err != nil {
			t.Fatalf("gso=%v: an oversized frame must not be a flush error: %v", gso, err)
		}
		if b.dropped != 1 {
			t.Fatalf("gso=%v: dropped=%d, want 1", gso, b.dropped)
		}
		buf := make([]byte, 2000)
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		for i := 0; i < 6; i++ {
			n, _, err := rx.ReadFromUDPAddrPort(buf)
			if err != nil || !bytes.Equal(buf[:n], good(i)) {
				t.Fatalf("gso=%v: frame %d lost or changed (%v)", gso, i, err)
			}
		}
		rx.Close()
		tx.Close()
	}
}
