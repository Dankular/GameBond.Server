package edge

import (
	"syscall"
	"unsafe"

	"github.com/Dankular/GameBond.Core/bond"
	"golang.org/x/sys/unix"
)

// sendBatchMax is the most datagrams one sendmmsg call carries; a full batch is flushed at once.
const sendBatchMax = 64

// sendBatcher queues IPv4 datagrams for the server's one UDP socket and sends them with a single sendmmsg call, so a
// paced burst costs one system call instead of one per frame. It is used only from the engine loop goroutine, which
// flushes it before every wait, so a frame is delayed by no more than the rest of one loop pass.
type sendBatcher struct {
	sock   int
	frames [][]byte
	msgs   [sendBatchMax]unix.Mmsghdr
	iov    [sendBatchMax]unix.Iovec
	names  [sendBatchMax]unix.RawSockaddrInet4
}

func newSendBatcher(sock int) *sendBatcher { return &sendBatcher{sock: sock} }

// write queues one datagram (or sends the full batch first). Non-IPv4 destinations are refused as before.
func (b *sendBatcher) write(d bond.Datagram) error {
	if !d.Endpoint.Addr().Is4() {
		return bond.ErrFrame
	}
	var err error
	if len(b.frames) >= sendBatchMax {
		err = b.flush()
	}
	i := len(b.frames)
	b.frames = append(b.frames, d.Frame)
	b.names[i] = unix.RawSockaddrInet4{Family: unix.AF_INET, Port: uint16(d.Endpoint.Port())<<8 | uint16(d.Endpoint.Port())>>8, Addr: d.Endpoint.Addr().As4()}
	return err
}

// flush sends everything queued with MSG_DONTWAIT, as the per-frame path did. A datagram the kernel refuses
// (a full socket buffer, for one) is dropped and the first such error is returned after the rest were tried.
func (b *sendBatcher) flush() error {
	n := len(b.frames)
	if n == 0 {
		return nil
	}
	for i := 0; i < n; i++ {
		f := b.frames[i]
		b.iov[i].Base = nil
		if len(f) > 0 {
			b.iov[i].Base = &f[0]
		}
		b.iov[i].SetLen(len(f))
		b.msgs[i] = unix.Mmsghdr{}
		b.msgs[i].Hdr.Iov = &b.iov[i]
		b.msgs[i].Hdr.Iovlen = 1
		b.msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&b.names[i]))
		b.msgs[i].Hdr.Namelen = unix.SizeofSockaddrInet4
	}
	var first error
	for start := 0; start < n; {
		r, _, e := syscall.Syscall6(unix.SYS_SENDMMSG, uintptr(b.sock), uintptr(unsafe.Pointer(&b.msgs[start])), uintptr(n-start), uintptr(unix.MSG_DONTWAIT), 0, 0)
		sent := int(r)
		if e != 0 {
			if first == nil {
				first = e
			}
			sent = 1 // drop the datagram the kernel refused and carry on
		}
		if sent == 0 {
			sent = 1
		}
		start += sent
	}
	for i := range b.frames {
		b.frames[i] = nil
	}
	b.frames = b.frames[:0]
	return first
}
