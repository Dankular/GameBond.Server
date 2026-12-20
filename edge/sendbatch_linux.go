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

	// gso lets flush coalesce equal-size frames for one destination into a single UDP_SEGMENT datagram: the kernel
	// cuts it back into separate datagrams, so the receiver sees exactly the frames that were queued, but the
	// per-packet kernel work (routing, qdisc, netfilter) is paid once per group.
	gso      bool
	gsoOff   bool // set when the kernel refused a GSO send; flush falls back to one datagram per frame for good
	gsoSent  int  // frames sent inside groups of two or more (stats)
	gsoCalls int  // groups sent
	gsoErr   error // errno of the last group the kernel refused (diagnostics)
	dropped  int   // datagrams the kernel refused for a reason that concerns only that datagram
	sizeCap  int   // frames at least this long are never grouped: the kernel refused one of that size on its own
	maxBytes int  // largest GSO group in bytes (0 means gsoMaxBytes); a test sets it too high to force a refusal
	cmsg     [sendBatchMax][gsoCmsgSpace]byte
}

const (
	gsoCmsgSpace = 24    // CMSG_SPACE(2) on 64-bit Linux
	gsoMaxSegs   = 40    // below the kernel's UDP_MAX_SEGMENTS (64)
	gsoMaxBytes  = 60000 // below the 65507-byte UDP payload limit; the batcher's maxBytes starts here
)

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
	var first error
	if b.gso && !b.gsoOff && n > 1 {
		first = b.flushGSO(n)
	} else {
		first = b.flushPlain(n)
	}
	for i := range b.frames {
		b.frames[i] = nil
	}
	b.frames = b.frames[:0]
	return first
}

// flushPlain sends frame i as its own datagram, in queue order.
func (b *sendBatcher) flushPlain(n int) error {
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
			if err := b.datagramError(e); first == nil {
				first = err
			}
			sent = 1 // drop the datagram the kernel refused and carry on
		}
		if sent == 0 {
			sent = 1
		}
		start += sent
	}
	return first
}

type gsoGroup struct{ msg, first, count, size int }

// flushGSO groups the queued frames by destination (in order of first appearance, each destination's frames in queue
// order) and, within a destination, merges runs of equal-size frames, optionally ended by one shorter frame, into one
// UDP_SEGMENT message. Frames to different destinations are independent paths, so sending them destination by
// destination changes no ordering the receiver could rely on.
func (b *sendBatcher) flushGSO(n int) error {
	// order lists frame indexes grouped by destination; dests holds the first frame of each distinct destination.
	var order, dests [sendBatchMax]int
	nd, k := 0, 0
	for i := 0; i < n; i++ {
		seen := false
		for j := 0; j < nd; j++ {
			if b.names[dests[j]] == b.names[i] {
				seen = true
				break
			}
		}
		if !seen {
			dests[nd] = i
			nd++
		}
	}
	for j := 0; j < nd; j++ {
		for i := 0; i < n; i++ {
			if b.names[dests[j]] == b.names[i] {
				order[k] = i
				k++
			}
		}
	}
	// Build the messages. iov entries are laid out in sending order so a group's frames are adjacent; iov[p+c]
	// belongs to frame order[p+c].
	var groups [sendBatchMax]gsoGroup
	ng := 0
	for p := 0; p < n; {
		firstFrame := order[p]
		size := len(b.frames[firstFrame])
		count, bytes := 1, size
		limit := b.maxBytes
		if limit == 0 {
			limit = gsoMaxBytes
		}
		if size > 0 && size <= 0xFFFF && (b.sizeCap == 0 || size < b.sizeCap) {
			for p+count < n && count < gsoMaxSegs {
				next := order[p+count]
				if b.names[next] != b.names[firstFrame] {
					break
				}
				l := len(b.frames[next])
				if l == 0 || l > size || bytes+l > limit {
					break
				}
				count++
				bytes += l
				if l < size { // a shorter frame can only be the last segment
					break
				}
			}
		}
		for c := 0; c < count; c++ {
			f := b.frames[order[p+c]]
			b.iov[p+c].Base = nil
			if len(f) > 0 {
				b.iov[p+c].Base = &f[0]
			}
			b.iov[p+c].SetLen(len(f))
		}
		m := &b.msgs[ng]
		*m = unix.Mmsghdr{}
		m.Hdr.Iov = &b.iov[p]
		m.Hdr.Iovlen = uint64(count)
		m.Hdr.Name = (*byte)(unsafe.Pointer(&b.names[firstFrame]))
		m.Hdr.Namelen = unix.SizeofSockaddrInet4
		if count > 1 {
			cm := &b.cmsg[ng]
			*cm = [gsoCmsgSpace]byte{}
			h := (*unix.Cmsghdr)(unsafe.Pointer(&cm[0]))
			h.Level = unix.SOL_UDP
			h.Type = unix.UDP_SEGMENT
			h.SetLen(unix.CmsgLen(2))
			*(*uint16)(unsafe.Pointer(&cm[unix.CmsgLen(0)])) = uint16(size)
			m.Hdr.Control = &cm[0]
			m.Hdr.SetControllen(gsoCmsgSpace)
		}
		groups[ng] = gsoGroup{msg: ng, first: p, count: count, size: size}
		ng++
		p += count
	}
	var first error
	for start := 0; start < ng; {
		r, _, e := syscall.Syscall6(unix.SYS_SENDMMSG, uintptr(b.sock), uintptr(unsafe.Pointer(&b.msgs[start])), uintptr(ng-start), uintptr(unix.MSG_DONTWAIT), 0, 0)
		sent := int(r)
		if e != 0 {
			sent = 0 // a failed call returns -1 in r; sendmmsg fails only when the first message is refused
		}
		for g := start; g < start+sent && g < ng; g++ { // account the groups the kernel accepted
			if groups[g].count > 1 {
				b.gsoCalls++
				b.gsoSent += groups[g].count
			}
		}
		start += sent
		if e == 0 {
			if sent == 0 {
				start++
			}
			continue
		}
		// The message at start was refused. A group is retried frame by frame, so a full socket buffer costs the
		// frames it must and not the whole group; a kernel that does not know UDP_SEGMENT turns GSO off for good.
		g := groups[start]
		if g.count > 1 {
			b.gsoErr = e
			kernelRefusesGSO := e == unix.EINVAL || e == unix.EIO || e == unix.ENOPROTOOPT || e == unix.EOPNOTSUPP
			anyAccepted := false
			// The group's own error is not reported: its frames are resent one by one below, and only a frame that
			// is refused then counts (as it would have unbatched). A group is also refused with EMSGSIZE when its
			// segment size plus headers exceeds the route's path MTU; then the frame is too big on its own too.
			for c := 0; c < g.count; c++ {
				var one unix.Mmsghdr
				one.Hdr.Iov = &b.iov[g.first+c]
				one.Hdr.Iovlen = 1
				one.Hdr.Name = b.msgs[start].Hdr.Name
				one.Hdr.Namelen = unix.SizeofSockaddrInet4
				_, _, e2 := syscall.Syscall6(unix.SYS_SENDMMSG, uintptr(b.sock), uintptr(unsafe.Pointer(&one)), 1, uintptr(unix.MSG_DONTWAIT), 0, 0)
				if e2 == 0 {
					anyAccepted = true
				} else {
					if e2 == unix.EMSGSIZE && c == 0 && (b.sizeCap == 0 || g.size < b.sizeCap) {
						b.sizeCap = g.size // too big alone: stop grouping frames this long, they would only fail again
					}
					if err := b.datagramError(e2); first == nil {
						first = err
					}
				}
			}
			// GSO is switched off only when the same frames went through one at a time: a refused destination
			// (port 0, say) fails both ways and says nothing about the kernel.
			if kernelRefusesGSO && anyAccepted {
				b.gsoOff = true
			}
		} else if err := b.datagramError(e); first == nil {
			first = err
		}
		start++
	}
	return first
}

// datagramError returns nil, and counts the datagram as dropped, for errors that say something about one datagram
// or the path and nothing about the socket: it was too big for the route, the buffer was full, an ICMP error was
// reported. Unbatched, each of those costs only the packet; a batch must not turn them into a fatal flush error.
func (b *sendBatcher) datagramError(e unix.Errno) error {
	switch e {
	case unix.EAGAIN, unix.ENOBUFS, unix.ENOMEM, unix.EMSGSIZE, unix.ECONNREFUSED, unix.ECONNRESET,
		unix.EHOSTUNREACH, unix.ENETUNREACH, unix.ENETDOWN, unix.EPERM:
		b.dropped++
		return nil
	}
	return e
}
