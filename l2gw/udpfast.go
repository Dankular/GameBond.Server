package l2gw

import (
	"context"
	"encoding/binary"
	"hash/maphash"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// The UDP fast path. A datagram of an established flow (a device endpoint the stack already created for that
// remote, after the new-flow policy decision) is relayed between the Ethernet frame and the mapping's real
// socket without entering the userspace stack, which costs about 5 microseconds a packet. Anything unusual
// (fragments, IP options, VLAN tags, DNS, the gateway's own address, a device whose MAC is not known yet, a
// datagram larger than the MTU) takes the normal path, so behaviour there is unchanged.

var ipID atomic.Uint32

// Upstream datagrams of established flows are written to the public sockets by a pool of workers, one shard per
// flow hash, so the packet loop does not pay a write syscall per datagram and the syscalls run on several cores. A
// flow always maps to the same worker, so its datagrams keep their order. With two cores or fewer there is nothing
// to gain from the hand-off and the write stays inline.

type fastJob struct {
	pc  net.PacketConn
	to  *net.UDPAddr
	buf *[]byte
	n   int
}

var (
	fastPool = sync.Pool{New: func() any { b := make([]byte, 2048); return &b }}
	fastSeed = maphash.MakeSeed()
)

const fastShardQueue = 2048

// fastWorkerCount is how many upstream writers to run for this host.
func fastWorkerCount() int {
	if v := os.Getenv("GAMEBOND_FAST_WORKERS"); v != "" { // an explicit count, 0 for inline writes
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 64 {
			return n
		}
	}
	n := runtime.GOMAXPROCS(0)
	if n <= 2 {
		return 0
	}
	if n > 16 {
		n = 16
	}
	return n
}

func (g *Gateway) startFastWorkers(ctx context.Context) {
	n := fastWorkerCount()
	if n == 0 {
		return
	}
	g.fastShards = make([]chan fastJob, n)
	for i := range g.fastShards {
		ch := make(chan fastJob, fastShardQueue)
		g.fastShards[i] = ch
		g.done.Add(1)
		go func() {
			defer g.done.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-ch:
					j.pc.WriteTo((*j.buf)[:j.n], j.to)
					fastPool.Put(j.buf)
				}
			}
		}()
	}
}

// relayUp sends one upstream datagram: to the flow's shard worker when there are workers, inline otherwise. A full
// shard drops the datagram, as a full socket buffer would.
func (g *Gateway) relayUp(pc net.PacketConn, to *net.UDPAddr, src, remote netip.AddrPort, payload []byte) {
	if g.fastShards == nil || len(payload) > 2048 {
		pc.WriteTo(payload, to)
		return
	}
	var h maphash.Hash
	h.SetSeed(fastSeed)
	a, b := src.Addr().As4(), remote.Addr().As4()
	h.Write(a[:])
	h.Write(b[:])
	h.WriteByte(byte(src.Port() >> 8))
	h.WriteByte(byte(src.Port()))
	h.WriteByte(byte(remote.Port() >> 8))
	h.WriteByte(byte(remote.Port()))
	buf := fastPool.Get().(*[]byte)
	n := copy(*buf, payload)
	select {
	case g.fastShards[h.Sum64()%uint64(len(g.fastShards))] <- fastJob{pc: pc, to: to, buf: buf, n: n}:
	default:
		fastPool.Put(buf)
		g.blocked.Add(1)
	}
}

// fastUDPUp relays an upstream IPv4 UDP frame of an established flow. It reports whether it consumed the frame.
func (g *Gateway) fastUDPUp(f []byte) bool {
	if len(f) < 14+20+8 || f[12] != 0x08 || f[13] != 0x00 || f[14] != 0x45 || f[23] != 17 || f[22] <= 1 {
		return false
	}
	if [6]byte(f[0:6]) != [6]byte(g.cfg.MAC) || f[6]&1 == 1 {
		return false
	}
	if binary.BigEndian.Uint16(f[20:22])&0x3fff != 0 { // a fragment
		return false
	}
	total := int(binary.BigEndian.Uint16(f[16:18]))
	ulen := int(binary.BigEndian.Uint16(f[38:40]))
	if total < 28 || 14+total > len(f) || ulen != total-20 || ulen < 8 {
		return false
	}
	dport := binary.BigEndian.Uint16(f[36:38])
	sport := binary.BigEndian.Uint16(f[34:36])
	if dport == 53 || sport == 53 {
		return false
	}
	src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(f[26:30])), sport)
	remote := netip.AddrPortFrom(netip.AddrFrom4([4]byte(f[30:34])), dport)
	if remote.Addr() == g.cfg.Address.Addr() {
		return false
	}
	g.udpMu.Lock()
	m := g.udpMaps[src]
	g.udpMu.Unlock()
	if m == nil {
		return false
	}
	m.mu.Lock()
	if m.closed || m.eps[remote] == nil {
		m.mu.Unlock()
		return false
	}
	if m.fastTo == nil {
		m.fastTo = map[netip.AddrPort]*net.UDPAddr{}
	}
	to := m.fastTo[remote]
	if to == nil {
		to = net.UDPAddrFromAddrPort(remote)
		m.fastTo[remote] = to
	}
	m.devMAC, m.macSet = [6]byte(f[6:12]), true
	m.last = time.Now()
	m.mu.Unlock()
	g.learnNeighbour(f)
	if g.rawTX != nil {
		if m.pubPort == 0 {
			if la, ok := m.pc.LocalAddr().(*net.UDPAddr); ok {
				m.pubPort = uint16(la.Port)
			}
		}
		if m.pubPort != 0 && g.rawRX != nil && !m.rawRx.Load() {
			g.rawRX.claim(m.pubPort, m)
		}
		if m.pubPort != 0 && g.rawTX.send(m.pubPort, remote, f[42:14+total]) {
			g.udpFastUp.Add(1)
			return true
		}
	}
	g.relayUp(m.pc, to, src, remote, f[42:14+total])
	g.udpFastUp.Add(1)
	return true
}

// fastDown delivers a datagram that reached the public socket to the device as an Ethernet frame.
func (m *udpMapping) fastDown(remote netip.AddrPort, payload []byte) bool {
	g := m.g
	if !m.src.Addr().Is4() || !remote.Addr().Is4() || remote.Port() == 53 || remote.Addr() == g.cfg.Address.Addr() {
		return false
	}
	n := len(payload)
	if 28+n > g.cfg.MTU || n > 65507 {
		return false
	}
	m.mu.Lock()
	mac, ok := m.devMAC, m.macSet
	m.mu.Unlock()
	if !ok {
		g.nbMu.Lock()
		mac, ok = g.neighbours[m.src.Addr()]
		g.nbMu.Unlock()
		if !ok {
			if mac, ok = g.macForIP(m.src.Addr()); !ok {
				return false
			}
		}
	}
	frame := make([]byte, 14+28+n)
	copy(frame[0:6], mac[:])
	copy(frame[6:12], g.cfg.MAC)
	frame[12], frame[13] = 0x08, 0x00
	srcA, dstA := remote.Addr().As4(), m.src.Addr().As4()
	ip := header.IPv4(frame[14 : 14+20])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(28 + n),
		ID:          uint16(ipID.Add(1)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(srcA),
		DstAddr:     tcpip.AddrFrom4(dstA),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	u := header.UDP(frame[34 : 34+8])
	u.Encode(&header.UDPFields{SrcPort: remote.Port(), DstPort: m.src.Port(), Length: uint16(8 + n)})
	copy(frame[42:], payload)
	x := header.PseudoHeaderChecksum(header.UDPProtocolNumber, tcpip.AddrFrom4(srcA), tcpip.AddrFrom4(dstA), uint16(8+n))
	x = checksum.Checksum(payload, checksum.Checksum(frame[34:42], x))
	if c := ^x; c != 0 {
		u.SetChecksum(c)
	} else {
		u.SetChecksum(0xffff)
	}
	g.framesOut.Add(1)
	g.tap(false, frame)
	g.cfg.Out(frame)
	g.udpFastDown.Add(1)
	return true
}
