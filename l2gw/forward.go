package l2gw

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// allowed says whether devices may open a flow to dst.
func (g *Gateway) allowed(dst netip.Addr) bool {
	if g.cfg.AllowPrivate {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(dst) {
			return false
		}
	}
	return true
}

func addrOf(a tcpip.Address) netip.Addr {
	addr, _ := netip.AddrFromSlice(a.AsSlice())
	return addr
}

func (g *Gateway) installForwarders() {
	tcpFwd := tcp.NewForwarder(g.stack, 0, 4096, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		dst := netip.AddrPortFrom(addrOf(id.LocalAddress), id.LocalPort)
		src := netip.AddrPortFrom(addrOf(id.RemoteAddress), id.RemotePort)
		flowKey := ECMPFlowKey("tcp", src, dst)
		release, v := g.decide(addrOf(id.RemoteAddress), dst)
		if g.draining.Load() || v != allow {
			if release != nil {
				release()
			}
			g.blocked.Add(1)
			r.Complete(true)
			return
		}
		g.tcpFlows.Add(1)
		g.tcpTotal.Add(1)
		go func() { defer release(); g.tcpFlow(r, dst, flowKey) }()
	})
	g.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(g.stack, func(r *udp.ForwarderRequest) {
		id := r.ID()
		dst := netip.AddrPortFrom(addrOf(id.LocalAddress), id.LocalPort)
		release, v := g.decide(addrOf(id.RemoteAddress), dst)
		if g.draining.Load() || v != allow {
			if release != nil {
				release()
			}
			g.blocked.Add(1)
			return
		}
		g.udpTotal.Add(1)
		go g.udpFlow(r, dst, release)
	})
	g.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
}

// tcpFlow dials the real destination first, so an unreachable host answers the device with a reset
// instead of a connection that then dies, and only then accepts the device's connection.
func (g *Gateway) tcpFlow(r *tcp.ForwarderRequest, dst netip.AddrPort, flowKey []byte) {
	defer g.tcpFlows.Add(-1)
	paths, err := g.egressPaths(flowKey)
	if err != nil {
		g.dialFailed.Add(1)
		r.Complete(true)
		return
	}
	out, _, err := DialWithECMP(g.cfg.Dial, "tcp", dst.String(), g.cfg.DialTimeout, paths, flowKey)
	if err != nil {
		g.dialFailed.Add(1)
		r.Complete(true)
		return
	}
	defer out.Close()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&wq, ep)
	defer in.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); relay(in, out, g.cfg.IdleTCP); in.CloseWrite() }()
	go func() { defer wg.Done(); relay(out, in, g.cfg.IdleTCP); closeWrite(out) }()
	wg.Wait()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

// relayBuffers holds the copy buffers. A flow used to allocate and zero two 32 KiB buffers up front, which was
// measurable with many short flows (torrents open hundreds).
var relayBuffers = sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }}

// relay copies src to dst until EOF, an error or idle time with no data. The read deadline is refreshed at most
// about once a second, not on every read, so the effective idle time is between idle-1s and idle.
func relay(dst, src net.Conn, idle time.Duration) {
	bp := relayBuffers.Get().(*[]byte)
	defer relayBuffers.Put(bp)
	buf := *bp
	refresh := idle / 8
	if refresh > time.Second {
		refresh = time.Second
	}
	var armed time.Time
	for {
		if now := time.Now(); now.Sub(armed) >= refresh {
			src.SetReadDeadline(now.Add(idle))
			armed = now
		}
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
