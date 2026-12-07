package l2gw

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// A UDP mapping is one outbound socket per device source endpoint (ip:port), the endpoint-independent
// mapping that game consoles and STUN-style NAT tests call "open" or type 2. Everything the device
// sends from that port leaves through the same public port whatever the destination, and datagrams
// arriving at that port from any address are delivered to the device with their real source
// address. The connected per-destination sockets this replaces drop every reply that comes from a
// different address or port than the one the device sent to, which is exactly what makes a console
// report NAT type 3 and fail to sign in.
type udpMapping struct {
	g   *Gateway
	src netip.AddrPort
	pc  net.PacketConn

	mu      sync.Mutex
	eps     map[netip.AddrPort]*gonet.UDPConn // remote address -> device-facing endpoint
	pubPort uint16                            // the public socket's local port, for raw transmit
	rawRx   atomic.Bool                       // the raw receiver delivers this mapping's replies
	fastTo  map[netip.AddrPort]*net.UDPAddr   // remote address -> its socket address, for the fast path
	devMAC  [6]byte                           // the device's MAC, learned from its frames
	macSet  bool
	last    time.Time
	closed  bool
}

func (g *Gateway) listenUDP(src netip.AddrPort) (net.PacketConn, error) {
	network, local := "udp4", "0.0.0.0:0"
	if src.Addr().Is6() && !src.Addr().Is4In6() {
		network, local = "udp6", "[::]:0"
	}
	paths, err := g.egressPaths([]byte("udp\x00" + src.String()))
	if err != nil {
		return nil, err
	}
	if len(paths) > 0 {
		path, err := SelectECMPPath(paths, []byte(src.String()))
		if err != nil {
			return nil, err
		}
		return ListenPacketOnECMP(path, network)
	}
	if g.cfg.Listen != nil {
		return g.cfg.Listen()
	}
	return net.ListenPacket(network, local)
}

// mappingFor returns the live mapping for a device endpoint, creating it on the first datagram.
func (g *Gateway) mappingFor(src netip.AddrPort) (*udpMapping, error) {
	g.udpMu.Lock()
	defer g.udpMu.Unlock()
	if m := g.udpMaps[src]; m != nil {
		return m, nil
	}
	pc, err := g.listenUDP(src)
	if err != nil {
		return nil, err
	}
	growNATSocket(pc)
	m := &udpMapping{g: g, src: src, pc: pc, eps: map[netip.AddrPort]*gonet.UDPConn{}, last: time.Now()}
	if g.udpMaps == nil {
		g.udpMaps = map[netip.AddrPort]*udpMapping{}
	}
	g.udpMaps[src] = m
	go m.readLoop()
	return m, nil
}

// UDPMapping is one live mapping as the control plane sees it.
type UDPMapping struct {
	Device string // the device endpoint
	Public string // the exit's socket that stands for it
	Peers  int    // remote addresses it is talking to
}

// UDPMappings lists the live mappings.
func (g *Gateway) UDPMappings() []UDPMapping {
	g.udpMu.Lock()
	defer g.udpMu.Unlock()
	var out []UDPMapping
	for src, m := range g.udpMaps {
		m.mu.Lock()
		out = append(out, UDPMapping{Device: src.String(), Public: m.pc.LocalAddr().String(), Peers: len(m.eps)})
		m.mu.Unlock()
	}
	return out
}

func (m *udpMapping) touch() { m.mu.Lock(); m.last = time.Now(); m.mu.Unlock() }

func (m *udpMapping) quiet() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return time.Since(m.last) >= m.g.cfg.IdleUDP
}

func (m *udpMapping) close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	eps := make([]*gonet.UDPConn, 0, len(m.eps))
	for _, c := range m.eps {
		eps = append(eps, c)
	}
	m.mu.Unlock()
	if rx := m.g.rawRX; rx != nil && m.pubPort != 0 {
		rx.forget(m.pubPort)
	}
	m.pc.Close()
	for _, c := range eps {
		c.Close()
	}
	m.g.udpMu.Lock()
	if m.g.udpMaps[m.src] == m {
		delete(m.g.udpMaps, m.src)
	}
	m.g.udpMu.Unlock()
}

// attach registers a device-facing endpoint for one remote and starts relaying what the device
// sends to it out through the mapping's public socket.
func (m *udpMapping) attach(remote netip.AddrPort, c *gonet.UDPConn, release func()) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		c.Close()
		if release != nil {
			release()
		}
		return
	}
	if old := m.eps[remote]; old != nil {
		old.Close()
	}
	m.eps[remote] = c
	m.mu.Unlock()
	m.g.udpFlows.Add(1)
	go func() {
		defer m.g.udpFlows.Add(-1)
		if release != nil {
			defer release()
		}
		to := net.UDPAddrFromAddrPort(remote)
		buf := make([]byte, 64*1024)
		for {
			c.SetReadDeadline(time.Now().Add(time.Second))
			n, err := c.Read(buf)
			if err == nil {
				m.touch()
				m.pc.WriteTo(buf[:n], to)
				continue
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() && !m.quiet() {
				m.mu.Lock()
				stale := m.closed || m.eps[remote] != c
				m.mu.Unlock()
				if stale {
					return
				}
				continue
			}
			m.mu.Lock()
			if m.eps[remote] == c {
				delete(m.eps, remote)
			}
			m.mu.Unlock()
			c.Close()
			return
		}
	}()
}

// readLoop delivers datagrams that reach the public socket to the device, from any source.
func (m *udpMapping) readLoop() {
	defer m.close()
	buf := make([]byte, 64*1024)
	for {
		m.pc.SetReadDeadline(time.Now().Add(time.Second))
		n, from, err := m.pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if m.quiet() {
					return
				}
				continue
			}
			return
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		ap := ua.AddrPort()
		if m.rawRx.Load() { // the raw receiver owns delivery; the socket only keeps the port reserved
			continue
		}
		m.deliver(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), buf[:n])
	}
}

// deliver hands one datagram that reached the mapping's public port, from remote, to the device. It is the body of
// readLoop, shared with the raw receiver.
func (m *udpMapping) deliver(remote netip.AddrPort, payload []byte) {
	if remote.Addr().Is4() != m.src.Addr().Is4() {
		return
	}
	m.mu.Lock()
	c := m.eps[remote]
	m.mu.Unlock()
	if c == nil {
		if m.g.cfg.RestrictedUDP || m.g.draining.Load() {
			m.g.blocked.Add(1)
			return
		}
		// A new peer talking to a port the device opened: the full-cone case. Hard-blocked
		// sources (loopback, multicast, the exit's own networks) are never let in.
		if blockedHard(remote.Addr()) && !m.g.cfg.AllowPrivate {
			m.g.blocked.Add(1)
			return
		}
		nc, err := m.g.deviceEndpoint(remote, m.src)
		if err != nil {
			return
		}
		m.attach(remote, nc, nil)
		c = nc
	}
	m.touch()
	if m.fastDown(remote, payload) {
		return
	}
	c.Write(payload)
}

// deviceEndpoint makes a stack endpoint that speaks to the device as remote: bound to the remote's
// address (the NIC accepts any address in spoofing mode) and connected to the device endpoint.
func (g *Gateway) deviceEndpoint(remote, dev netip.AddrPort) (*gonet.UDPConn, error) {
	if !remote.IsValid() || !dev.IsValid() || remote.Addr().Is4() != dev.Addr().Is4() {
		return nil, &net.OpError{Op: "endpoint", Err: net.UnknownNetworkError("remote and device address families differ")}
	}
	protocol := ipv4.ProtocolNumber
	var remoteAddr, devAddr tcpip.Address
	if remote.Addr().Is6() && !remote.Addr().Is4In6() {
		protocol = ipv6.ProtocolNumber
		remoteAddr, devAddr = tcpip.AddrFrom16(remote.Addr().As16()), tcpip.AddrFrom16(dev.Addr().As16())
	} else {
		remoteAddr, devAddr = tcpip.AddrFrom4(remote.Addr().As4()), tcpip.AddrFrom4(dev.Addr().As4())
	}
	var wq waiter.Queue
	ep, terr := g.stack.NewEndpoint(udp.ProtocolNumber, protocol, &wq)
	if terr != nil {
		return nil, &net.OpError{Op: "endpoint", Err: net.UnknownNetworkError(terr.String())}
	}
	if terr := ep.Bind(tcpip.FullAddress{NIC: nicID, Addr: remoteAddr, Port: remote.Port()}); terr != nil {
		ep.Close()
		return nil, &net.OpError{Op: "bind", Err: net.UnknownNetworkError(terr.String())}
	}
	if terr := ep.Connect(tcpip.FullAddress{NIC: nicID, Addr: devAddr, Port: dev.Port()}); terr != nil {
		ep.Close()
		return nil, &net.OpError{Op: "connect", Err: net.UnknownNetworkError(terr.String())}
	}
	return gonet.NewUDPConn(&wq, ep), nil
}

// udpFlow is the device-initiated path: the forwarder hands over the first datagram for a new
// (device, destination) pair and the endpoint joins the device's mapping.
func (g *Gateway) udpFlow(r *udp.ForwarderRequest, dst netip.AddrPort, release func()) {
	id := r.ID()
	src := netip.AddrPortFrom(addrOf(id.RemoteAddress), id.RemotePort)
	m, err := g.mappingFor(src)
	if err != nil {
		g.dialFailed.Add(1)
		release()
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		release()
		return
	}
	m.attach(dst, gonet.NewUDPConn(&wq, ep), release)
}
