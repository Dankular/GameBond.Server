//go:build linux

package edge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dankular/GameBond.Core/bond"
	"github.com/Dankular/GameBond.Core/buildinfo"
	"github.com/Dankular/GameBond.Server/l2gw"
	"golang.org/x/sys/unix"
)

type provisioningControl struct {
	updates chan *bond.GatewayProvisioning
	current *bond.GatewayProvisioning
}

var provisioningControls = struct {
	sync.Mutex
	bySession map[string]*provisioningControl
}{bySession: make(map[string]*provisioningControl)}

// UpdateGatewayProvisioning queues an authenticated topology assignment for
// the packet-loop actor owning sessionID. Older or repeated revisions are
// ignored so config reloads are safe to repeat.
func UpdateGatewayProvisioning(sessionID string, provisioning *bond.GatewayProvisioning) error {
	if len(sessionID) != 32 || provisioning == nil {
		return errors.New("provisioning update requires a session ID and assignment")
	}
	if err := provisioning.Validate(); err != nil {
		return err
	}
	provisioningControls.Lock()
	defer provisioningControls.Unlock()
	control := provisioningControls.bySession[sessionID]
	if control == nil {
		return errors.New("provisioning session is not running")
	}
	if control.current != nil && provisioning.Revision <= control.current.Revision {
		return nil
	}
	copyOf := *provisioning
	copyOf.Routes = append([]string(nil), provisioning.Routes...)
	control.current = &copyOf
	select {
	case control.updates <- &copyOf:
	default:
		select {
		case <-control.updates:
		default:
		}
		control.updates <- &copyOf
	}
	return nil
}

func openTun(name string) (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	request, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if request.Name() != name {
		unix.Close(fd)
		return -1, fmt.Errorf("unexpected TUN interface")
	}
	return fd, nil
}

// tap, when set, sees every IPv4 packet crossing the TUN: fromDevice is the leg a device sent toward the internet
// (after it was written to the TUN), false the leg read from the TUN toward a device. It runs on the packet loop, so
// it must only parse and count.
var tap atomic.Pointer[func(fromDevice bool, packet []byte)]

// SetTap installs (or, with nil, removes) the packet observer.
func SetTap(f func(fromDevice bool, packet []byte)) {
	if f == nil {
		tap.Store(nil)
		return
	}
	tap.Store(&f)
}

// dnsFilter is the filtering resolver the userspace L2 gateway hands bridged devices' DNS to.
var dnsFilter atomic.Pointer[l2gw.DNSHook]

// SetDNSFilter installs (or, with nil, removes) the filtering resolver for bridged devices.
func SetDNSFilter(h *l2gw.DNSHook) { dnsFilter.Store(h) }

// Run owns the packet state on one epoll actor. All UDP/TUN I/O is nonblocking;
// neither a bulk pacing wait nor device backpressure can stop control/priority.
// Address, link-up and NAT setup belong to the container's existing entrypoint.
func Run(ctx context.Context, c Config, options bond.SessionOptions, address netip.AddrPort, session, key []byte, output io.Writer, observers ...func(map[string]any)) error {
	return run(ctx, c, options, address, session, key, output, nil, observers...)
}

// RunWithSegmentFabric runs one Layer 2 session as an attachment to an in-process
// shared segment. Multiple callers in the same process can pass the same fabric.
// Each authenticated session is one port identified by its session ID. The segment
// supervisor attaches one shared gateway/service port separately.
// This API does not connect separate processes or hosts.
func RunWithSegmentFabric(ctx context.Context, c Config, options bond.SessionOptions, address netip.AddrPort, session, key []byte, output io.Writer, fabric *SegmentFabric, observers ...func(map[string]any)) error {
	if fabric == nil {
		return errors.New("shared Layer 2 fabric is required")
	}
	if c.L2 == nil || !c.L2.Enabled {
		return errors.New("shared Layer 2 fabric requires l2.enabled")
	}
	if c.L2.Bridge != nil {
		return errors.New("shared Layer 2 fabric requires a single separately attached gateway service; per-session gVisor gateways are unsupported")
	}
	if c.L2.SegmentID == "" || c.L2.SegmentID != fabric.Identity() {
		return errors.New("shared Layer 2 fabric identity must match l2.segment_id")
	}
	return run(ctx, c, options, address, session, key, output, fabric, observers...)
}

// RunWithSegmentGateway attaches one gVisor router and DHCP service to a named
// in-process segment. Start exactly one gateway per segment; session attachments
// use RunWithSegmentFabric and frames are switched before reaching this router.
func RunWithSegmentGateway(ctx context.Context, c Config, output io.Writer, fabric *SegmentFabric, observers ...func(map[string]any)) error {
	if fabric == nil {
		return errors.New("shared Layer 2 fabric is required")
	}
	if c.L2 == nil || !c.L2.Enabled || c.L2.Bridge == nil {
		return errors.New("shared segment gateway requires l2.bridge")
	}
	if err := c.L2.validate(); err != nil {
		return err
	}
	if c.L2.SegmentID == "" || c.L2.SegmentID != fabric.Identity() {
		return errors.New("shared gateway fabric identity must match l2.segment_id")
	}
	type gatewayInput struct {
		edge     *l2Edge
		delivery SegmentFrame
	}
	var gateways []*l2Edge
	open := func(l2 *L2Config) error {
		e, err := openGateway(l2, fabric)
		if err != nil {
			return err
		}
		gateways = append(gateways, e)
		return nil
	}
	if len(c.L2.Bridge.VLANs) == 0 {
		if err := open(c.L2); err != nil {
			return err
		}
	} else {
		for _, entry := range c.L2.Bridge.VLANs {
			l2 := *c.L2
			gateway := *entry.Gateway
			gateway.LLDPMEDPolicy = entry.LLDPMEDPolicy
			l2.Bridge = &gateway
			l2.ExitVLAN = bond.L2VLANPolicy{AccessVLAN: entry.VLANID}
			if err := open(&l2); err != nil {
				for _, e := range gateways {
					e.close()
				}
				return err
			}
		}
	}
	defer func() {
		for _, e := range gateways {
			e.close()
		}
	}()
	if len(gateways) == 0 {
		return errors.New("shared segment has no gateway VLANs")
	}
	var vxlan *VXLANOverlay
	if c.L2.VXLAN != nil {
		var err error
		vxlan, err = AttachVXLAN(ctx, fabric, *c.L2.VXLAN)
		if err != nil {
			for _, e := range gateways {
				e.close()
			}
			return fmt.Errorf("start static VXLAN overlay: %w", err)
		}
		defer vxlan.Close()
	}
	kernelVXLAN, err := startKernelVXLANAttachments(ctx, c.L2, fabric)
	if err != nil {
		return fmt.Errorf("start kernel VXLAN segment attachments: %w", err)
	}
	defer kernelVXLAN.Close()
	if c.L2.Monitor != nil {
		monitorFD, err := openMonitorTap(c.L2)
		if err != nil {
			for _, e := range gateways {
				e.close()
			}
			return fmt.Errorf("open segment monitor TAP: %w", err)
		}
		monitorPort, err := fabric.AttachMonitor(c.L2.Monitor.TapName, 0)
		if err != nil {
			unix.Close(monitorFD)
			for _, e := range gateways {
				e.close()
			}
			return fmt.Errorf("attach segment monitor port: %w", err)
		}
		defer func() {
			monitorPort.Close()
			unix.Close(monitorFD)
		}()
		go func() {
			for delivery := range monitorPort.Receive() {
				if n, err := unix.Write(monitorFD, delivery.Frame); err != nil || n != len(delivery.Frame) {
					fabric.RecordMonitorTAPDrop()
				}
			}
		}()
	}
	// The Core switch keeps link-local multicast inside one VLAN. The only
	// cross-VLAN mDNS path is this explicit, mutual pair allow-list, and each
	// destination gateway's access port applies the destination VLAN policy.
	mdnsTargets := make(map[uint16][]*l2Edge)
	mdnsByVLAN := make(map[uint16]*l2Edge, len(gateways))
	var mdnsRelayDrops uint64
	for _, gateway := range gateways {
		mdnsByVLAN[gateway.config.ExitVLAN.AccessVLAN] = gateway
	}
	mdnsUnicast := newMDNSUnicastTracker()
	if len(c.L2.Bridge.VLANs) > 0 {
		for _, entry := range c.L2.Bridge.VLANs {
			for _, targetID := range entry.MDNSRelayTo {
				if target := mdnsByVLAN[targetID]; target != nil {
					mdnsTargets[entry.VLANID] = append(mdnsTargets[entry.VLANID], target)
				}
			}
		}
	}
	activeSnapshot := append([]*l2Edge(nil), gateways...)
	activeSegmentL2.Store(&activeSnapshot)
	defer activeSegmentL2.CompareAndSwap(&activeSnapshot, nil)
	if output != nil {
		ports := make([]int, 0, len(gateways))
		for _, e := range gateways {
			ports = append(ports, int(e.servicePort.ID()))
		}
		status := map[string]any{"status": "segment_gateway_running", "segment_id": fabric.Identity(), "service_ports": ports}
		if vxlan != nil {
			status["vxlan"] = map[string]any{"state": "running", "vni": c.L2.VXLAN.VNI, "local": vxlan.Addr().String(), "peer_count": len(c.L2.VXLAN.Peers)}
		}
		if len(c.L2.KernelVXLANAttachments) > 0 {
			status["kernel_vxlan_attachments"] = map[string]any{"state": "running", "attachments": kernelVXLAN.Stats()}
		}
		if err := json.NewEncoder(output).Encode(status); err != nil {
			return err
		}
	}
	incoming := make(chan gatewayInput, 1024)
	for _, gateway := range gateways {
		go func(e *l2Edge) {
			for delivery := range e.servicePort.Receive() {
				select {
				case incoming <- gatewayInput{edge: e, delivery: delivery}:
				case <-ctx.Done():
					return
				}
			}
		}(gateway)
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case item := <-incoming:
			now := time.Now()
			if responses, matched := mdnsUnicast.reflectResponse(item.delivery.Frame, item.edge.config.ExitVLAN.AccessVLAN, now); matched {
				if len(responses) == 0 {
					mdnsRelayDrops++
					item.edge.switchDrops.Add(1)
				}
				for _, response := range responses {
					if origin := mdnsByVLAN[response.vlan]; origin != nil && origin.servicePort.Send(response.frame, now).Drop != bond.L2Forward {
						mdnsRelayDrops++
						origin.switchDrops.Add(1)
					}
				}
				continue // consume the relayed unicast answer instead of routing it through the gateway.
			}
			if !isMDNSRelayFrame(item.delivery.Frame) {
				if relayFrame, ok := prepareMDNSRelayFrame(item.delivery.Frame); ok {
					for _, target := range mdnsTargets[item.edge.config.ExitVLAN.AccessVLAN] {
						if !mdnsUnicast.rememberQuery(item.delivery.Frame, item.edge.config.ExitVLAN.AccessVLAN, target.config.ExitVLAN.AccessVLAN, now) {
							mdnsRelayDrops++
							item.edge.switchDrops.Add(1)
							continue // fail closed if a reply cannot be mapped to its authorized query origin.
						}
						if target.servicePort.Send(relayFrame, now).Drop != bond.L2Forward {
							mdnsRelayDrops++
							target.switchDrops.Add(1)
						}
					}
				}
			}
			item.edge.gw.InboundFrom(item.delivery.Frame, item.delivery.IngressIdentity)
			if isDHCPv4LeaseFrame(item.delivery.Frame) {
				if err := refreshDHCPSourceGuardBindings(fabric, gateways); err != nil {
					return err
				}
			}
		case now := <-tick.C:
			fabric.Sweep(now)
			fabric.EmitMulticastQueries(now)
			fabric.EmitRSTPBPDUs(now) // Queue pressure is visible in segment queue-drop counters.
			if err := refreshDHCPSourceGuardBindings(fabric, gateways); err != nil {
				return err
			}
			var layer2 any
			if len(gateways) == 1 {
				layer2 = gateways[0].Stats(now)
			} else {
				rows := make([]any, 0, len(gateways))
				for _, e := range gateways {
					rows = append(rows, e.Stats(now))
				}
				layer2 = map[string]any{"segment_id": fabric.Identity(), "gateways": rows}
			}
			observation := map[string]any{"observed_at": now.UTC().Format(time.RFC3339Nano), "l2": layer2}
			observation["mdns_relay"] = map[string]any{"relay_drops": mdnsRelayDrops}
			if vxlan != nil {
				observation["vxlan"] = vxlan.Stats()
			}
			if len(c.L2.KernelVXLANAttachments) > 0 {
				observation["kernel_vxlan_attachments"] = kernelVXLAN.Stats()
			}
			for _, observe := range observers {
				observe(observation)
			}
		}
	}
}

func refreshDHCPSourceGuardBindings(fabric *SegmentFabric, gateways []*l2Edge) error {
	byIdentity := make(map[string][]bond.L2SourceBinding)
	for _, gateway := range gateways {
		if gateway == nil || gateway.gw == nil || gateway.config == nil {
			continue
		}
		vlan := gateway.config.ExitVLAN.AccessVLAN
		for _, lease := range gateway.gw.DHCPBindings() {
			if lease.SessionPort == "" || (!lease.IP.Is4() && !lease.IP.Is6()) {
				continue
			}
			mac, err := net.ParseMAC(lease.MAC)
			if err != nil || len(mac) != 6 {
				continue
			}
			var address [6]byte
			copy(address[:], mac)
			byIdentity[lease.SessionPort] = append(byIdentity[lease.SessionPort], bond.L2SourceBinding{VLAN: vlan, IP: lease.IP, MAC: address})
		}
	}
	return fabric.ReplaceDHCPSourceBindings(byIdentity)
}

func run(ctx context.Context, c Config, options bond.SessionOptions, address netip.AddrPort, session, key []byte, output io.Writer, fabric *SegmentFabric, observers ...func(map[string]any)) error {
	options.Version = buildinfo.Commit
	// Line transitions and process stalls go to the exit's log, so its side of a session can be read when a client reports an
	// outage. A channel and a goroutine keep a slow log pipe off the packet loop; a full channel drops the line.
	lines := make(chan string, 256)
	go func() {
		for {
			select {
			case l := <-lines:
				log.Print(l)
			case <-ctx.Done():
				return
			}
		}
	}()
	options.LineLog = func(l string) {
		select {
		case lines <- l:
		default:
		}
	}
	// ECN decapsulation is unavailable in the published Core dependency yet.
	// Keep it unnegotiated until the Core release containing UDPWithOuterECN lands.
	// The update probe drops this file just before it replaces the container, so clients can
	// tell a planned restart from an outage.
	// The receiver asks for the state on every announce, which is hot; a stat() each time was ~5% of the exit's CPU
	// under load. The marker only appears just before a planned restart, so a 250 ms old answer is as good.
	var updatingChecked atomic.Int64
	var updating atomic.Bool
	options.State = func() string {
		if now := time.Now().UnixNano(); now-updatingChecked.Load() > int64(250*time.Millisecond) {
			_, err := os.Stat("/tmp/gamebond-updating")
			updating.Store(err == nil)
			updatingChecked.Store(now)
		}
		if updating.Load() {
			return "updating"
		}
		// A draining exit says so, with how many flows it still carries, so clients steer new flows elsewhere.
		if flows, draining := l2Draining(); draining {
			return "draining:" + strconv.Itoa(flows)
		}
		return ""
	}
	// The client shows each exit's CPU, load and UDP drops next to it, so a starved host is visible.
	options.Load = newHostLoad().Report
	watchDrainSignals()
	serveProfile(c.PprofAddr)
	engine, err := bond.NewSession(key, session, options)
	if err != nil {
		return err
	}
	var stateSync *failoverStateSync
	if c.ExitBackbone != nil {
		stateSync, err = startFailoverStateSync(ctx, c.ExitBackbone, key, session)
		if err != nil {
			return fmt.Errorf("start private exit failover state sync: %w", err)
		}
		defer stateSync.Close()
	}
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(sock)
	if err = unix.SetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_SNDBUF, 65536); err != nil {
		return err
	}
	if err = unix.SetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_RCVBUF, 4*1024*1024); err != nil {
		return err
	}
	if err = configurePathMTUDiscoverySocket(sock, options.PathMTUDiscovery); err != nil {
		return err
	}
	forceErr := unix.SetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4*1024*1024)
	local := &unix.SockaddrInet4{Port: int(address.Port()), Addr: address.Addr().As4()}
	if err = unix.Bind(sock, local); err != nil {
		return err
	}
	tun, err := openTun(c.TunName)
	if err != nil {
		return err
	}
	defer unix.Close(tun)
	var l2 *l2Edge
	if c.L2 != nil && c.L2.Enabled {
		if l2, err = openL2WithFabric(c.L2, fabric, hex.EncodeToString(session)); err != nil {
			return err
		}
		if err = l2.startFabric(ctx); err != nil {
			l2.close()
			return err
		}
		defer l2.close()
	}
	poller, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(poller)
	watched := []int{sock, tun}
	if l2 != nil {
		if l2.fd >= 0 {
			watched = append(watched, l2.fd)
		}
		if l2.notifyFD >= 0 && l2.notifyFD != l2.fd {
			watched = append(watched, l2.notifyFD)
		}
	}
	for _, fd := range watched {
		if err = unix.EpollCtl(poller, unix.EPOLL_CTL_ADD, fd, &unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(fd)}); err != nil {
			return err
		}
	}
	write := func(d bond.Datagram) error {
		if !d.Endpoint.Addr().Is4() {
			return bond.ErrFrame
		}
		return unix.Sendto(sock, d.Frame, unix.MSG_DONTWAIT, &unix.SockaddrInet4{Port: int(d.Endpoint.Port()), Addr: d.Endpoint.Addr().As4()})
	}
	// flushWrites sends any frames the batcher holds; a no-op unless send_batch is on.
	flushWrites := func() error { return nil }
	if c.SendBatch {
		batcher := newSendBatcher(sock)
		batcher.gso = c.SendGSO
		write, flushWrites = batcher.write, batcher.flush
	}
	provisioningUpdates := make(chan *bond.GatewayProvisioning, 1)
	provisioningID := hex.EncodeToString(session)
	initialProvisioning := c.Provisioning
	if initialProvisioning != nil {
		copyOf := *initialProvisioning
		copyOf.Routes = append([]string(nil), initialProvisioning.Routes...)
		initialProvisioning = &copyOf
	}
	provisioningControls.Lock()
	control := &provisioningControl{updates: provisioningUpdates, current: initialProvisioning}
	if provisioningControls.bySession[provisioningID] != nil {
		provisioningControls.Unlock()
		return errors.New("duplicate live provisioning session")
	}
	provisioningControls.bySession[provisioningID] = control
	provisioningControls.Unlock()
	defer func() {
		provisioningControls.Lock()
		if provisioningControls.bySession[provisioningID] == control {
			delete(provisioningControls.bySession, provisioningID)
		}
		provisioningControls.Unlock()
	}()
	inject := func(packet []byte) error {
		if len(packet) > 0 && packet[0] == bond.L2Marker {
			if l2 == nil {
				return bond.ErrPacketRejected
			}
			return l2.deliver(packet, time.Now())
		}
		n, err := unix.Write(tun, packet)
		if err == unix.EAGAIN || err == unix.ENOBUFS || err == unix.ENETDOWN {
			return bond.ErrWouldBlock
		}
		if err == unix.EINVAL || err == unix.EMSGSIZE {
			return bond.ErrPacketRejected
		}
		if err != nil {
			return err
		}
		if n != len(packet) {
			return io.ErrShortWrite
		}
		if t := tap.Load(); t != nil {
			(*t)(true, packet)
		}
		return nil
	}
	encoder := json.NewEncoder(output)
	receiveBuffer, _ := unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_RCVBUF)
	sendBuffer, _ := unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_SNDBUF)
	if err = encoder.Encode(map[string]any{"status": "running", "backend": "native_go", "tun": c.TunName, "bind": address.String(), "gateway_provisioning": c.Provisioning, "actual_receive_buffer_bytes": receiveBuffer, "actual_send_buffer_bytes": sendBuffer, "receive_buffer_force_succeeded": forceErr == nil}); err != nil {
		return err
	}
	buffer := make([]byte, 65536)
	events := make([]unix.EpollEvent, 4)
	next := time.Now()
	nextStateSync := next
	// lastData is the counter baseline taken at start: a standby must not mistake its own handshake and
	// control traffic for client data. servedAt is the last time the client sent this exit user data;
	// dataAt is the last time any counter moved (the snapshot cadence trigger).
	lastData := engine.PacketStats()
	var servedAt, dataAt time.Time
	stateReplicated := false
	var stateRevision uint64
	reportAt := next.Add(time.Second)
	for ctx.Err() == nil {
		now := time.Now()
		wait := pumpWaitMillis(now, next, engine.Transmit.Stats().QueuedPackets, time.Duration(c.SpinWindowUS)*time.Microsecond)
		if err := flushWrites(); err != nil && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.ENOBUFS) {
			return err
		}
		n, err := unix.EpollWait(poller, events, wait)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		for _, event := range events[:n] {
			fd := int(event.Fd)
			for batch := 0; batch < 64; batch++ {
				if fd == sock {
					size, from, err := unix.Recvfrom(sock, buffer, unix.MSG_DONTWAIT)
					if err == unix.EAGAIN {
						break
					}
					if err == unix.EINTR {
						continue
					}
					if transientSocketError(err) {
						break // a passing resource or ICMP condition; the next epoll wake retries
					}
					if err != nil {
						return err
					}
					peer, ok := from.(*unix.SockaddrInet4)
					if !ok {
						continue
					}
					if err = engine.UDP(buffer[:size], netip.AddrPortFrom(netip.AddrFrom4(peer.Addr), uint16(peer.Port)), time.Now(), write); err != nil {
						return err
					}
				} else if l2 != nil && l2.gw != nil && fd == l2.fd {
					l2.drainGateway(engine, time.Now())
					break
				} else if l2 != nil && fd == l2.notifyFD {
					l2.drainFabric(engine, time.Now())
					break
				} else if l2 != nil && fd == l2.fd {
					size, err := unix.Read(l2.fd, buffer)
					if err == unix.EAGAIN {
						break
					}
					if err == unix.EINTR {
						continue
					}
					if err != nil {
						return err
					}
					if size > 0 {
						l2.fromTapFrame(buffer[:size], engine, time.Now())
					}
				} else if fd == tun {
					size, err := unix.Read(tun, buffer)
					if err == unix.EAGAIN {
						break
					}
					if err == unix.EINTR {
						continue
					}
					if err != nil {
						return err
					}
					if size == 0 {
						return io.EOF
					}
					if t := tap.Load(); t != nil {
						(*t)(false, buffer[:size])
					}
					engine.TUN(buffer[:size], time.Now())
				}
			}
		}
		for {
			select {
			case provisioning := <-provisioningUpdates:
				if err := engine.UpdateGatewayProvisioning(provisioning, time.Now(), write); err != nil {
					fmt.Fprintf(output, "{\"status\":\"provisioning_update_failed\",\"revision\":%d,\"error\":%q}\n", provisioning.Revision, err.Error())
				} else {
					fmt.Fprintf(output, "{\"status\":\"provisioning_updated\",\"revision\":%d,\"mode\":%q}\n", provisioning.Revision, provisioning.Mode)
				}
			default:
				goto provisioningDrained
			}
		}
	provisioningDrained:
		now = time.Now()
		next, err = engine.Pump(now, write, inject)
		if err != nil {
			return err
		}
		if stateSync != nil {
			for {
				select {
				case state := <-stateSync.Incoming():
					// A warmed exit can receive snapshots before its own client
					// handshake is ready; periodic full snapshots retry the baseline.
					// Once this exit has handled local user data, it is the new
					// authority and must not be rolled back by a delayed old-exit copy.
					var restoreErr error
					if !exitServing(servedAt, now) {
						if state.Full {
							restoreErr = engine.RestoreFailoverState(state)
						} else {
							restoreErr = engine.ApplyFailoverStateDelta(state)
						}
					} else {
						restoreErr = bond.ErrRecoveryState
					}
					if restoreErr == nil {
						// The restored counters become the baseline so the standby's own traffic is not "client data".
						lastData = state.Stats
						stateReplicated = true
						stateSync.Applied()
					} else {
						reason := "serving"
						if !exitServing(servedAt, now) {
							if reason = engine.FailoverStateMismatch(state); reason == "" {
								reason = "restore-" + restoreErr.Error()
							}
						}
						stateSync.RejectedFor(reason)
					}
				default:
					goto stateSyncDrained
				}
			}
		stateSyncDrained:
			packets := engine.PacketStats()
			if clientDataPackets(packets) != clientDataPackets(lastData) {
				if stateReplicated {
					engine.ActivateFailoverState()
					stateReplicated = false
				}
				servedAt = now
			}
			if packets.InboundPackets != lastData.InboundPackets || packets.OutboundPackets != lastData.OutboundPackets || packets.L2Frames != lastData.L2Frames {
				dataAt = now
			}
			lastData = packets
			if exitServing(servedAt, now) && !dataAt.IsZero() && now.Sub(dataAt) <= 250*time.Millisecond && !now.Before(nextStateSync) && stateSync.WantsSnapshot() {
				stateRevision++
				state, snapshotErr := engine.SnapshotFailoverState(now, stateRevision)
				if snapshotErr == nil {
					budget := failoverSteadyRepairBudget
					if draining.Load() {
						budget = failoverRepairBudget
					}
					_ = stateSync.PublishWithRepairBudget(state, budget)
				}
				nextStateSync = now.Add(100 * time.Millisecond)
			}
		}
		if !now.Before(reportAt) {
			if l2 != nil {
				l2.emitMulticastQueries(engine, now)
				l2.emitRSTPBPDUs(engine, now)
			}
			stats := engine.Stats(now)
			stats["observed_at"] = now.UTC().Format(time.RFC3339Nano)
			stats["runtime"] = RuntimeStats()
			if stateSync != nil {
				stats["failover_state_sync"] = stateSync.Stats()
			}
			if l2 != nil {
				stats["l2"] = l2.Stats(now)
			}
			for _, observe := range observers {
				observe(stats)
			}
			if err = encoder.Encode(stats); err != nil {
				return err
			}
			reportAt = now.Add(time.Second)
		}
	}
	if err = encoder.Encode(map[string]any{"status": "stopped", "backend": "native_go"}); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		return err
	}
	return nil
}

// configurePathMTUDiscoverySocket prevents IPv4 fragmentation on the outer
// UDP path so authenticated DPLPMTUD probes confirm an unfragmented packet size.
func configurePathMTUDiscoverySocket(fd int, enabled bool) error {
	if !enabled {
		return nil
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
}

// transientSocketError reports receive errors that say nothing about the socket's health
// (buffer or memory pressure, or an ICMP error surfaced on read) and must not stop the server.
func transientSocketError(err error) bool {
	for _, e := range []error{unix.ENOBUFS, unix.ENOMEM, unix.ECONNREFUSED, unix.ECONNRESET, unix.EHOSTUNREACH, unix.ENETUNREACH, unix.EMSGSIZE} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
