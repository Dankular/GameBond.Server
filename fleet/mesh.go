package fleet

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/Dankular/GameBond.Server/backbone"
)

// maxMeshNodes is bounded by the backbone overlay (compose.backbone.legacy.yaml publishes two WireGuard UDP
// ports, one per peer), so a node can have at most two peers.
const maxMeshNodes = 3

// Link is one point-to-point WireGuard/BGP link between two nodes. Both ends are derived from the same value, so a
// link can never be configured differently on each side.
type Link struct {
	A, B         *Node // A has the lower mesh index
	Subnet       netip.Prefix
	AAddr, BAddr netip.Addr
}

// Links returns every link of the full mesh. The k-th link (pairs ordered by the higher index, then the lower)
// owns 10.79.0.<4k>/30; the lower-indexed node takes .<4k+1> and the other .<4k+2>. Adding a node with a higher
// index appends links and never renumbers existing ones.
func (f *Fleet) Links() []Link {
	nodes := f.sortedNodes()
	var links []Link
	k := 0
	for j := 1; j < len(nodes); j++ {
		for i := 0; i < j; i++ {
			base := netip.AddrFrom4([4]byte{10, 79, 0, byte(4 * k)})
			subnet := netip.PrefixFrom(base, 30)
			a := base.As4()
			a1, a2 := a, a
			a1[3] += 1
			a2[3] += 2
			links = append(links, Link{A: nodes[i], B: nodes[j], Subnet: subnet, AAddr: netip.AddrFrom4(a1), BAddr: netip.AddrFrom4(a2)})
			k++
		}
	}
	return links
}

func (f *Fleet) sortedNodes() []*Node {
	nodes := make([]*Node, len(f.Nodes))
	for i := range f.Nodes {
		nodes[i] = &f.Nodes[i]
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Index < nodes[j].Index })
	return nodes
}

// end returns node n's address on the link and the other node's.
func (l Link) end(n *Node) (own, peer netip.Addr, other *Node) {
	if l.A == n {
		return l.AAddr, l.BAddr, l.B
	}
	return l.BAddr, l.AAddr, l.A
}

func (l Link) has(n *Node) bool { return l.A == n || l.B == n }

// peersOf returns the links of a node in peer-index order, which fixes each link's WireGuard listen port.
func (f *Fleet) peersOf(n *Node) []Link {
	var out []Link
	for _, l := range f.Links() {
		if l.has(n) {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		_, _, oi := out[i].end(n)
		_, _, oj := out[j].end(n)
		return oi.Index < oj.Index
	})
	return out
}

// BrokerAddress is where the gateway's segment broker listens and where every passthrough node attaches: the
// gateway's address on its first link. Every other node reaches it through its own link to the gateway.
func (f *Fleet) BrokerAddress() (netip.Addr, error) {
	gw := f.Gateway()
	if gw == nil {
		return netip.Addr{}, fmt.Errorf("fleet: no gateway node")
	}
	links := f.peersOf(gw)
	if len(links) == 0 {
		return netip.Addr{}, fmt.Errorf("fleet: gateway %s has no links", gw.Name)
	}
	own, _, _ := links[0].end(gw)
	return own, nil
}

// RouterID is the node's BGP router ID.
func RouterID(n *Node) string { return fmt.Sprintf("%s%d", routerPrefix, n.Index) }

func (f *Fleet) validateMesh() error {
	if len(f.Nodes) > maxMeshNodes {
		return fmt.Errorf("fleet: the backbone overlay publishes two WireGuard ports, so at most %d nodes (got %d)", maxMeshNodes, len(f.Nodes))
	}
	for i := range f.Nodes {
		n := &f.Nodes[i]
		if _, err := f.backbone(n); err != nil {
			return fmt.Errorf("fleet: node %s: %w", n.Name, err)
		}
	}
	return nil
}

// backbone builds a node's exit_backbone block from the links and checks it with the backbone package's own rules.
func (f *Fleet) backbone(n *Node) (*backbone.Config, error) {
	broker, err := f.BrokerAddress()
	if err != nil {
		return nil, err
	}
	gw := f.Gateway()
	mine := f.peersOf(n)
	cfg := &backbone.Config{RouterID: RouterID(n), LocalAS: n.AS, RecoveryHoldDownMS: 3000}
	var exports []string
	for _, l := range mine {
		exports = append(exports, l.Subnet.String())
	}
	for pos, l := range mine {
		own, peerAddr, other := l.end(n)
		// the port the other side listens on for this node is that node's position of n among its peers
		theirPos := 0
		for p, ol := range f.peersOf(other) {
			if ol.has(n) {
				theirPos = p
			}
		}
		allowed := []string{netip.PrefixFrom(peerAddr, 32).String()}
		var imports []string
		for _, ol := range f.peersOf(other) {
			if !ol.has(n) {
				imports = append(imports, ol.Subnet.String())
			}
		}
		allowed = append(allowed, imports...)
		if other == gw && !covered(allowed, broker) {
			allowed = append(allowed, netip.PrefixFrom(broker, 32).String())
		}
		cfg.Peers = append(cfg.Peers, backbone.Peer{
			ID:                         other.Name,
			Interface:                  "gb-" + other.Name,
			Address:                    netip.PrefixFrom(own, 30).String(),
			PeerAddress:                peerAddr.String(),
			ListenPort:                 uint16(firstWGPort + pos),
			PrivateKeyFile:             WGKeyFile,
			PublicKey:                  other.WGPublicKey,
			Endpoint:                   fmt.Sprintf("%s:%d", other.PublicIP, firstWGPort+theirPos),
			AllowedIPs:                 allowed,
			PersistentKeepaliveSeconds: 25,
			RemoteAS:                   other.AS,
			ImportPrefixes:             nonNil(imports),
			ExportPrefixes:             exports,
		})
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// covered reports whether addr already falls inside one of the prefixes.
func covered(prefixes []string, addr netip.Addr) bool {
	for _, p := range prefixes {
		if pf, err := netip.ParsePrefix(p); err == nil && pf.Contains(addr) {
			return true
		}
	}
	return false
}

// Backbone is the exit_backbone block the fleet generates for a node.
func (f *Fleet) Backbone(n *Node) (*backbone.Config, error) { return f.backbone(n) }
