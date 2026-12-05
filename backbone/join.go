package backbone

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Member is one node already in the mesh.
type Member struct {
	Name     string
	PublicIP netip.Addr
	Config   Config
}

// JoinPlan is the result of PlanJoin: the new node's config, the changed configs of the nodes it peers with, and
// the new node's private keys (the only secrets generated). Nothing is applied by planning.
type JoinPlan struct {
	New     Config
	Updated map[string]Config
	// Keys maps a private key file name (as in Peer.PrivateKeyFile, under /run/secrets/gamebond-backbone) to the
	// base64 private key to place on the NEW node only.
	Keys  map[string]string
	Links []JoinLink
}

// JoinLink describes one new point-to-point link.
type JoinLink struct {
	Peer          string
	Network       netip.Prefix
	PeerAddr      netip.Addr
	NewAddr       netip.Addr
	NewListenPort uint16
}

// PlanJoin adds a node to the mesh, peering it with peerNames. It allocates the lowest free /30 per link in
// 10.79.0.0/24, a router ID and AS number, and WireGuard keys for the new node, and has each existing peer share
// the interface (port and key) it already uses for its first peer, so no new published port or firewall rule is
// needed. Every resulting config must pass Validate.
func PlanJoin(existing []Member, newName string, newIP netip.Addr, peerNames []string) (JoinPlan, error) {
	if !newIP.Is4() || newName == "" || len(peerNames) == 0 || len(peerNames) > 3 {
		return JoinPlan{}, errors.New("a new node needs a name, an IPv4 address and 1..3 peers")
	}
	byName := map[string]Member{}
	for _, m := range existing {
		if m.Name == newName {
			return JoinPlan{}, fmt.Errorf("%s is already in the mesh", newName)
		}
		byName[m.Name] = m
	}
	used := map[netip.Prefix]bool{}
	usedRouter := map[string]bool{}
	usedAS := map[uint32]bool{}
	maxRouter, maxAS := 0, uint32(0)
	for _, m := range existing {
		usedRouter[m.Config.RouterID] = true
		usedAS[m.Config.LocalAS] = true
		if m.Config.LocalAS > maxAS {
			maxAS = m.Config.LocalAS
		}
		if a, err := netip.ParseAddr(m.Config.RouterID); err == nil && a.Is4() && a.As4()[0] == 10 && a.As4()[1] == 79 && a.As4()[2] == 255 && int(a.As4()[3]) > maxRouter {
			maxRouter = int(a.As4()[3])
		}
		for _, p := range m.Config.Peers {
			if pf, err := netip.ParsePrefix(p.Address); err == nil {
				n, _ := pf.Addr().Prefix(30)
				used[n] = true
			}
		}
	}
	routerID := fmt.Sprintf("10.79.255.%d", maxRouter+1)
	if maxRouter == 0 || maxRouter >= 254 || usedRouter[routerID] {
		return JoinPlan{}, errors.New("cannot allocate a router ID in 10.79.255.0/24")
	}
	as := maxAS + 100
	for usedAS[as] {
		as++
	}

	// link networks
	links := make([]JoinLink, 0, len(peerNames))
	next := netip.MustParseAddr("10.79.0.0")
	for _, pn := range peerNames {
		peer, ok := byName[pn]
		if !ok {
			return JoinPlan{}, fmt.Errorf("unknown peer %q", pn)
		}
		if len(peer.Config.Peers) >= 3 {
			return JoinPlan{}, fmt.Errorf("%s already has 3 backbone peers, the maximum", pn)
		}
		var net netip.Prefix
		for {
			if next.As4()[2] != 0 {
				return JoinPlan{}, errors.New("no free /30 left in 10.79.0.0/24")
			}
			n, _ := next.Prefix(30)
			next = netip.AddrFrom4([4]byte{10, 79, 0, next.As4()[3] + 4})
			if !used[n] {
				net = n
				break
			}
		}
		used[net] = true
		b := net.Addr().As4()
		links = append(links, JoinLink{Peer: pn, Network: net,
			PeerAddr: netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3] + 1}), NewAddr: netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3] + 2}),
			NewListenPort: uint16(51820 + len(links))})
	}

	plan := JoinPlan{Updated: map[string]Config{}, Keys: map[string]string{}, Links: links}
	newCfg := Config{RouterID: routerID, LocalAS: as, RecoveryHoldDownMS: 3000}
	newPub := map[string]string{}
	for _, l := range links {
		priv, pub, err := genKey()
		if err != nil {
			return JoinPlan{}, err
		}
		file := "gb-" + shortName(l.Peer) + ".key"
		plan.Keys[file] = priv
		newPub[l.Peer] = pub
	}
	for _, l := range links {
		peer := byName[l.Peer]
		shared := peer.Config.Peers[0] // the interface (port + key) the peer already runs
		pub, err := interfacePublicKey(existing, peer, shared)
		if err != nil {
			return JoinPlan{}, err
		}
		var peerOtherNets, newOtherNets []string
		for _, p := range peer.Config.Peers {
			if pf, err := netip.ParsePrefix(p.Address); err == nil {
				n, _ := pf.Addr().Prefix(30)
				peerOtherNets = append(peerOtherNets, n.String())
			}
		}
		for _, o := range links {
			if o.Peer != l.Peer {
				newOtherNets = append(newOtherNets, o.Network.String())
			}
		}
		sort.Strings(peerOtherNets)
		// new node -> existing peer
		newCfg.Peers = append(newCfg.Peers, Peer{
			ID: l.Peer, Interface: "gb-" + shortName(l.Peer), Address: netip.PrefixFrom(l.NewAddr, 30).String(), PeerAddress: l.PeerAddr.String(),
			ListenPort: l.NewListenPort, PrivateKeyFile: "/run/secrets/gamebond-backbone/gb-" + shortName(l.Peer) + ".key",
			PublicKey: pub, Endpoint: fmt.Sprintf("%s:%d", peer.PublicIP, shared.ListenPort),
			AllowedIPs: append([]string{l.PeerAddr.String() + "/32"}, peerOtherNets...), PersistentKeepaliveSeconds: 25,
			RemoteAS: peer.Config.LocalAS, ImportPrefixes: peerOtherNets, ExportPrefixes: append([]string{l.Network.String()}, newOtherNets...),
		})
		// existing peer -> new node, on the interface it already has
		upd := peer.Config
		upd.Peers = append(append([]Peer(nil), peer.Config.Peers...), Peer{
			ID: newName, Interface: shared.Interface, Address: netip.PrefixFrom(l.PeerAddr, 30).String(), PeerAddress: l.NewAddr.String(),
			ListenPort: shared.ListenPort, PrivateKeyFile: shared.PrivateKeyFile, PublicKey: newPub[l.Peer],
			Endpoint: fmt.Sprintf("%s:%d", newIP, l.NewListenPort), AllowedIPs: append([]string{l.NewAddr.String() + "/32"}, newOtherNets...),
			PersistentKeepaliveSeconds: 25, RemoteAS: as, ImportPrefixes: newOtherNets, ExportPrefixes: append([]string{l.Network.String()}, peerOtherNets...),
		})
		plan.Updated[l.Peer] = upd
	}
	plan.New = newCfg
	if err := newCfg.Validate(); err != nil {
		return JoinPlan{}, fmt.Errorf("new node config: %w", err)
	}
	for name, c := range plan.Updated {
		if err := c.Validate(); err != nil {
			return JoinPlan{}, fmt.Errorf("%s config: %w", name, err)
		}
	}
	return plan, nil
}

func shortName(n string) string {
	n = strings.ToLower(n)
	if len(n) > 8 {
		n = n[:8]
	}
	return n
}

// interfacePublicKey finds the public key of the interface `shared` on `peer`, as advertised by the other members
// that peer with it.
func interfacePublicKey(all []Member, peer Member, shared Peer) (string, error) {
	for _, m := range all {
		if m.Name == peer.Name {
			continue
		}
		for _, p := range m.Config.Peers {
			if p.ID == peer.Name && p.Endpoint == fmt.Sprintf("%s:%d", peer.PublicIP, shared.ListenPort) {
				return p.PublicKey, nil
			}
		}
	}
	return "", fmt.Errorf("cannot determine %s's public key for interface %s: no other member lists it", peer.Name, shared.Interface)
}

func genKey() (priv, pub string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
