// Package fleet is the single definition of the whole GameBond topology: the exits, the L2 gateway, the backbone
// mesh between them and every setting shared by exits and clients. Every exit config and every fleet-owned
// client setting is generated from one Fleet value; nothing is edited per node by hand. Validate rejects a
// fleet that could produce drift (asymmetric mesh, duplicate identities, two gateways, a shared key smuggled
// into a node) and Check reports where a live config differs from what the fleet would generate.
package fleet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sort"
)

const (
	// Version is the only fleet schema version this package reads.
	Version = 1

	RoleGateway     = "gateway"     // holds the L2 gateway role (bridge, DHCP authority, segment broker)
	RolePassthrough = "passthrough" // attaches to the gateway's segment broker

	// Fixed conventions: nothing below is configurable per node.
	SecretsDir   = "/run/secrets/gamebond-backbone"
	WGKeyFile    = SecretsDir + "/wg.key"
	TokenFile    = SecretsDir + "/segment-attachment.token"
	MembersFile  = SecretsDir + "/segment-members.json"
	BrokerPort   = 49872
	ClientPort   = 4433
	firstWGPort  = 51820
	meshNetwork  = "10.79.0.0/16"
	routerPrefix = "10.79.255."
)

// Fleet is the whole topology. The JSON file holds no secrets: private keys, session identities and the segment
// token are per-node identity supplied at deploy time.
type Fleet struct {
	Version  int      `json:"version"`
	Revision int64    `json:"revision"` // provisioning revision stamped on every node; bump on any change
	Topology Topology `json:"topology"`
	// Exit holds every setting shared by all exits, verbatim, in the exit config's own key names. It may not
	// contain identity or role keys (those come from the node list).
	Exit map[string]json.RawMessage `json:"exit"`
	// Client holds the client settings the fleet owns (none today). Machine-local client
	// settings (adapters, dish, LAN proxies) are not fleet state.
	Client map[string]json.RawMessage `json:"client"`
	Nodes  []Node                     `json:"nodes"`
	// ControlPlane is the management host (recovery watchdog, runner). It is not an exit and never joins the mesh.
	ControlPlane ControlPlane `json:"control_plane"`
}

// ControlPlane is where deploy tooling takes the recovery-watchdog lock.
type ControlPlane struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	HostKey string `json:"host_key"`
}

// Topology is the L2 segment every exit serves.
type Topology struct {
	ID             string   `json:"id"`
	SegmentID      string   `json:"segment_id"`
	GatewayAddress string   `json:"gateway_address"` // CIDR, for example 10.78.0.1/24
	ClientAddress  string   `json:"client_address"`  // CIDR, for example 10.78.0.2/24
	MTU            int      `json:"mtu"`
	DHCPStart      string   `json:"dhcp_start"`
	DHCPEnd        string   `json:"dhcp_end"`
	DNS            []string `json:"dns,omitempty"`
	Hosts          []Host   `json:"hosts"`
	// ClientAuthoritative makes the client own DHCP for the whole segment: the gateway exit answers no DHCP
	// for any MAC and only advertises the hosts as reservations.
	ClientAuthoritative bool `json:"client_authoritative,omitempty"`
	// IndependentGateways makes every exit its own primary gateway: no node hosts the segment broker, none attaches
	// to another, and a restart of one exit cannot take the LAN down with it. It needs ClientAuthoritative, because
	// with several gateways the client has to own DHCP and the gateway address (route_lan).
	IndependentGateways bool `json:"independent_gateways,omitempty"`
}

// Host is a LAN device with a reserved address. ClientDHCP hosts are answered by the client, not the exit.
type Host struct {
	Name       string `json:"name"`
	MAC        string `json:"mac"`
	IP         string `json:"ip"`
	ClientDHCP bool   `json:"client_dhcp,omitempty"`
}

// Node is one exit. Everything about a node that is not in this struct is identical across the fleet.
type Node struct {
	Name     string `json:"name"`
	ExitID   string `json:"exit_id"`
	PublicIP string `json:"public_ip"`
	Role     string `json:"role"`
	// Index orders the mesh (link addressing, router ID); never reuse or renumber one.
	Index int    `json:"index"`
	AS    uint32 `json:"as"`
	// WGPublicKey is the node's backbone key, shared by all its links (the private half is node identity).
	WGPublicKey string `json:"wg_public_key"`
	// Preference is the client's exit order: 1 is the default exit, higher numbers are backups.
	Preference int `json:"preference"`
	// LastResort exits are used only when no other exit is available.
	LastResort   bool    `json:"last_resort,omitempty"`
	CapacityMbps float64 `json:"capacity_mbps"`
	HopCount     int     `json:"hop_count"`
	Deploy       Deploy  `json:"deploy"`
}

// Deploy is where and how a node is rolled out; deploy tooling reads it instead of keeping its own node table.
type Deploy struct {
	Host      string `json:"host"` // user@address
	HostKey   string `json:"host_key"`
	Project   string `json:"project"`
	WorkDir   string `json:"workdir"`
	Service   string `json:"service"`
	Container string `json:"container"`
	Config    string `json:"config"` // absolute path of the live config on the node
}

// Load reads and validates a fleet file.
func Load(path string) (*Fleet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse decodes a fleet strictly (unknown keys are errors) and validates it.
func Parse(raw []byte) (*Fleet, error) {
	var f Fleet
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("fleet: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

// Node returns the named node.
func (f *Fleet) Node(name string) (*Node, bool) {
	for i := range f.Nodes {
		if f.Nodes[i].Name == name {
			return &f.Nodes[i], true
		}
	}
	return nil, false
}

// Gateway returns the node that holds the gateway role.
func (f *Fleet) Gateway() *Node {
	for i := range f.Nodes {
		if f.Nodes[i].Role == RoleGateway {
			return &f.Nodes[i]
		}
	}
	return nil
}

// forbiddenShared are keys that identify or place a node, so they may never be shared.
var forbiddenShared = map[string]bool{
	"session": true, "bind": true, "exit_backbone": true, "l2": true, "provisioning": true,
	"admin": true, "security": true, "remote_access": true, "iperf": true, "lab_mode": true,
}

// clientOwned are the client keys generated from the node list; they may not appear in Client.
var clientOwned = map[string]bool{
	"peer": true, "peer_backups": true, "peer_capacity_mbps": true, "peer_backup_capacity_mbps": true,
	"peer_hop_count": true, "peer_backup_hop_counts": true, "exit_last_resort": true,
}

// Validate rejects any fleet that could not produce one consistent set of configs.
func (f *Fleet) Validate() error {
	if f.Version != Version {
		return fmt.Errorf("fleet: version %d is not supported (want %d)", f.Version, Version)
	}
	if f.Revision <= 0 {
		return fmt.Errorf("fleet: revision must be positive")
	}
	if err := f.Topology.validate(); err != nil {
		return err
	}
	for key := range f.Exit {
		if forbiddenShared[key] {
			return fmt.Errorf("fleet: exit.%s is node identity, not shared state", key)
		}
	}
	for key := range f.Client {
		if clientOwned[key] {
			return fmt.Errorf("fleet: client.%s is generated from the node list", key)
		}
	}
	if cp := f.ControlPlane; cp.Name == "" || cp.Host == "" || cp.HostKey == "" {
		return fmt.Errorf("fleet: control_plane needs name, host and host_key")
	}
	if len(f.Nodes) < 1 {
		return fmt.Errorf("fleet: need at least one node")
	}
	seen := map[string]string{}
	claim := func(kind, value, node string) error {
		key := kind + "=" + value
		if other, dup := seen[key]; dup {
			return fmt.Errorf("fleet: %s %q used by both %s and %s", kind, value, other, node)
		}
		seen[key] = node
		return nil
	}
	gateways, defaults := 0, 0
	prefs := map[int]string{}
	for _, n := range f.Nodes {
		if n.Name == "" || n.ExitID == "" {
			return fmt.Errorf("fleet: every node needs a name and an exit_id")
		}
		if ip, err := netip.ParseAddr(n.PublicIP); err != nil || !ip.Is4() {
			return fmt.Errorf("fleet: node %s public_ip %q is not an IPv4 address", n.Name, n.PublicIP)
		}
		if n.Role != RoleGateway && n.Role != RolePassthrough {
			return fmt.Errorf("fleet: node %s role %q must be %q or %q", n.Name, n.Role, RoleGateway, RolePassthrough)
		}
		if n.Role == RoleGateway {
			gateways++
		}
		if n.Index < 1 || n.Index > 250 || n.AS == 0 {
			return fmt.Errorf("fleet: node %s needs index 1..250 and an as", n.Name)
		}
		if k, err := base64.StdEncoding.DecodeString(n.WGPublicKey); err != nil || len(k) != 32 {
			return fmt.Errorf("fleet: node %s wg_public_key must be a base64 WireGuard key (run gbctl fleet keygen)", n.Name)
		}
		if n.Preference < 1 {
			return fmt.Errorf("fleet: node %s preference must be >= 1", n.Name)
		}
		if prev, dup := prefs[n.Preference]; dup {
			return fmt.Errorf("fleet: nodes %s and %s share preference %d", prev, n.Name, n.Preference)
		}
		prefs[n.Preference] = n.Name
		if n.Preference == 1 {
			defaults++
			if n.LastResort {
				return fmt.Errorf("fleet: the default exit %s cannot be last_resort", n.Name)
			}
		}
		if n.CapacityMbps <= 0 || n.HopCount <= 0 {
			return fmt.Errorf("fleet: node %s needs capacity_mbps and hop_count", n.Name)
		}
		d := n.Deploy
		if d.Host == "" || d.HostKey == "" || d.Project == "" || d.WorkDir == "" || d.Service == "" || d.Container == "" || d.Config == "" {
			return fmt.Errorf("fleet: node %s deploy target is incomplete (every field is required, including host_key)", n.Name)
		}
		for _, c := range [][2]string{{"name", n.Name}, {"exit_id", n.ExitID}, {"public_ip", n.PublicIP}, {"index", fmt.Sprint(n.Index)}, {"as", fmt.Sprint(n.AS)}, {"wg_public_key", n.WGPublicKey}} {
			if err := claim(c[0], c[1], n.Name); err != nil {
				return err
			}
		}
	}
	if f.Topology.IndependentGateways {
		if !f.Topology.ClientAuthoritative {
			return fmt.Errorf("fleet: topology.independent_gateways requires client_authoritative (the client owns DHCP when every exit is its own gateway)")
		}
		if gateways < 1 {
			return fmt.Errorf("fleet: independent_gateways needs at least one node with the gateway role to anchor the backbone")
		}
	} else if gateways != 1 {
		return fmt.Errorf("fleet: exactly one node must hold the gateway role (found %d)", gateways)
	}
	if defaults != 1 {
		return fmt.Errorf("fleet: exactly one node must have preference 1")
	}
	order := make([]int, 0, len(prefs))
	for p := range prefs {
		order = append(order, p)
	}
	sort.Ints(order)
	for i, p := range order {
		if p != i+1 {
			return fmt.Errorf("fleet: preferences must be 1..%d without gaps (got %v)", len(order), order)
		}
	}
	return f.validateMesh()
}

func (t Topology) validate() error {
	if t.ID == "" || t.SegmentID == "" {
		return fmt.Errorf("fleet: topology needs id and segment_id")
	}
	gw, err := netip.ParsePrefix(t.GatewayAddress)
	if err != nil || !gw.Addr().Is4() {
		return fmt.Errorf("fleet: topology.gateway_address %q must be an IPv4 CIDR", t.GatewayAddress)
	}
	cl, err := netip.ParsePrefix(t.ClientAddress)
	if err != nil || !cl.Addr().Is4() || cl.Masked() != gw.Masked() || cl.Addr() == gw.Addr() {
		return fmt.Errorf("fleet: topology.client_address %q must be a different address in %s", t.ClientAddress, gw.Masked())
	}
	if t.MTU < 576 || t.MTU > 1500 {
		return fmt.Errorf("fleet: topology.mtu must be 576..1500")
	}
	start, err1 := netip.ParseAddr(t.DHCPStart)
	end, err2 := netip.ParseAddr(t.DHCPEnd)
	if err1 != nil || err2 != nil || !gw.Contains(start) || !gw.Contains(end) || end.Less(start) {
		return fmt.Errorf("fleet: topology DHCP range must lie inside %s", gw.Masked())
	}
	macs, ips := map[string]string{}, map[string]string{}
	for _, h := range t.Hosts {
		ip, err := netip.ParseAddr(h.IP)
		if err != nil || !gw.Contains(ip) || ip == gw.Addr() || ip == cl.Addr() {
			return fmt.Errorf("fleet: host %s ip %q must be a free address in %s", h.Name, h.IP, gw.Masked())
		}
		// reserved hosts must sit outside the dynamic range
		if !ip.Less(start) && !end.Less(ip) {
			return fmt.Errorf("fleet: host %s ip %s lies inside the dynamic DHCP range", h.Name, h.IP)
		}
		if other, dup := macs[h.MAC]; dup {
			return fmt.Errorf("fleet: hosts %s and %s share mac %s", other, h.Name, h.MAC)
		}
		if other, dup := ips[h.IP]; dup {
			return fmt.Errorf("fleet: hosts %s and %s share ip %s", other, h.Name, h.IP)
		}
		macs[h.MAC], ips[h.IP] = h.Name, h.Name
	}
	return nil
}
