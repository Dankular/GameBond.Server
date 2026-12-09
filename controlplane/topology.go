// Package controlplane is the topology controller the exit gateway docs call for: it holds the desired
// segment topology (which exit is the L2/NAT primary, who attaches to it) and renders a validated server
// config for every exit from it. Rendering is pure and side-effect free; applying the result to hosts is a
// separate step so a plan can always be inspected and validated before anything is pushed.
package controlplane

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"

	"github.com/Dankular/GameBond.Server/edge"
)

// Exit is one exit node and the part of its configuration the controller does not own.
type Exit struct {
	// ID is the provisioning exit_id, for example "ionos-exit".
	ID string `json:"id"`
	// BackboneAddress is this exit's private WireGuard address; the primary's segment broker listens on it.
	BackboneAddress string `json:"backbone_address"`
	// Base is the exit's current server config. Everything outside the l2 attachment and provisioning role
	// (transport tuning, queues, backbone peers, keys) is carried over unchanged.
	Base json.RawMessage `json:"base"`
}

// Topology is the desired state.
type Topology struct {
	TopologyID string `json:"topology_id"`
	SegmentID  string `json:"segment_id"`
	// Mode is ModeSharedPrimary (default) or ModeIndependent. In independent mode there is no segment fabric: every
	// exit is its own primary gateway (same gateway address and MAC, own NAT), the client owns the LAN, and any exit
	// can carry traffic without another one in the path. Primary then only names the preferred exit for display.
	Mode string `json:"mode,omitempty"`
	// Primary is the exit that owns the L2 bridge, DHCP authority, segment broker and NAT.
	Primary string `json:"primary"`
	// Bridge is the l2.bridge block served by the primary (address, DHCP range, reservations, DNS).
	Bridge json.RawMessage `json:"bridge"`
	// SegmentPort is the broker's TCP port on the primary's backbone address.
	SegmentPort int `json:"segment_port"`
	// MembersFile is the broker's member list path on the primary; TokenFile is a member's own token path.
	MembersFile string `json:"members_file"`
	TokenFile   string `json:"token_file"`
	// Shared holds top-level server settings every exit must run identically (transport tuning such as rates,
	// reorder timeout, flow pinning). Failover state only restores on a standby whose options hash matches, so
	// divergent tuning silently disables replication; the controller enforces one value for all exits.
	Shared map[string]any `json:"shared,omitempty"`
	// Revision must increase on every change; it becomes the provisioning revision clients order updates by.
	Revision int64  `json:"revision"`
	Exits    []Exit `json:"exits"`
}

const (
	ModeSharedPrimary = "shared-primary"
	ModeIndependent   = "independent"
)

func (t Topology) independent() bool { return t.Mode == ModeIndependent }

// Plan is the rendered result: one config per exit.
type Plan struct {
	Primary  string
	Revision int64
	// Configs maps exit ID to its full server.json.
	Configs map[string][]byte
	// Changes lists, per exit, the settings the plan alters relative to the exit's base config.
	Changes map[string][]string
}

// Render produces a validated config for every exit with the topology's primary in the primary role.
func Render(t Topology) (*Plan, error) {
	if err := t.check(); err != nil {
		return nil, err
	}
	primary := t.exit(t.Primary)
	plan := &Plan{Primary: t.Primary, Revision: t.Revision, Configs: map[string][]byte{}, Changes: map[string][]string{}}
	for _, exit := range t.Exits {
		var config map[string]any
		if err := json.Unmarshal(exit.Base, &config); err != nil {
			return nil, fmt.Errorf("exit %s: base config: %w", exit.ID, err)
		}
		changes := t.apply(config, exit, primary)
		data, err := json.MarshalIndent(config, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("exit %s: encode: %w", exit.ID, err)
		}
		if _, _, _, _, err := edge.DecodeConfig(data); err != nil {
			return nil, fmt.Errorf("exit %s: rendered config is invalid: %w", exit.ID, err)
		}
		plan.Configs[exit.ID], plan.Changes[exit.ID] = data, changes
	}
	return plan, nil
}

func (t Topology) exit(id string) *Exit {
	for i := range t.Exits {
		if t.Exits[i].ID == id {
			return &t.Exits[i]
		}
	}
	return nil
}

func (t Topology) check() error {
	if t.TopologyID == "" || t.SegmentID == "" {
		return errors.New("topology_id and segment_id are required")
	}
	if t.Revision <= 0 {
		return errors.New("revision must be positive and increase on every change")
	}
	if len(t.Exits) < 1 {
		return errors.New("at least one exit is required")
	}
	if t.Mode != "" && t.Mode != ModeSharedPrimary && t.Mode != ModeIndependent {
		return fmt.Errorf("mode %q is not %s or %s", t.Mode, ModeSharedPrimary, ModeIndependent)
	}
	if !t.independent() {
		if t.SegmentPort < 1 || t.SegmentPort > 65535 {
			return errors.New("segment_port must be a TCP port")
		}
		if t.MembersFile == "" || t.TokenFile == "" {
			return errors.New("members_file and token_file are required")
		}
	}
	if len(t.Bridge) == 0 || !json.Valid(t.Bridge) {
		return errors.New("bridge must be the l2.bridge JSON object")
	}
	seen := map[string]bool{}
	for _, exit := range t.Exits {
		if exit.ID == "" || seen[exit.ID] {
			return fmt.Errorf("exit IDs must be unique and non-empty (%q)", exit.ID)
		}
		seen[exit.ID] = true
		if _, err := netip.ParseAddr(exit.BackboneAddress); err != nil && !t.independent() {
			return fmt.Errorf("exit %s: backbone_address: %w", exit.ID, err)
		}
	}
	if t.exit(t.Primary) == nil {
		return fmt.Errorf("primary %q is not one of the exits", t.Primary)
	}
	return nil
}

// apply rewrites one exit's l2 attachment and provisioning role in place and returns what changed.
func (t Topology) apply(config map[string]any, exit Exit, primary *Exit) []string {
	var changes []string
	l2, _ := config["l2"].(map[string]any)
	if l2 == nil {
		l2 = map[string]any{"enabled": true}
		config["l2"] = l2
	}
	set := func(m map[string]any, key string, value any) {
		if old, ok := m[key]; !ok || !sameJSON(old, value) {
			changes = append(changes, "set "+key)
		}
		m[key] = value
	}
	drop := func(m map[string]any, key string) {
		if _, ok := m[key]; ok {
			changes = append(changes, "remove "+key)
			delete(m, key)
		}
	}
	keys := make([]string, 0, len(t.Shared))
	for key := range t.Shared {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		set(config, key, t.Shared[key])
	}
	set(l2, "enabled", true)
	set(l2, "segment_id", t.SegmentID)
	provisioning, _ := config["provisioning"].(map[string]any)
	if provisioning == nil {
		provisioning = map[string]any{}
		config["provisioning"] = provisioning
	}
	if t.independent() {
		var bridge any
		_ = json.Unmarshal(t.Bridge, &bridge)
		set(l2, "bridge", bridge)
		for _, key := range []string{"segment_listen_address", "segment_members_file", "segment_remote_address", "segment_token_file", "segment_socket_path"} {
			drop(l2, key)
		}
		set(provisioning, "mode", "primary")
		set(provisioning, "dhcp_authority_id", exit.ID)
	} else if exit.ID == primary.ID {
		var bridge any
		_ = json.Unmarshal(t.Bridge, &bridge)
		set(l2, "bridge", bridge)
		set(l2, "segment_listen_address", netip.AddrPortFrom(netip.MustParseAddr(exit.BackboneAddress), uint16(t.SegmentPort)).String())
		set(l2, "segment_members_file", t.MembersFile)
		drop(l2, "segment_remote_address")
		drop(l2, "segment_token_file")
		drop(l2, "segment_socket_path")
		set(provisioning, "mode", "primary")
	} else {
		drop(l2, "bridge")
		drop(l2, "segment_listen_address")
		drop(l2, "segment_members_file")
		drop(l2, "segment_socket_path")
		set(l2, "segment_remote_address", netip.AddrPortFrom(netip.MustParseAddr(primary.BackboneAddress), uint16(t.SegmentPort)).String())
		set(l2, "segment_token_file", t.TokenFile)
		set(provisioning, "mode", "passthrough")
	}
	set(provisioning, "topology_id", t.TopologyID)
	set(provisioning, "segment_id", t.SegmentID)
	set(provisioning, "exit_id", exit.ID)
	if !t.independent() {
		set(provisioning, "dhcp_authority_id", primary.ID)
	}
	set(provisioning, "revision", t.Revision)
	sort.Strings(changes)
	return changes
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// SegmentEndpoint returns the address a passthrough exit attaches to, for display.
func (t Topology) SegmentEndpoint() string {
	p := t.exit(t.Primary)
	if p == nil || t.independent() {
		return ""
	}
	return net_join(p.BackboneAddress, t.SegmentPort)
}

func net_join(host string, port int) string { return host + ":" + strconv.Itoa(port) }
