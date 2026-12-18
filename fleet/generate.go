package fleet

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
)

var sessionPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Identity is the per-node part of an exit config that is not fleet state: the session the node authenticates
// with. Key material and the segment token live in files on the node.
type Identity struct {
	Session string
}

// RenderExit renders the complete config for one exit. It is the only way an exit config is produced.
func (f *Fleet) RenderExit(name string, id Identity) ([]byte, error) {
	n, ok := f.Node(name)
	if !ok {
		return nil, fmt.Errorf("fleet: no node %q", name)
	}
	if !sessionPattern.MatchString(id.Session) {
		return nil, fmt.Errorf("fleet: node %s session must be 32 lowercase hex characters", name)
	}
	cfg := map[string]any{}
	for k, v := range f.Exit {
		var decoded any
		if err := json.Unmarshal(v, &decoded); err != nil {
			return nil, fmt.Errorf("fleet: exit.%s: %w", k, err)
		}
		cfg[k] = decoded
	}
	cfg["session"] = id.Session
	cfg["bind"] = []any{[]any{"0.0.0.0", ClientPort}}

	bb, err := f.backbone(n)
	if err != nil {
		return nil, err
	}
	cfg["exit_backbone"] = bb

	broker, err := f.BrokerAddress()
	if err != nil {
		return nil, err
	}
	brokerEndpoint := netip.AddrPortFrom(broker, BrokerPort).String()
	gw := f.Gateway()
	t := f.Topology
	l2 := map[string]any{"enabled": true, "segment_id": t.SegmentID}
	mode := "passthrough"
	independent := t.IndependentGateways
	if n.Role == RoleGateway || independent {
		mode = "primary"
		bridge := map[string]any{
			"address":    t.GatewayAddress,
			"dhcp_start": t.DHCPStart,
			"dhcp_end":   t.DHCPEnd,
			"dns":        t.DNS,
			"hosts":      bridgeHosts(t.Hosts),
		}
		if t.ClientAuthoritative {
			bridge["client_authoritative"] = true
		}
		l2["bridge"] = bridge
		if !independent {
			l2["segment_listen_address"] = brokerEndpoint
			l2["segment_members_file"] = MembersFile
		}
	} else {
		l2["segment_remote_address"] = brokerEndpoint
		l2["segment_token_file"] = TokenFile
	}
	cfg["l2"] = l2

	gwPrefix, _ := netip.ParsePrefix(t.GatewayAddress)
	authorityID := gw.ExitID
	if independent {
		authorityID = n.ExitID // every exit is its own authority; the client owns DHCP
	}
	prov := map[string]any{
		"client_hosts":      clientHosts(t.Hosts, t.ClientAuthoritative),
		"dhcp_authority_id": authorityID,
		"exit_id":           n.ExitID,
		"gateway_address":   gwPrefix.Addr().String(),
		"link":              map[string]any{"client_address": t.ClientAddress, "exit_address": gwPrefix.Addr().String(), "mtu": t.MTU},
		"mode":              mode,
		"revision":          f.Revision,
		"segment_id":        t.SegmentID,
		"topology_id":       t.ID,
	}
	cfg["provisioning"] = prov

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func bridgeHosts(hosts []Host) []any {
	out := make([]any, 0, len(hosts))
	for _, h := range hosts {
		e := map[string]any{"ip": h.IP, "mac": h.MAC, "name": h.Name}
		if h.ClientDHCP {
			e["client_dhcp"] = true
		}
		out = append(out, e)
	}
	return out
}

func clientHosts(hosts []Host, all bool) []any {
	out := []any{}
	for _, h := range hosts {
		if h.ClientDHCP || all {
			out = append(out, map[string]any{"ip": h.IP, "mac": h.MAC, "name": h.Name})
		}
	}
	return out
}

// ClientOwned returns the client settings the fleet owns: the exit order and everything shared with exits. A client
// applies exactly these keys over its machine-local config; any of them differing locally is drift.
func (f *Fleet) ClientOwned() (map[string]any, error) {
	nodes := make([]*Node, len(f.Nodes))
	for i := range f.Nodes {
		nodes[i] = &f.Nodes[i]
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Preference < nodes[j].Preference })
	endpoint := func(n *Node) []any { return []any{n.PublicIP, ClientPort} }
	out := map[string]any{}
	for k, v := range f.Client {
		var decoded any
		if err := json.Unmarshal(v, &decoded); err != nil {
			return nil, fmt.Errorf("fleet: client.%s: %w", k, err)
		}
		out[k] = decoded
	}
	first := nodes[0]
	out["peer"] = endpoint(first)
	out["peer_capacity_mbps"] = first.CapacityMbps
	out["peer_hop_count"] = first.HopCount
	backups, caps, hops := []any{}, []any{}, []any{}
	var last []any
	for _, n := range nodes[1:] {
		backups = append(backups, endpoint(n))
		caps = append(caps, n.CapacityMbps)
		hops = append(hops, n.HopCount)
		if n.LastResort {
			last = append(last, n.PublicIP)
		}
	}
	out["peer_backups"] = backups
	out["peer_backup_capacity_mbps"] = caps
	out["peer_backup_hop_counts"] = hops
	if last == nil {
		last = []any{}
	}
	out["exit_last_resort"] = last
	return out, nil
}
