package fleet

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
)

//go:embed firewall.sh.tmpl
var firewallTemplate string

//go:embed firewall.service
var firewallUnit []byte

// Paths of the host-level files every exit carries, and the systemd unit that applies the firewall.
const (
	FirewallScriptPath = "/usr/local/sbin/gamebond-backbone-firewall"
	FirewallUnitPath   = "/etc/systemd/system/gamebond-backbone-firewall.service"
	FirewallUnitName   = "gamebond-backbone-firewall.service"
	// MobilityGroup is the segment mobility group of every exit.
	MobilityGroup = "home-exit-mesh"
)

// FirewallScript renders the backbone firewall for a node: only the other exits may reach its WireGuard ports.
func (f *Fleet) FirewallScript(n *Node) []byte {
	var peers []string
	for _, o := range f.sortedNodes() {
		if o != n {
			peers = append(peers, o.PublicIP)
		}
	}
	s := strings.ReplaceAll(firewallTemplate, "__PEER_IPS__", strings.Join(peers, " "))
	s = strings.ReplaceAll(s, "__LOCAL_PUBLIC_IP__", n.PublicIP)
	return []byte(strings.ReplaceAll(s, "\r\n", "\n"))
}

// FirewallUnit is the systemd unit that runs the firewall script.
func FirewallUnit() []byte { return append([]byte(nil), firewallUnit...) }

// MemberIdentity is the identity a node's attachment token is bound to on the segment broker.
func MemberIdentity(n *Node, session string) string {
	return fmt.Sprintf("exit-%s-session-%s", n.ExitID, session)
}

type member struct {
	Identity      string         `json:"identity"`
	MobilityGroup string         `json:"mobility_group"`
	TokenHex      string         `json:"token_hex"`
	VLAN          map[string]any `json:"vlan"`
}

// Members renders the gateway's segment-members file: one entry per node, in node order. tokens holds each node's
// attachment token (a secret supplied at apply time; never stored in the fleet file).
func (f *Fleet) Members(session string, tokens map[string]string) ([]byte, error) {
	out := make([]member, 0, len(f.Nodes))
	for i := range f.Nodes {
		n := &f.Nodes[i]
		t := tokens[n.Name]
		if len(t) != 64 {
			return nil, fmt.Errorf("fleet: node %s needs a 64-hex segment token", n.Name)
		}
		out = append(out, member{MemberIdentity(n, session), MobilityGroup, t, map[string]any{}})
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	return append(raw, '\n'), err
}
