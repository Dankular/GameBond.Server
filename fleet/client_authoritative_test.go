package fleet

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Dankular/GameBond.Server/edge"
)

// With the flag set, the gateway exit hands DHCP to the client for every MAC and the exit's own parser accepts it.
func TestClientAuthoritativeTopologyReachesTheGatewayConfig(t *testing.T) {
	f := load(t)
	f.Topology.ClientAuthoritative = true
	for _, n := range f.Nodes {
		raw, err := f.RenderExit(n.Name, Identity{Session: testSession})
		if err != nil {
			t.Fatalf("%s: %v", n.Name, err)
		}
		if _, _, _, _, err := edge.DecodeConfig(raw); err != nil {
			t.Fatalf("%s: exit parser rejected the config: %v\n%s", n.Name, err, raw)
		}
		has := strings.Contains(string(raw), `"client_authoritative": true`)
		if n.Role == RoleGateway && !has {
			t.Fatalf("gateway %s lost client_authoritative", n.Name)
		}
		if n.Role != RoleGateway && has {
			t.Fatalf("passthrough %s must not carry the bridge flag", n.Name)
		}
	}
}

// With independent gateways every exit renders as its own primary: no segment broker, no attachment, no member
// list. Restarting one exit then cannot detach another from the LAN.
func TestIndependentGatewaysLeaveNoExitDependingOnAnother(t *testing.T) {
	f := load(t)
	f.Topology.ClientAuthoritative = true
	f.Topology.IndependentGateways = true
	for _, n := range f.Nodes {
		raw, err := f.RenderExit(n.Name, Identity{Session: testSession})
		if err != nil {
			t.Fatalf("%s: %v", n.Name, err)
		}
		if _, _, _, _, err := edge.DecodeConfig(raw); err != nil {
			t.Fatalf("%s: exit parser rejected the config: %v\n%s", n.Name, err, raw)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		l2 := doc["l2"].(map[string]any)
		for _, k := range []string{"segment_listen_address", "segment_members_file", "segment_remote_address", "segment_token_file"} {
			if _, has := l2[k]; has {
				t.Fatalf("%s still has %s: it depends on a segment broker", n.Name, k)
			}
		}
		bridge, ok := l2["bridge"].(map[string]any)
		if !ok || bridge["client_authoritative"] != true {
			t.Fatalf("%s is not its own client-authoritative gateway: %v", n.Name, l2)
		}
		prov := doc["provisioning"].(map[string]any)
		if prov["mode"] != "primary" || prov["dhcp_authority_id"] != n.ExitID {
			t.Fatalf("%s provisioning = %v, want primary and itself as authority", n.Name, prov)
		}
	}
}

func TestIndependentGatewaysNeedTheClientToOwnDHCP(t *testing.T) {
	err := mutate(t, func(m map[string]any) {
		top := m["topology"].(map[string]any)
		top["independent_gateways"] = true
	})
	if err == nil {
		t.Fatal("independent_gateways without client_authoritative was accepted")
	}
}
