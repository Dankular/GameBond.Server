package fleet

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Dankular/GameBond.Server/edge"
)

const testSession = "0123456789abcdef0123456789abcdef"

func load(t *testing.T) *Fleet {
	t.Helper()
	f, err := Load("testdata/fleet.json")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// mutate loads the test fleet as raw JSON, lets fn change it and parses the result.
func mutate(t *testing.T, fn func(m map[string]any)) error {
	t.Helper()
	raw, err := os.ReadFile("testdata/fleet.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	out, _ := json.Marshal(m)
	_, err = Parse(out)
	return err
}

func nodes(m map[string]any) []any { return m["nodes"].([]any) }

func TestEveryGeneratedExitConfigPassesTheExitsOwnParser(t *testing.T) {
	f := load(t)
	for _, n := range f.Nodes {
		raw, err := f.RenderExit(n.Name, Identity{Session: testSession})
		if err != nil {
			t.Fatalf("%s: %v", n.Name, err)
		}
		if _, _, _, _, err := edge.DecodeConfig(raw); err != nil {
			t.Fatalf("%s: exit parser rejected the generated config: %v\n%s", n.Name, err, raw)
		}
		if strings.Contains(string(raw), "replicate_all") {
			t.Fatalf("%s: duplication is core behaviour, the config must not mention it", n.Name)
		}
	}
}

func TestSharedSettingsAreByteIdenticalOnEveryExit(t *testing.T) {
	f := load(t)
	var base map[string]any
	for _, n := range f.Nodes {
		raw, _ := f.RenderExit(n.Name, Identity{Session: testSession})
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		for _, k := range []string{"session", "bind", "exit_backbone", "l2", "provisioning"} {
			delete(m, k)
		}
		if base == nil {
			base = m
			continue
		}
		a, _ := json.Marshal(base)
		b, _ := json.Marshal(m)
		if string(a) != string(b) {
			t.Fatalf("%s differs from the other exits in shared settings:\n%s\n%s", n.Name, a, b)
		}
	}
}

func TestMeshIsSymmetricSoNoSideCanDisagree(t *testing.T) {
	f := load(t)
	type end struct{ addr, peerAddr, iface string }
	seen := map[string]end{}
	for i := range f.Nodes {
		n := &f.Nodes[i]
		bb, err := f.backbone(n)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range bb.Peers {
			seen[n.Name+">"+p.ID] = end{p.Address, p.PeerAddress, p.Interface}
		}
	}
	for key, a := range seen {
		parts := strings.Split(key, ">")
		b, ok := seen[parts[1]+">"+parts[0]]
		if !ok {
			t.Fatalf("%s has no matching reverse peer", key)
		}
		if !strings.HasPrefix(a.addr, b.peerAddr+"/") || !strings.HasPrefix(b.addr, a.peerAddr+"/") {
			t.Fatalf("%s: addresses do not mirror: %v vs %v", key, a, b)
		}
	}
	if len(seen) != 6 {
		t.Fatalf("3 nodes must produce 6 peer entries, got %d", len(seen))
	}
}

func TestOnlyTheGatewayRunsTheBroker(t *testing.T) {
	f := load(t)
	broker, err := f.BrokerAddress()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range f.Nodes {
		raw, _ := f.RenderExit(n.Name, Identity{Session: testSession})
		var m struct {
			L2 map[string]any `json:"l2"`
			P  map[string]any `json:"provisioning"`
		}
		_ = json.Unmarshal(raw, &m)
		_, listens := m.L2["segment_listen_address"]
		_, attaches := m.L2["segment_remote_address"]
		if n.Role == RoleGateway {
			if !listens || attaches || m.P["mode"] != "primary" {
				t.Fatalf("%s: gateway must run the broker (listens=%v attaches=%v mode=%v)", n.Name, listens, attaches, m.P["mode"])
			}
			continue
		}
		if listens || !attaches || m.P["mode"] != "passthrough" {
			t.Fatalf("%s: non-gateway must only attach (listens=%v attaches=%v)", n.Name, listens, attaches)
		}
		if got := m.L2["segment_remote_address"]; got != broker.String()+":49872" {
			t.Fatalf("%s attaches to %v, want the gateway's broker %s", n.Name, got, broker)
		}
		if m.P["dhcp_authority_id"] != "ionos-exit" {
			t.Fatalf("%s dhcp authority = %v", n.Name, m.P["dhcp_authority_id"])
		}
	}
}

func TestClientOwnedFollowsPreferenceAndKeepsLastResortLast(t *testing.T) {
	f := load(t)
	c, err := f.ClientOwned()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	got := string(b)
	for _, want := range []string{
		`"peer":["62.83.174.146",4433]`,
		`"peer_backups":[["138.199.201.16",4433],["194.164.124.139",4433]]`,
		`"exit_last_resort":["194.164.124.139"]`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("client keys missing %s:\n%s", want, got)
		}
	}
}

func TestDriftReportsExactlyWhatDiffers(t *testing.T) {
	f := load(t)
	raw, _ := f.RenderExit("apps", Identity{Session: testSession})
	if d, err := f.Drift("apps", raw); err != nil || len(d) != 0 {
		t.Fatalf("a freshly generated config must not drift: %v %v", d, err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["bonding_max_rate_mbps"] = 4.0
	delete(m, "delay_control")
	m["extra_hand_edit"] = true
	bad, _ := json.Marshal(m)
	d, err := f.Drift("apps", bad)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(d, "\n")
	for _, want := range []string{"bonding_max_rate_mbps", "delay_control", "extra_hand_edit"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("drift report missed %s:\n%s", want, joined)
		}
	}
	// a session change alone is identity, not drift
	m2 := map[string]any{}
	_ = json.Unmarshal(raw, &m2)
	m2["session"] = strings.Repeat("a", 32)
	other, _ := json.Marshal(m2)
	if d, _ := f.Drift("apps", other); len(d) != 0 {
		t.Fatalf("session must not count as drift: %v", d)
	}
}

func TestClientDriftOnlyLooksAtFleetOwnedKeys(t *testing.T) {
	f := load(t)
	owned, _ := f.ClientOwned()
	owned["dish"] = map[string]any{"machine": "local"} // local setting: ignored
	raw, _ := json.Marshal(owned)
	if d, _ := f.ClientDrift(raw); len(d) != 0 {
		t.Fatalf("unexpected client drift: %v", d)
	}
	owned["peer_hop_count"] = 99
	owned["peer"] = []any{"194.164.124.139", 4433}
	raw, _ = json.Marshal(owned)
	d, _ := f.ClientDrift(raw)
	if len(d) != 2 {
		t.Fatalf("want drift on peer and peer_hop_count, got %v", d)
	}
}

func TestValidatorRejectsEveryDriftRoute(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"identity key shared":     func(m map[string]any) { m["exit"].(map[string]any)["session"] = "x" },
		"mesh smuggled in shared": func(m map[string]any) { m["exit"].(map[string]any)["exit_backbone"] = map[string]any{} },
		"client key owned":        func(m map[string]any) { m["client"].(map[string]any)["peer"] = []any{"1.2.3.4", 4433} },
		"two gateways":            func(m map[string]any) { nodes(m)[1].(map[string]any)["role"] = "gateway" },
		"no gateway":              func(m map[string]any) { nodes(m)[0].(map[string]any)["role"] = "passthrough" },
		"duplicate as":            func(m map[string]any) { nodes(m)[1].(map[string]any)["as"] = nodes(m)[0].(map[string]any)["as"] },
		"duplicate index":         func(m map[string]any) { nodes(m)[1].(map[string]any)["index"] = 1 },
		"duplicate preference":    func(m map[string]any) { nodes(m)[0].(map[string]any)["preference"] = 1 },
		"preference gap":          func(m map[string]any) { nodes(m)[0].(map[string]any)["preference"] = 9 },
		"default is last resort":  func(m map[string]any) { nodes(m)[2].(map[string]any)["last_resort"] = true },
		"missing host key":        func(m map[string]any) { nodes(m)[2].(map[string]any)["deploy"].(map[string]any)["host_key"] = "" },
		"unknown key":             func(m map[string]any) { nodes(m)[2].(map[string]any)["bonding_mode"] = "x" },
		"host in dhcp range": func(m map[string]any) {
			m["topology"].(map[string]any)["hosts"].([]any)[0].(map[string]any)["ip"] = "10.78.0.150"
		},
		"duplicate mac": func(m map[string]any) {
			h := m["topology"].(map[string]any)["hosts"].([]any)
			h[1].(map[string]any)["mac"] = h[0].(map[string]any)["mac"]
		},
		"four nodes": func(m map[string]any) {
			n := nodes(m)
			extra := map[string]any{}
			b, _ := json.Marshal(n[2])
			_ = json.Unmarshal(b, &extra)
			extra["name"], extra["exit_id"], extra["public_ip"], extra["index"], extra["as"], extra["wg_public_key"], extra["preference"] = "x", "x-exit", "1.1.1.1", 4, 1, "k", 4
			m["nodes"] = append(n, extra)
		},
	}
	for name, fn := range cases {
		if err := mutate(t, fn); err == nil {
			t.Errorf("%s: validator accepted it", name)
		}
	}
	if err := mutate(t, func(map[string]any) {}); err != nil {
		t.Fatalf("the unmodified fleet must validate: %v", err)
	}
}

func TestFirewallAndMembersAreGeneratedFromTheFleet(t *testing.T) {
	f := load(t)
	n, _ := f.Node("apps")
	fw := string(f.FirewallScript(n))
	if strings.Contains(fw, "__") || !strings.Contains(fw, "for peer in 194.164.124.139 62.83.174.146; do") || !strings.Contains(fw, "'138.199.201.16'") {
		t.Fatalf("firewall not rendered from the fleet:\n%s", fw[:400])
	}
	tokens := map[string]string{}
	for _, node := range f.Nodes {
		tokens[node.Name] = strings.Repeat("ab", 32)
	}
	raw, err := f.Members(testSession, tokens)
	if err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	_ = json.Unmarshal(raw, &got)
	if len(got) != 3 || got[0]["identity"] != "exit-ionos-exit-session-"+testSession {
		t.Fatalf("members: %s", raw)
	}
	delete(tokens, "netcup")
	if _, err := f.Members(testSession, tokens); err == nil {
		t.Fatal("a member without a token must be refused")
	}
}
