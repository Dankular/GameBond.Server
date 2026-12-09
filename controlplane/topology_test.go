package controlplane

import (
	"encoding/json"
	"os"
	"testing"
)

func fixture(t *testing.T, primary string) Topology {
	t.Helper()
	read := func(n string) json.RawMessage {
		data, err := os.ReadFile("testdata/" + n + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var ionos map[string]any
	if err := json.Unmarshal(read("ionos"), &ionos); err != nil {
		t.Fatal(err)
	}
	bridge, _ := json.Marshal(ionos["l2"].(map[string]any)["bridge"])
	return Topology{
		TopologyID: "home", SegmentID: "home-lan", Primary: primary, Bridge: bridge, SegmentPort: 49872,
		MembersFile: "/run/secrets/gamebond-backbone/segment-members.json",
		TokenFile:   "/run/secrets/gamebond-backbone/segment-token",
		Revision:    1794976500000,
		Exits: []Exit{
			{ID: "ionos-exit", BackboneAddress: "10.79.0.1", Base: read("ionos")},
			{ID: "apps-exit", BackboneAddress: "10.79.0.2", Base: read("apps")},
		},
	}
}

func decode(t *testing.T, data []byte) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRenderPromotesAppsAndDemotesIonos(t *testing.T) {
	plan, err := Render(fixture(t, "apps-exit"))
	if err != nil {
		t.Fatal(err)
	}
	apps, ionos := decode(t, plan.Configs["apps-exit"]), decode(t, plan.Configs["ionos-exit"])
	al2, il2 := apps["l2"].(map[string]any), ionos["l2"].(map[string]any)
	if al2["bridge"] == nil || al2["segment_listen_address"] != "10.79.0.2:49872" || al2["segment_remote_address"] != nil {
		t.Fatalf("apps is not a primary: %v", al2)
	}
	if il2["bridge"] != nil || il2["segment_remote_address"] != "10.79.0.2:49872" || il2["segment_token_file"] == nil {
		t.Fatalf("ionos is not a passthrough: %v", il2)
	}
	if apps["provisioning"].(map[string]any)["mode"] != "primary" || ionos["provisioning"].(map[string]any)["dhcp_authority_id"] != "apps-exit" {
		t.Fatal("provisioning roles wrong")
	}
	if apps["bonding_max_rate_mbps"] != float64(300) {
		t.Fatal("transport tuning must be carried over")
	}
}

func TestRenderIsIdempotentForCurrentPrimary(t *testing.T) {
	plan, err := Render(fixture(t, "ionos-exit"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := Render(func() Topology {
		x := fixture(t, "ionos-exit")
		for i := range x.Exits {
			x.Exits[i].Base = plan.Configs[x.Exits[i].ID]
		}
		return x
	}())
	if err != nil {
		t.Fatal(err)
	}
	for id, c := range plan.Configs {
		if string(c) != string(again.Configs[id]) || len(again.Changes[id]) != 0 {
			t.Fatalf("%s not idempotent: %v", id, again.Changes[id])
		}
	}
}

func TestRenderRejectsBadTopology(t *testing.T) {
	x := fixture(t, "nobody")
	if _, err := Render(x); err == nil {
		t.Fatal("unknown primary accepted")
	}
	x = fixture(t, "apps-exit")
	x.Revision = 0
	if _, err := Render(x); err == nil {
		t.Fatal("zero revision accepted")
	}
}

func TestSharedSettingsAreEnforcedOnEveryExit(t *testing.T) {
	x := fixture(t, "apps-exit")
	x.Shared = map[string]any{"bonding_max_rate_mbps": 300, "reorder_timeout_ms": 15, "flow_pinning": true}
	plan, err := Render(x)
	if err != nil {
		t.Fatal(err)
	}
	for id, c := range plan.Configs {
		m := decode(t, c)
		if m["bonding_max_rate_mbps"] != float64(300) || m["reorder_timeout_ms"] != float64(15) || m["flow_pinning"] != true {
			t.Fatalf("%s did not get the shared tuning: %v", id, m["bonding_max_rate_mbps"])
		}
	}
}

func TestIndependentModeMakesEveryExitItsOwnPrimary(t *testing.T) {
	topo := fixture(t, "apps-exit")
	topo.Mode = ModeIndependent
	topo.SegmentPort, topo.MembersFile, topo.TokenFile = 0, "", ""
	plan, err := Render(topo)
	if err != nil {
		t.Fatal(err)
	}
	for id, data := range plan.Configs {
		cfg := decode(t, data)
		l2 := cfg["l2"].(map[string]any)
		prov := cfg["provisioning"].(map[string]any)
		if l2["bridge"] == nil {
			t.Fatalf("%s lost its gateway bridge", id)
		}
		for _, k := range []string{"segment_listen_address", "segment_members_file", "segment_remote_address", "segment_token_file", "segment_socket_path"} {
			if l2[k] != nil {
				t.Fatalf("%s still has fabric key %s", id, k)
			}
		}
		if prov["mode"] != "primary" || prov["dhcp_authority_id"] != id {
			t.Fatalf("%s must be its own primary and DHCP authority: %v", id, prov)
		}
	}
	if topo.SegmentEndpoint() != "" {
		t.Fatal("independent mode has no segment endpoint")
	}
	topo.Mode = "bogus"
	if _, err := Render(topo); err == nil {
		t.Fatal("unknown mode must be rejected")
	}
}
