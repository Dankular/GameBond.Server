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
