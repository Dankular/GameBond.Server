package backbone

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, name string, ip string) Member {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "tools", "backbone", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return Member{Name: name, PublicIP: netip.MustParseAddr(ip), Config: c}
}

func repoMesh(t *testing.T) []Member {
	return []Member{load(t, "ionos", "194.164.124.139"), load(t, "apps", "138.199.201.16"), load(t, "sw01", "195.154.119.136")}
}

func TestPlanJoinAddsNetcupToIonosAndApps(t *testing.T) {
	mesh := repoMesh(t) // sw01 is in the mesh as a transit member; it must be known so its router ID and AS are not reused
	plan, err := PlanJoin(mesh, "netcup", netip.MustParseAddr("62.83.174.146"), []string{"ionos", "apps"})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range mesh {
		if plan.New.RouterID == m.Config.RouterID || plan.New.LocalAS == m.Config.LocalAS {
			t.Fatalf("new node reuses %s's router id or AS: %s %d", m.Name, plan.New.RouterID, plan.New.LocalAS)
		}
	}
	if plan.New.RouterID != "10.79.255.4" {
		t.Fatalf("router id %s", plan.New.RouterID)
	}
	if len(plan.New.Peers) != 2 || len(plan.Updated) != 2 || len(plan.Keys) != 2 {
		t.Fatalf("%+v", plan)
	}
	if plan.Links[0].Network.String() == plan.Links[1].Network.String() {
		t.Fatal("two links share a network")
	}
	// the existing nodes keep their old peers and gain exactly one
	if len(plan.Updated["ionos"].Peers) != len(mesh[0].Config.Peers)+1 || len(plan.Updated["apps"].Peers) != len(mesh[1].Config.Peers)+1 {
		t.Fatalf("ionos %d apps %d", len(plan.Updated["ionos"].Peers), len(plan.Updated["apps"].Peers))
	}
	// the inputs are not modified
	if len(mesh[0].Config.Peers) != 2 {
		t.Fatal("PlanJoin modified its input")
	}
	// netcup's public keys are the ones the existing nodes were given
	for _, l := range plan.Links {
		var got string
		for _, p := range plan.Updated[l.Peer].Peers {
			if p.ID == "netcup" {
				got = p.PublicKey
			}
		}
		if got == "" || got == plan.Updated[l.Peer].Peers[0].PublicKey {
			t.Fatalf("%s: bad key %q", l.Peer, got)
		}
	}
}

func TestPlanJoinRefusesAFullPeerAndUnknownPeers(t *testing.T) {
	mesh := repoMesh(t) // ionos and apps have 2 peers; give ionos a third
	mesh[0].Config.Peers = append(mesh[0].Config.Peers, mesh[0].Config.Peers[0])
	if _, err := PlanJoin(mesh, "netcup", netip.MustParseAddr("62.83.174.146"), []string{"ionos"}); err == nil {
		t.Fatal("joined a node that already has 3 peers")
	}
	if _, err := PlanJoin(repoMesh(t), "netcup", netip.MustParseAddr("62.83.174.146"), []string{"nope"}); err == nil {
		t.Fatal("unknown peer accepted")
	}
	if _, err := PlanJoin(repoMesh(t), "ionos", netip.MustParseAddr("62.83.174.146"), []string{"apps"}); err == nil {
		t.Fatal("duplicate node accepted")
	}
}
