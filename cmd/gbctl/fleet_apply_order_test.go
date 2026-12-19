package main

import (
	"testing"

	"github.com/Dankular/GameBond.Server/fleet"
)

func TestApplyOrderFollowsOnlyWhenSequential(t *testing.T) {
	f := &fleet.Fleet{Nodes: []fleet.Node{{Name: "ionos"}, {Name: "apps"}, {Name: "netcup"}}}
	names := func(ns []*fleet.Node) string {
		out := ""
		for _, n := range ns {
			out += n.Name + ","
		}
		return out
	}
	if got := names(applyOrder(f, "apps, ionos,netcup", true)); got != "apps,ionos,netcup," {
		t.Fatalf("sequential must follow -only, got %s", got)
	}
	if got := names(applyOrder(f, "netcup,apps", false)); got != "ionos,apps,netcup," {
		t.Fatalf("concurrent keeps fleet order, got %s", got)
	}
	if got := names(applyOrder(f, "", true)); got != "ionos,apps,netcup," {
		t.Fatalf("no -only keeps fleet order, got %s", got)
	}
}
