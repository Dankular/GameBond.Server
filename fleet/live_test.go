package fleet

import (
	"os"
	"testing"
)

// TestLiveSnapshotDrift is an optional report: set FLEET_LIVE_DIR to a folder holding <node>-live.json snapshots.
func TestLiveSnapshotDrift(t *testing.T) {
	dir := os.Getenv("FLEET_LIVE_DIR")
	if dir == "" {
		t.Skip("FLEET_LIVE_DIR not set")
	}
	f := load(t)
	for _, n := range f.Nodes {
		raw, err := os.ReadFile(dir + "/" + n.Name + "-live.json")
		if err != nil {
			continue
		}
		d, err := f.Drift(n.Name, raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d drifting paths", n.Name, len(d))
		for _, line := range d {
			t.Logf("  %s", line)
		}
	}
}
