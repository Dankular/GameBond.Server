package edge

import (
	"encoding/json"
	"testing"
)

func TestLoadReportAnnouncesDrain(t *testing.T) {
	h := newHostLoad()
	draining.Store(false)
	var r map[string]any
	if err := json.Unmarshal(h.Report(), &r); err != nil {
		t.Fatal(err)
	}
	if _, ok := r["drain"]; ok {
		t.Fatalf("a normal report must not carry drain: %v", r)
	}
	draining.Store(true)
	defer draining.Store(false)
	if err := json.Unmarshal(h.Report(), &r); err != nil || r["drain"] != true {
		t.Fatalf("a draining exit must announce it: %v %v", r, err)
	}
	if n := len(h.Report()); n > 256 {
		t.Fatalf("report %d bytes exceeds the 256-byte datagram budget", n)
	}
}
