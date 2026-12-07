package controlplane

import (
	"testing"
	"time"
)

type loadApplier struct {
	fakeApplier
	load map[string]map[string]any
}

func (a *loadApplier) Health(id string) (map[string]any, error) {
	return map[string]any{"container": "running healthy 0", "load": a.load[id]}, nil
}

func hostLoad(psi, load1 float64) map[string]any {
	return map[string]any{"cores": 1.0, "psi": psi, "load1": load1}
}

func TestOverloadPromotesQuieterStandbyAfterHold(t *testing.T) {
	a := &loadApplier{load: map[string]map[string]any{"ionos-exit": hostLoad(40, 1.5), "apps-exit": hostLoad(5, 0.2)}}
	s, _ := newTestServer(t, a)
	cfg := WatchdogConfig{Interval: time.Second, Failures: 3, Cooldown: time.Hour, Enforce: true,
		Overload: OverloadConfig{PSI: 25, LoadPerCore: 1.2, Headroom: 0.6, HeadroomRatio: 0.7, Hold: time.Minute}}
	var fails int
	var last time.Time
	now := time.Now()
	if got := s.Check(cfg, &fails, &last, now); got != "primary healthy" {
		t.Fatalf("first overloaded pass must only start the clock: %q", got)
	}
	if got := s.Check(cfg, &fails, &last, now.Add(30*time.Second)); got != "primary healthy" {
		t.Fatalf("before the hold: %q", got)
	}
	got := s.Check(cfg, &fails, &last, now.Add(61*time.Second))
	if s.topology.Primary != "apps-exit" || len(a.applied) != 2 {
		t.Fatalf("not promoted: %q primary=%s applied=%v", got, s.topology.Primary, a.applied)
	}
}

func TestOverloadHoldsWhenNoStandbyHasHeadroomOrBriefSpike(t *testing.T) {
	a := &loadApplier{load: map[string]map[string]any{"ionos-exit": hostLoad(40, 1.5), "apps-exit": hostLoad(30, 1.4)}}
	s, _ := newTestServer(t, a)
	cfg := WatchdogConfig{Interval: time.Second, Failures: 3, Cooldown: time.Hour, Enforce: true,
		Overload: OverloadConfig{PSI: 25, LoadPerCore: 1.2, Headroom: 0.6, HeadroomRatio: 0.7, Hold: time.Minute}}
	var fails int
	var last time.Time
	now := time.Now()
	s.Check(cfg, &fails, &last, now)
	if got := s.Check(cfg, &fails, &last, now.Add(2*time.Minute)); got != "primary overloaded, no standby with headroom" {
		t.Fatalf("busy standby must not take over: %q", got)
	}
	// the spike ends: the clock resets, and a later spike has to be held again
	a.load["ionos-exit"], a.load["apps-exit"] = hostLoad(5, 0.2), hostLoad(2, 0.1)
	s.Check(cfg, &fails, &last, now.Add(3*time.Minute))
	a.load["ionos-exit"] = hostLoad(40, 1.5)
	if got := s.Check(cfg, &fails, &last, now.Add(4*time.Minute)); got != "primary healthy" || s.topology.Primary != "ionos-exit" {
		t.Fatalf("a fresh spike promoted at once: %q", got)
	}
}

func TestOverloadDryRunOnlyRecords(t *testing.T) {
	a := &loadApplier{load: map[string]map[string]any{"ionos-exit": hostLoad(40, 1.5), "apps-exit": hostLoad(5, 0.2)}}
	s, _ := newTestServer(t, a)
	cfg := WatchdogConfig{Interval: time.Second, Failures: 3, Cooldown: time.Hour,
		Overload: OverloadConfig{PSI: 25, Headroom: 0.6, HeadroomRatio: 0.7, Hold: time.Second}}
	var fails int
	var last time.Time
	now := time.Now()
	s.Check(cfg, &fails, &last, now)
	got := s.Check(cfg, &fails, &last, now.Add(5*time.Second))
	if len(a.applied) != 0 || s.topology.Primary != "ionos-exit" || len(got) < 12 || got[:12] != "would promot" {
		t.Fatalf("dry run changed something: %q %v", got, a.applied)
	}
}

func TestParseHostLoad(t *testing.T) {
	l := parseHostLoad("some avg10=12.71 avg60=9.00 avg300=4.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n0.57 1.44 1.82 1/200 999\n2\n")
	if l == nil || l["psi"] != 12.71 || l["load1"] != 0.57 || l["cores"] != 2.0 {
		t.Fatalf("%v", l)
	}
	if parseHostLoad("") != nil {
		t.Fatal("empty text must give no load")
	}
}
