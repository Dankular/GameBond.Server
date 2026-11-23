package controlplane

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const goodToken = "0123456789abcdef01234567"

type fakeApplier struct{ applied []string }

func (f *fakeApplier) Apply(id string, _ []byte) error { f.applied = append(f.applied, id); return nil }
func (f *fakeApplier) Health(string) (map[string]any, error) {
	return map[string]any{"ok": true}, nil
}

func newTestServer(t *testing.T, applier Applier) (*Server, http.Handler) {
	t.Helper()
	data, _ := json.Marshal(fixture(t, "ionos-exit"))
	path := filepath.Join(t.TempDir(), "topology.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(path, []byte(goodToken), applier)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler()
}

func call(h http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAPIRequiresToken(t *testing.T) {
	_, h := newTestServer(t, nil)
	if w := call(h, "GET", "/v1/topology", "", ""); w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := call(h, "GET", "/v1/topology", "", "wrong"); w.Code != 401 {
		t.Fatalf("bad token: %d", w.Code)
	}
	w := call(h, "GET", "/v1/topology", "", goodToken)
	if w.Code != 200 || strings.Contains(w.Body.String(), "private_key_file") {
		t.Fatalf("topology leaked or failed: %d %s", w.Code, w.Body.String())
	}
}

func TestSetPrimaryDryRunDoesNotApply(t *testing.T) {
	f := &fakeApplier{}
	s, h := newTestServer(t, f)
	w := call(h, "POST", "/v1/primary", `{"primary":"apps-exit"}`, goodToken)
	if w.Code != 200 || len(f.applied) != 0 || s.topology.Primary != "ionos-exit" {
		t.Fatalf("dry run mutated state: %d %v %s", w.Code, f.applied, s.topology.Primary)
	}
}

func TestSetPrimaryAppliesPassthroughBeforePrimary(t *testing.T) {
	f := &fakeApplier{}
	s, h := newTestServer(t, f)
	w := call(h, "POST", "/v1/primary", `{"primary":"apps-exit","apply":true}`, goodToken)
	if w.Code != 200 || len(f.applied) != 2 || f.applied[0] != "ionos-exit" || f.applied[1] != "apps-exit" || s.topology.Primary != "apps-exit" {
		t.Fatalf("apply order/state wrong: %d %v %s", w.Code, f.applied, w.Body.String())
	}
	if w := call(h, "POST", "/v1/primary", `{"primary":"ghost","apply":true}`, goodToken); w.Code != 422 {
		t.Fatalf("unknown primary: %d", w.Code)
	}
}

type scriptedApplier struct {
	fakeApplier
	state map[string]string
}

func (a *scriptedApplier) Health(id string) (map[string]any, error) {
	return map[string]any{"container": a.state[id]}, nil
}

func TestWatchdogPromotesStandbyOnlyAfterRepeatedFailuresAndNotTwice(t *testing.T) {
	a := &scriptedApplier{state: map[string]string{"ionos-exit": "exited", "apps-exit": "running healthy 0"}}
	s, _ := newTestServer(t, a)
	cfg := WatchdogConfig{Interval: time.Second, Failures: 3, Cooldown: time.Hour, Enforce: true}
	var fails int
	var last time.Time
	now := time.Now()
	for i, want := range []string{"primary unhealthy, waiting", "primary unhealthy, waiting", "promoted apps-exit"} {
		if got := s.Check(cfg, &fails, &last, now); got != want {
			t.Fatalf("check %d: got %q want %q", i, got, want)
		}
	}
	if s.topology.Primary != "apps-exit" || len(a.applied) != 2 {
		t.Fatalf("promotion not applied: %s %v", s.topology.Primary, a.applied)
	}
	// the new primary dies as well; cooldown must hold the line instead of flapping back
	a.state["apps-exit"], a.state["ionos-exit"] = "exited", "running healthy 0"
	for i := 0; i < 3; i++ {
		s.Check(cfg, &fails, &last, now.Add(time.Minute))
	}
	if s.topology.Primary != "apps-exit" {
		t.Fatal("watchdog flapped during cooldown")
	}
}

func TestWatchdogDryRunDoesNothingAndNeedsHealthyStandby(t *testing.T) {
	a := &scriptedApplier{state: map[string]string{"ionos-exit": "exited", "apps-exit": "exited"}}
	s, _ := newTestServer(t, a)
	cfg := WatchdogConfig{Interval: time.Second, Failures: 1, Cooldown: time.Hour}
	var fails int
	var last time.Time
	if got := s.Check(cfg, &fails, &last, time.Now()); got != "primary unhealthy, no healthy standby" {
		t.Fatalf("got %q", got)
	}
	a.state["apps-exit"] = "running healthy 0"
	if got := s.Check(cfg, &fails, &last, time.Now()); got != "would promote apps-exit" || len(a.applied) != 0 || s.topology.Primary != "ionos-exit" {
		t.Fatalf("dry run acted: %q %v", got, a.applied)
	}
}

type deadHostApplier struct {
	scriptedApplier
	dead map[string]bool
}

func (a *deadHostApplier) Apply(id string, c []byte) error {
	if a.dead[id] {
		return os.ErrDeadlineExceeded
	}
	return a.scriptedApplier.Apply(id, c)
}

func TestWatchdogPromotesFirstAndRetriesTheDeadHostLater(t *testing.T) {
	a := &deadHostApplier{scriptedApplier: scriptedApplier{state: map[string]string{"ionos-exit": "exited", "apps-exit": "running healthy 0"}}, dead: map[string]bool{"ionos-exit": true}}
	s, _ := newTestServer(t, a)
	cfg := WatchdogConfig{Interval: time.Second, Failures: 1, Cooldown: time.Hour, Enforce: true}
	var fails int
	var last time.Time
	now := time.Now()
	if got := s.Check(cfg, &fails, &last, now); got != "promoted apps-exit" {
		t.Fatalf("a dead old primary host must not block the takeover: %q", got)
	}
	if len(a.applied) != 1 || a.applied[0] != "apps-exit" || s.topology.Primary != "apps-exit" || !s.stale["ionos-exit"] {
		t.Fatalf("new primary should be applied first and the dead host left stale: %v %v", a.applied, s.stale)
	}
	// the host comes back: the next reconcile pass applies the passthrough config
	a.dead["ionos-exit"] = false
	a.state["ionos-exit"] = "running healthy 0"
	s.Check(cfg, &fails, &last, now.Add(30*time.Second))
	if s.stale["ionos-exit"] || len(a.applied) != 2 || a.applied[1] != "ionos-exit" {
		t.Fatalf("stale exit not reconciled: %v %v", a.applied, s.stale)
	}
}

func TestWatchdogPauseHoldsPromotion(t *testing.T) {
	a := &scriptedApplier{state: map[string]string{"ionos-exit": "exited", "apps-exit": "running healthy 0"}}
	s, h := newTestServer(t, a)
	if w := call(h, "POST", "/v1/watchdog/pause", `{"seconds":60}`, goodToken); w.Code != 200 {
		t.Fatalf("pause: %d %s", w.Code, w.Body.String())
	}
	if w := call(h, "POST", "/v1/watchdog/pause", `{"seconds":99999}`, goodToken); w.Code != 400 {
		t.Fatalf("unbounded pause accepted: %d", w.Code)
	}
	cfg := WatchdogConfig{Interval: time.Second, Failures: 1, Cooldown: time.Hour, Enforce: true}
	var fails int
	var last time.Time
	if got := s.Check(cfg, &fails, &last, time.Now()); got != "paused" || s.topology.Primary != "ionos-exit" {
		t.Fatalf("watchdog acted while paused: %q", got)
	}
}

func TestWatchdogStartupGraceAndSelfOnly(t *testing.T) {
	a := &scriptedApplier{state: map[string]string{"ionos-exit": "exited", "apps-exit": "running healthy 0"}}
	s, _ := newTestServer(t, a)
	var fails int
	var last time.Time
	cfg := WatchdogConfig{Interval: time.Second, Failures: 1, Cooldown: time.Hour, Enforce: true, Grace: time.Minute}
	if got := s.Check(cfg, &fails, &last, s.started.Add(10*time.Second)); got != "starting up" || s.topology.Primary != "ionos-exit" {
		t.Fatalf("promoted during startup grace: %q", got)
	}
	// a watchdog bound to ionos-exit never promotes apps-exit
	cfg.Self = "ionos-exit"
	if got := s.Check(cfg, &fails, &last, s.started.Add(2*time.Minute)); got != "primary unhealthy, no healthy standby" || s.topology.Primary != "ionos-exit" {
		t.Fatalf("self-only watchdog promoted another exit: %q", got)
	}
	cfg.Self = "apps-exit"
	if got := s.Check(cfg, &fails, &last, s.started.Add(2*time.Minute)); got != "promoted apps-exit" {
		t.Fatalf("self exit not promoted: %q", got)
	}
}

type publishingApplier struct {
	scriptedApplier
	published map[string][]byte
}

func (a *publishingApplier) PublishTopology(id string, data []byte) error {
	if a.published == nil {
		a.published = map[string][]byte{}
	}
	a.published[id] = data
	return nil
}

func TestPromotionPublishesTopologyAndPeerRevisionIsAdopted(t *testing.T) {
	a := &publishingApplier{scriptedApplier: scriptedApplier{state: map[string]string{"ionos-exit": "running healthy 0", "apps-exit": "running healthy 0"}}}
	s, h := newTestServer(t, a)
	if w := call(h, "POST", "/v1/primary", `{"primary":"apps-exit","apply":true}`, goodToken); w.Code != 200 {
		t.Fatalf("promote: %d %s", w.Code, w.Body.String())
	}
	if len(a.published) != 2 || !strings.Contains(string(a.published["ionos-exit"]), `"primary": "apps-exit"`) {
		t.Fatalf("topology not published to every exit: %v", a.published)
	}
	// a peer promotes ionos-exit with a higher revision and writes our file: we adopt it
	peer := s.topology
	peer.Primary, peer.Revision = "ionos-exit", s.topology.Revision+10
	data, _ := json.Marshal(peer)
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(s.path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s.reload()
	if s.topology.Primary != "ionos-exit" {
		t.Fatalf("newer peer topology not adopted: %s", s.topology.Primary)
	}
	// an older file never moves the primary backwards
	old := peer
	old.Primary, old.Revision = "apps-exit", peer.Revision-5
	data, _ = json.Marshal(old)
	time.Sleep(20 * time.Millisecond)
	_ = os.WriteFile(s.path, data, 0o600)
	s.reload()
	if s.topology.Primary != "ionos-exit" {
		t.Fatal("stale topology file moved the primary backwards")
	}
}
