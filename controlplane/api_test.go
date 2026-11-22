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
