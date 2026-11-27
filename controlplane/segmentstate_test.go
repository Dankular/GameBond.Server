package controlplane

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type segApplier struct {
	publishingApplier
	segs map[string][]byte
	fail map[string]bool
}

func (a *segApplier) PublishSegmentState(id string, data []byte) error {
	if a.fail[id] {
		return errors.New("host down")
	}
	if a.segs == nil {
		a.segs = map[string][]byte{}
	}
	a.segs[id] = data
	return nil
}

func segBody(rev string, extra string) string {
	return `{"version":1,"segment_id":"home-lan","revision":` + rev + `,"updated_at":"2026-01-01T00:00:00Z"` + extra + `}`
}

func newSegApplier() *segApplier {
	return &segApplier{publishingApplier: publishingApplier{scriptedApplier: scriptedApplier{state: map[string]string{"ionos-exit": "running healthy 0", "apps-exit": "running healthy 0"}}}}
}

func TestSegmentStateAuthRequired(t *testing.T) {
	_, h := newTestServer(t, nil)
	for _, m := range []string{"PUT", "GET"} {
		if w := call(h, m, "/v1/segments/home-lan/state", segBody("1", ""), ""); w.Code != 401 {
			t.Fatalf("%s no token: %d", m, w.Code)
		}
		if w := call(h, m, "/v1/segments/home-lan/state", segBody("1", ""), "wrong"); w.Code != 401 {
			t.Fatalf("%s bad token: %d", m, w.Code)
		}
	}
}

func TestSegmentStateValidation(t *testing.T) {
	_, h := newTestServer(t, nil)
	p := "/v1/segments/home-lan/state"
	bad := map[string]string{
		"not json":      `nope`,
		"array":         `[]`,
		"version 2":     `{"version":2,"segment_id":"home-lan","revision":1}`,
		"no version":    `{"segment_id":"home-lan","revision":1}`,
		"wrong segment": `{"version":1,"segment_id":"other","revision":1}`,
		"zero revision": `{"version":1,"segment_id":"home-lan","revision":0}`,
		"neg revision":  `{"version":1,"segment_id":"home-lan","revision":-5}`,
		"float rev":     `{"version":1,"segment_id":"home-lan","revision":1.5}`,
		"string rev":    `{"version":1,"segment_id":"home-lan","revision":"7"}`,
	}
	for name, body := range bad {
		if w := call(h, "PUT", p, body, goodToken); w.Code != 400 {
			t.Errorf("%s: got %d %s", name, w.Code, w.Body.String())
		}
	}
	if w := call(h, "PUT", "/v1/segments/..%2Fx/state", segBody("1", ""), goodToken); w.Code != 400 && w.Code != 404 {
		t.Errorf("bad id: %d", w.Code)
	}
	big := segBody("1", `,"pad":"`+strings.Repeat("a", 1<<20)+`"`)
	if w := call(h, "PUT", p, big, goodToken); w.Code != 413 {
		t.Errorf("oversize: %d", w.Code)
	}
	if w := call(h, "GET", p, "", goodToken); w.Code != 404 {
		t.Errorf("get before put: %d", w.Code)
	}
}

func TestSegmentStateRevisionRules(t *testing.T) {
	s, h := newTestServer(t, nil)
	p := "/v1/segments/home-lan/state"
	if w := call(h, "PUT", p, segBody("100", ""), goodToken); w.Code != 200 {
		t.Fatalf("first put: %d %s", w.Code, w.Body.String())
	}
	w := call(h, "PUT", p, segBody("99", ""), goodToken)
	if w.Code != 409 || !strings.Contains(w.Body.String(), `"current_revision":100`) {
		t.Fatalf("stale: %d %s", w.Code, w.Body.String())
	}
	if w := call(h, "PUT", p, segBody("100", ""), goodToken); w.Code != 200 || !strings.Contains(w.Body.String(), "idempotent") {
		t.Fatalf("idempotent: %d %s", w.Code, w.Body.String())
	}
	w = call(h, "PUT", p, segBody("100", `,"x":1`), goodToken)
	if w.Code != 409 || !strings.Contains(w.Body.String(), `"current_revision":100`) {
		t.Fatalf("same rev different body: %d %s", w.Code, w.Body.String())
	}
	if w := call(h, "PUT", p, segBody("101", `,"x":1`), goodToken); w.Code != 200 {
		t.Fatalf("newer: %d", w.Code)
	}
	g := call(h, "GET", p, "", goodToken)
	if g.Code != 200 || !strings.Contains(g.Body.String(), `"x":1`) || s.segments["home-lan"].revision != 101 {
		t.Fatalf("get: %d %s", g.Code, g.Body.String())
	}
}

func TestSegmentStatePersistsAndReloads(t *testing.T) {
	s, h := newTestServer(t, nil)
	if w := call(h, "PUT", "/v1/segments/home-lan/state", segBody("200", ""), goodToken); w.Code != 200 {
		t.Fatalf("put: %d", w.Code)
	}
	file := filepath.Join(filepath.Dir(s.path), "segment-state-home-lan.json")
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("not persisted next to topology: %v", err)
	}
	if _, err := os.Stat(file + ".tmp"); err == nil {
		t.Fatal("tmp file left behind")
	}
	// restart: a new server on the same directory loads it
	s2, err := NewServer(s.path, []byte(goodToken), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s2.segments["home-lan"].revision != 200 {
		t.Fatalf("not loaded at startup: %v", s2.segments)
	}
	// a peer writes a higher revision: reload adopts it; a lower one is ignored
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(file, []byte(segBody("300", "")), 0o600); err != nil {
		t.Fatal(err)
	}
	s2.reload()
	if s2.segments["home-lan"].revision != 300 {
		t.Fatalf("higher revision not adopted: %d", s2.segments["home-lan"].revision)
	}
	time.Sleep(20 * time.Millisecond)
	_ = os.WriteFile(file, []byte(segBody("250", "")), 0o600)
	s2.reload()
	if s2.segments["home-lan"].revision != 300 {
		t.Fatal("lower revision moved state backwards")
	}
}

func TestSegmentStatePublishedToAllExitsAndFailureRetried(t *testing.T) {
	a := newSegApplier()
	a.fail = map[string]bool{"apps-exit": true}
	s, h := newTestServer(t, a)
	w := call(h, "PUT", "/v1/segments/home-lan/state", segBody("500", ""), goodToken)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "apps-exit") {
		t.Fatalf("publish failure must not fail the PUT: %d %s", w.Code, w.Body.String())
	}
	if string(a.segs["ionos-exit"]) != segBody("500", "") || a.segs["apps-exit"] != nil {
		t.Fatalf("publish targets wrong: %v", a.segs)
	}
	if !s.stale["apps-exit"] || s.stale["ionos-exit"] {
		t.Fatalf("stale marking wrong: %v", s.stale)
	}
	// host recovers; reconcile retries and clears stale
	a.fail["apps-exit"] = false
	s.reconcile(time.Now().Add(time.Minute))
	if s.stale["apps-exit"] || string(a.segs["apps-exit"]) != segBody("500", "") {
		t.Fatalf("not retried: %v %v", s.stale, a.segs)
	}
}

func TestSegmentStatePublishToAllExits(t *testing.T) {
	a := newSegApplier()
	_, h := newTestServer(t, a)
	if w := call(h, "PUT", "/v1/segments/home-lan/state", segBody("7", ""), goodToken); w.Code != 200 {
		t.Fatalf("put: %d", w.Code)
	}
	if len(a.segs) != 2 {
		t.Fatalf("expected both exits: %v", a.segs)
	}
}
