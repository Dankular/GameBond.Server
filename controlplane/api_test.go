package controlplane

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
