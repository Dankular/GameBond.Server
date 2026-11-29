package adminportal

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type fakeRemote struct {
	fail  error
	peers []string
}

func (f *fakeRemote) Overview(context.Context) any {
	return map[string]any{"enabled": true, "peers": f.peers}
}
func (f *fakeRemote) AddPeer(_ context.Context, name, publicKey string, zones []string) (any, json.RawMessage, error) {
	if f.fail != nil {
		return nil, nil, f.fail
	}
	f.peers = append(f.peers, name)
	return map[string]any{"config": "[Interface]\nPrivateKey = SECRET", "zones": zones}, json.RawMessage(`{"enabled":true,"peers":[{"name":"` + name + `"}]}`), nil
}
func (f *fakeRemote) RemovePeer(_ context.Context, name string) (json.RawMessage, error) {
	if f.fail != nil {
		return nil, f.fail
	}
	f.peers = nil
	return json.RawMessage(`{"enabled":true,"peers":[]}`), nil
}
func (f *fakeRemote) PeerConfig(name, privateKey string) (string, error) {
	if name != "phone" {
		return "", errors.New("no such peer")
	}
	return "[Interface]\nPrivateKey = <PASTE-PEER-PRIVATE-KEY>", nil
}

func TestRemoteAccessEndpoints(t *testing.T) {
	r := newRig(t)
	fake := &fakeRemote{}
	r.portal.o.RemoteAccess = fake
	if got := r.do("GET", "/api/remote-access", nil, "", ""); got.code != 401 {
		t.Fatalf("login is required: %d", got.code)
	}
	token, csrf := r.login()
	if got := r.do("GET", "/api/remote-access", nil, token, ""); got.code != 200 || !strings.Contains(string(got.raw), `"enabled":true`) {
		t.Fatalf("%d %s", got.code, got.raw)
	}
	body := map[string]any{"name": "phone", "allowed_zones": []any{"lan"}}
	if got := r.do("POST", "/api/remote-access/peers", body, token, ""); got.code != 403 {
		t.Fatalf("a missing CSRF token must be refused: %d", got.code)
	}
	got := r.do("POST", "/api/remote-access/peers", body, token, csrf)
	if got.code != 200 || got.body["ok"] != true || !strings.Contains(string(got.raw), "SECRET") {
		t.Fatalf("%d %s", got.code, got.raw)
	}
	saved, _ := os.ReadFile(r.config)
	var doc map[string]any
	if err := json.Unmarshal(saved, &doc); err != nil {
		t.Fatalf("the config file must stay valid JSON: %v\n%s", err, saved)
	}
	if doc["remote_access"] == nil || doc["role"] != "server" || doc["admin"] == nil {
		t.Fatalf("the section must be stored and every other key must survive: %s", saved)
	}
	if strings.Contains(string(saved), "SECRET") {
		t.Fatal("a private key must never be written to the config file")
	}
	if got = r.do("POST", "/api/remote-access/peers", map[string]any{"name": "x", "allowed_zones": "lan"}, token, csrf); got.code != 200 && got.code != 400 {
		t.Fatalf("%d", got.code)
	}
	if got = r.do("GET", "/api/remote-access/config?name=phone", nil, token, ""); got.code != 200 || !strings.Contains(string(got.raw), "PASTE-PEER-PRIVATE-KEY") {
		t.Fatalf("%d %s", got.code, got.raw)
	}
	if got = r.do("GET", "/api/remote-access/config?name=ghost", nil, token, ""); got.code != 422 {
		t.Fatalf("%d", got.code)
	}

	before, _ := os.ReadFile(r.config)
	fake.fail = errors.New("firewall refused")
	if got = r.do("POST", "/api/remote-access/peers/remove", map[string]any{"name": "phone"}, token, csrf); got.code != 422 || !strings.Contains(string(got.raw), "firewall refused") {
		t.Fatalf("%d %s", got.code, got.raw)
	}
	if after, _ := os.ReadFile(r.config); string(after) != string(before) {
		t.Fatal("a refused change must not reach the file")
	}
	fake.fail = nil
	if got = r.do("POST", "/api/remote-access/peers/remove", map[string]any{"name": "phone"}, token, csrf); got.code != 200 {
		t.Fatalf("%d %s", got.code, got.raw)
	}
}

func TestRemoteAccessRoutesAbsentWhenNotConfigured(t *testing.T) {
	r := newRig(t)
	token, csrf := r.login()
	if got := r.do("POST", "/api/remote-access/peers", map[string]any{"name": "phone"}, token, csrf); got.code != 404 {
		t.Fatalf("%d", got.code)
	}
	if got := r.do("POST", "/api/remote-access/peers/remove", map[string]any{"name": "phone"}, token, csrf); got.code != 404 {
		t.Fatalf("%d", got.code)
	}
}
