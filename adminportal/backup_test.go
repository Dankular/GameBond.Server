package adminportal

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

const secretPSK = "s3cr3t-psk-value"

func backupRig(t *testing.T) (*rig, string, string) {
	r := newRig(t)
	raw, _ := os.ReadFile(r.config)
	var cfg map[string]any
	json.Unmarshal(raw, &cfg)
	cfg["security"] = map[string]any{"ids": map[string]any{"mode": "detect"}}
	cfg["peers"] = []any{map[string]any{"name": "a", "psk": secretPSK, "public_key": "pub"}}
	cfg["segment_token_file"] = "/run/secrets/token"
	out, _ := json.Marshal(cfg)
	os.WriteFile(r.config, out, 0o600)
	token, csrf := r.login()
	return r, token, csrf
}

func (r *rig) download(token string, secrets bool) string {
	path := "/api/backup"
	if secrets {
		path += "?include_secrets=true"
	}
	rep := r.do("GET", path, nil, token, "")
	if rep.code != 200 {
		r.t.Fatalf("backup: %d %s", rep.code, rep.raw)
	}
	return string(rep.raw)
}

func TestBackupRoundTrip(t *testing.T) {
	r, token, csrf := backupRig(t)
	archive := r.download(token, true)
	original, _ := os.ReadFile(r.config)
	if !strings.Contains(archive, secretPSK) {
		t.Fatal("include_secrets must carry the secrets")
	}
	// change the live config, then restore the archive
	var cfg map[string]any
	json.Unmarshal(original, &cfg)
	cfg["mtu"] = 1400
	cfg["security"] = map[string]any{"ids": map[string]any{"mode": "off"}}
	changed, _ := json.Marshal(cfg)
	if rep := r.do("POST", "/api/config", map[string]any{"text": string(changed)}, token, csrf); rep.code != 200 {
		t.Fatalf("%d %s", rep.code, rep.raw)
	}
	val := r.do("POST", "/api/backup/validate", map[string]any{"archive": archive}, token, csrf)
	if val.code != 200 || val.body["ok"] != true {
		t.Fatalf("validate: %d %s", val.code, val.raw)
	}
	sum := val.body["summary"].(map[string]any)
	if !strings.Contains(string(val.raw), "mtu") || !strings.Contains(string(val.raw), "security.ids.mode") || sum["restart_required"] != true {
		t.Fatalf("diff should list the changes: %s", val.raw)
	}
	if now, _ := os.ReadFile(r.config); string(now) != string(changed) {
		t.Fatal("validate must not write")
	}
	rep := r.do("POST", "/api/backup/restore", map[string]any{"archive": archive}, token, csrf)
	if rep.code != 200 || rep.body["ok"] != true {
		t.Fatalf("restore: %d %s", rep.code, rep.raw)
	}
	var got, want map[string]any
	now, _ := os.ReadFile(r.config)
	json.Unmarshal(now, &got)
	json.Unmarshal(original, &want)
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if string(g) != string(w) {
		t.Fatalf("round trip differs:\n%s\n%s", g, w)
	}
	if log := r.do("GET", "/api/log", nil, token, ""); !strings.Contains(string(log.raw), "backup restored") || strings.Contains(string(log.raw), secretPSK) {
		t.Fatalf("log: %s", log.raw)
	}
}

func TestBackupRedaction(t *testing.T) {
	r, token, csrf := backupRig(t)
	archive := r.download(token, false)
	original, _ := os.ReadFile(r.config)
	var cfg map[string]any
	json.Unmarshal(original, &cfg)
	hash := cfg["admin"].(map[string]any)["password_hash"].(string)
	if strings.Contains(archive, secretPSK) || strings.Contains(archive, hash) {
		t.Fatalf("secrets leaked into a redacted archive: %s", archive)
	}
	if !strings.Contains(archive, redactedMarker) || !strings.Contains(archive, "peers[0].psk") || !strings.Contains(archive, "\\\"include_secrets\\\":false") {
		t.Fatalf("redaction must be marked: %s", archive)
	}
	var outer struct{ Payload string }
	var inner struct{ Config string }
	json.Unmarshal([]byte(archive), &outer)
	json.Unmarshal([]byte(outer.Payload), &inner)
	if !strings.Contains(inner.Config, `"/run/secrets/token"`) || !strings.Contains(inner.Config, `"public_key": "pub"`) {
		t.Fatalf("file paths and public keys are not secrets: %s", inner.Config)
	}
	// restoring a redacted archive keeps the live secrets and applies the rest
	cfg["peers"].([]any)[0].(map[string]any)["name"] = "renamed"
	changed, _ := json.Marshal(cfg)
	r.do("POST", "/api/config", map[string]any{"text": string(changed)}, token, csrf)
	rep := r.do("POST", "/api/backup/restore", map[string]any{"archive": archive}, token, csrf)
	if rep.code != 200 {
		t.Fatalf("%d %s", rep.code, rep.raw)
	}
	now, _ := os.ReadFile(r.config)
	if !strings.Contains(string(now), secretPSK) || strings.Contains(string(now), redactedMarker) || !strings.Contains(string(now), `"a"`) {
		t.Fatalf("secrets must be filled from the live config: %s", now)
	}
	// ...but a marker with no live counterpart is refused
	delete(cfg, "peers")
	gone, _ := json.Marshal(cfg)
	r.do("POST", "/api/config", map[string]any{"text": string(gone)}, token, csrf)
	before, _ := os.ReadFile(r.config)
	rep = r.do("POST", "/api/backup/restore", map[string]any{"archive": archive}, token, csrf)
	if rep.code != 422 || !strings.Contains(string(rep.raw), "no counterpart") {
		t.Fatalf("%d %s", rep.code, rep.raw)
	}
	if after, _ := os.ReadFile(r.config); string(after) != string(before) {
		t.Fatal("refused restore changed the file")
	}
}

func TestBackupTamperAndVersion(t *testing.T) {
	r, token, csrf := backupRig(t)
	archive := r.download(token, true)
	before, _ := os.ReadFile(r.config)
	var a map[string]any
	json.Unmarshal([]byte(archive), &a)

	tampered := map[string]any{}
	for k, v := range a {
		tampered[k] = v
	}
	p2 := strings.Replace(a["payload"].(string), "server", "serveX", 1)
	tampered["payload"] = p2
	rep := r.do("POST", "/api/backup/restore", map[string]any{"archive": tampered}, token, csrf)
	if rep.code != 422 || !strings.Contains(string(rep.raw), "integrity check failed") {
		t.Fatalf("tamper: %d %s", rep.code, rep.raw)
	}
	for _, mod := range []func(map[string]any){
		func(m map[string]any) { m["version"] = 2 },
		func(m map[string]any) { m["version"] = 0 },
		func(m map[string]any) { m["format"] = "other" },
		func(m map[string]any) { m["extra"] = 1 },
	} {
		c := map[string]any{}
		for k, v := range a {
			c[k] = v
		}
		mod(c)
		rep := r.do("POST", "/api/backup/validate", map[string]any{"archive": c}, token, csrf)
		if rep.body["ok"] != false || rep.body["error"] == nil {
			t.Fatalf("should refuse %v: %s", c, rep.raw)
		}
	}
	c := map[string]any{"format": backupFormat, "version": 2, "sha256": a["sha256"], "payload": a["payload"]}
	rep = r.do("POST", "/api/backup/restore", map[string]any{"archive": c}, token, csrf)
	if !strings.Contains(string(rep.raw), "unsupported backup version 2") {
		t.Fatalf("%s", rep.raw)
	}
	if rep := r.do("POST", "/api/backup/restore", map[string]any{}, token, csrf); rep.code != 422 {
		t.Fatalf("missing archive: %d", rep.code)
	}
	if after, _ := os.ReadFile(r.config); string(after) != string(before) {
		t.Fatal("refused archives must change nothing")
	}
}

func TestBackupRestoreFailureRollsBack(t *testing.T) {
	r, token, csrf := backupRig(t)
	archive := r.download(token, true)
	raw, _ := os.ReadFile(r.config)
	var cfg map[string]any
	json.Unmarshal(raw, &cfg)
	cfg["mtu"] = 1500
	changed, _ := json.Marshal(cfg)
	r.do("POST", "/api/config", map[string]any{"text": string(changed)}, token, csrf)
	before, _ := os.ReadFile(r.config)

	// 1. the existing check refuses: nothing is written
	r.validate = func(string) error { return errors.New("refused by the edge") }
	rep := r.do("POST", "/api/backup/restore", map[string]any{"archive": archive}, token, csrf)
	if rep.code != 422 || !strings.Contains(string(rep.raw), "refused by the edge") {
		t.Fatalf("%d %s", rep.code, rep.raw)
	}
	if after, _ := os.ReadFile(r.config); string(after) != string(before) {
		t.Fatal("a refused restore changed the file")
	}

	// 2. the probe passes but the live file fails verification after the write: previous text comes back
	r.validate = func(path string) error {
		if path == r.config {
			return errors.New("live file rejected")
		}
		return nil
	}
	rep = r.do("POST", "/api/backup/restore", map[string]any{"archive": archive}, token, csrf)
	if rep.code != 422 || !strings.Contains(string(rep.raw), "previous configuration was restored") {
		t.Fatalf("%d %s", rep.code, rep.raw)
	}
	if after, _ := os.ReadFile(r.config); string(after) != string(before) {
		t.Fatal("the previous configuration must be restored")
	}
}

func TestBackupRequiresSystemAdmin(t *testing.T) {
	r, _, _ := backupRig(t)
	if got := r.do("GET", "/api/backup", nil, "", ""); got.code != 401 {
		t.Fatalf("%d", got.code)
	}
	token, csrf := r.portal.Sessions.CreateFor("ed", "red", "editor")
	if got := r.do("GET", "/api/backup", nil, token, ""); got.code != 403 {
		t.Fatalf("%d", got.code)
	}
	for _, path := range []string{"/api/backup/validate", "/api/backup/restore"} {
		if got := r.do("POST", path, map[string]any{}, token, csrf); got.code != 403 {
			t.Fatalf("%s: %d", path, got.code)
		}
	}
	admin, _ := r.login()
	if got := r.do("POST", "/api/backup/restore", map[string]any{}, admin, "bad"); got.code != 403 {
		t.Fatalf("CSRF: %d", got.code)
	}
}
