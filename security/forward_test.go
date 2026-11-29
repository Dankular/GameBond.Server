package security

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Dankular/GameBond.Server/firewall"
)

const forwardSettings = `{"firewall":{"enabled":true,"port_forwards":[
 {"id":"web","enabled":true,"proto":"tcp","public_port":8080,"target":"10.77.0.5","target_port":80}]}}`

func TestPortForwardsApplyInTheSameAtomicScript(t *testing.T) {
	m, rec := newManager(t)
	if err := m.Apply(context.Background(), json.RawMessage(forwardSettings)); err != nil {
		t.Fatal(err)
	}
	if len(rec.scripts) != 1 || !strings.Contains(rec.scripts[0], "dnat to 10.77.0.5:80") || !strings.Contains(rec.scripts[0], "delete table ip gamebond_fw") {
		t.Fatalf("forwards must go through the one nft transaction: %v", rec.scripts)
	}
	// The settings round-trip (they are saved to the config file).
	round, err := Parse(m.Settings().JSON())
	if err != nil || len(round.Firewall.PortForwards) != 1 {
		t.Fatalf("%v", err)
	}
}

func TestPortForwardsRefuseHostPortsAndKeepThePreviousRules(t *testing.T) {
	rec := &recorder{}
	m := New(Options{Runner: rec, GeoDir: t.TempDir(), ReservedPorts: []firewall.ReservedPort{
		{Proto: "tcp", Port: 8443, Why: "the admin portal"}, {Proto: "both", Port: 4000, Why: "the bond transport"}}})
	if err := m.Apply(context.Background(), json.RawMessage(`{"firewall":{"enabled":true}}`)); err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{`"tcp","public_port":8443`, `"udp","public_port":4000`, `"tcp","public_port":4000`} {
		bad := `{"firewall":{"enabled":true,"port_forwards":[{"id":"x","enabled":true,"proto":` + port + `,"target":"10.77.0.5"}]}}`
		err := m.Apply(context.Background(), json.RawMessage(bad))
		if err == nil || !strings.Contains(err.Error(), "used by the server") {
			t.Fatalf("%s: %v", port, err)
		}
	}
	if len(rec.scripts) != 1 || len(m.Settings().Firewall.PortForwards) != 0 {
		t.Fatalf("a refused forward must not reach nft or change the settings: %d scripts", len(rec.scripts))
	}
	// An nft failure rolls the whole apply back, forwards included.
	rec.fail = true
	if err := m.Apply(context.Background(), json.RawMessage(forwardSettings)); err == nil {
		t.Fatal("expected nft to refuse")
	}
	if len(m.Settings().Firewall.PortForwards) != 0 {
		t.Fatal("settings must stay as they were")
	}
}

func TestDDNSTokenActionsNeverExposeTheToken(t *testing.T) {
	m, _ := newManager(t)
	if err := m.Apply(context.Background(), json.RawMessage(`{"ddns":{"enabled":false,"provider":"cloudflare","cloudflare":{"zone_id":"0123456789abcdef0123456789abcdef","record_name":"home.example.com"}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Do(context.Background(), "ddns_set_token", map[string]any{"token": "bad token"}); err == nil {
		t.Fatal("an invalid token must be refused")
	}
	if _, err := m.Do(context.Background(), "ddns_set_token", map[string]any{"token": "tok-SECRET-123"}); err != nil {
		t.Fatal(err)
	}
	overview, _ := json.Marshal(m.Overview(context.Background()))
	if strings.Contains(string(overview), "tok-SECRET-123") || !strings.Contains(string(overview), `"token_set":true`) {
		t.Fatalf("the overview must say a token is set without showing it: %s", overview)
	}
	if strings.Contains(string(m.Settings().JSON()), "tok-SECRET-123") {
		t.Fatal("the token must not be part of the settings")
	}
	if _, err := m.Do(context.Background(), "ddns_clear_token", nil); err != nil {
		t.Fatal(err)
	}
	overview, _ = json.Marshal(m.Overview(context.Background()))
	if !strings.Contains(string(overview), `"token_set":false`) {
		t.Fatalf("%s", overview)
	}
}
