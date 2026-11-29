package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func testRemote() *Remote {
	return &Remote{Iface: "gbra0", Subnet: netip.MustParsePrefix("10.78.0.0/24"), Masquerade: true, Peers: []RemotePeer{
		{Address: "10.78.0.2"}, {Address: "10.78.0.3", Zones: []string{"lan"}},
	}}
}

func TestRemoteZoneRendering(t *testing.T) {
	c := parse(t, `{"enabled":true,"default_inbound":"deny","zones":[{"name":"lan","members":["10.77.0.5"]}]}`)
	s := render(t, c, Inputs{Remote: testRemote()})
	for _, want := range []string{
		`set zone_vpn {`, `elements = { 10.78.0.2, 10.78.0.3 }`,
		`iifname "gbra0" counter drop comment "vpn_host"`,
		`iifname "gbra0" ip saddr != @zone_vpn counter drop comment "vpn_spoof"`,
		`ct state new iifname "gbra0" oifname "gamebond0" ip saddr 10.78.0.3 ip daddr @zone_lan counter accept comment "vpn"`,
		`ct state new iifname "gbra0" ip saddr 10.78.0.3 counter drop comment "vpn_zone"`,
		`ct state new iifname "gbra0" oifname "gamebond0" counter accept comment "vpn_lan"`,
		`ct state new iifname "gbra0" counter drop comment "vpn_deny"`,
		`ct state new oifname "gbra0" counter drop comment "vpn_in"`,
		`oifname "gamebond0" ip saddr 10.78.0.0/24 counter masquerade`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	// The LAN accept must come before the default_inbound deny, which would otherwise catch VPN to LAN traffic.
	if strings.Index(s, "vpn_lan") > strings.Index(s, "default_in") {
		t.Error("VPN rules must precede the default policies")
	}
	if strings.Index(s, "vpn_host") > strings.Index(s, "chain forward") {
		t.Error("vpn_host belongs in the input chain")
	}
}

func TestRemoteOffRendersNothing(t *testing.T) {
	s := render(t, parse(t, `{"enabled":true}`), Inputs{})
	if strings.Contains(s, "vpn") || strings.Contains(s, "gbra0") {
		t.Errorf("remote access must leave no trace when off:\n%s", s)
	}
}

func TestRemoteRulesSeeVPNPeers(t *testing.T) {
	c := parse(t, `{"enabled":true,"rules":[{"id":"no-ssh","enabled":true,"action":"deny","direction":"remote","proto":"tcp","ports":["22"],"source":"zone:vpn"}]}`)
	s := render(t, c, Inputs{Remote: &Remote{Iface: "gbra0", Subnet: netip.MustParsePrefix("10.78.0.0/24"), Peers: []RemotePeer{{Address: "10.78.0.2"}}}})
	rule := `ct state new iifname "gbra0" ip saddr @zone_vpn tcp dport 22 counter drop comment "no-ssh"`
	if !strings.Contains(s, rule) {
		t.Fatalf("missing %q in\n%s", rule, s)
	}
	if strings.Index(s, "no-ssh") > strings.Index(s, "vpn_lan") {
		t.Error("user rules must be evaluated before the VPN defaults")
	}
}

func TestRemoteValidation(t *testing.T) {
	parseErr(t, `{"zones":[{"name":"vpn","members":["10.77.0.3"]}]}`, "reserved")
	c := parse(t, `{"enabled":true}`)
	bad := testRemote() // peer 10.78.0.3 names zone "lan", which this config lacks
	if _, _, err := Render(c, Inputs{Remote: bad}); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("an unknown peer zone must be refused: %v", err)
	}
	out := &Remote{Iface: "gbra0", Subnet: netip.MustParsePrefix("10.78.0.0/24"), Peers: []RemotePeer{{Address: "192.0.2.1"}}}
	if _, _, err := Render(c, Inputs{Remote: out}); err == nil {
		t.Fatal("a peer outside the subnet must be refused")
	}
}

func TestRemoteScriptAcceptedByNft(t *testing.T) {
	c := parse(t, `{"enabled":true,"default_inbound":"deny","zones":[{"name":"lan","members":["10.77.0.5"]}]}`)
	nftCheck(t, render(t, c, Inputs{Remote: testRemote()}))
	nftCheck(t, render(t, c, Inputs{Remote: &Remote{Iface: "gbra0", Subnet: netip.MustParsePrefix("10.78.0.0/24")}}))
}

type recorder struct {
	scripts []string
	fail    bool
}

func (r *recorder) Run(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
	if r.fail {
		return nil, errors.New("nft refused")
	}
	r.scripts = append(r.scripts, stdin)
	return nil, nil
}

func TestApplyRemoteIsAllOrNone(t *testing.T) {
	rec := &recorder{}
	m := NewManager(rec)
	ctx := context.Background()
	if err := m.ApplyRemote(ctx, testRemote()); err == nil {
		t.Fatal("remote access must be refused while the firewall is off")
	}
	if err := m.Apply(ctx, parse(t, `{"enabled":true,"zones":[{"name":"lan","members":["10.77.0.5"]}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyRemote(ctx, testRemote()); err != nil {
		t.Fatal(err)
	}
	last := func() string { return rec.scripts[len(rec.scripts)-1] }
	if !strings.Contains(last(), "zone_vpn") {
		t.Fatal("the applied script lacks the VPN zone")
	}
	// The zone survives a later firewall change, and the firewall cannot be switched off underneath it.
	if err := m.Apply(ctx, parse(t, `{"enabled":true,"default_outbound":"deny","zones":[{"name":"lan","members":["10.77.0.5"]}]}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(last(), "zone_vpn") {
		t.Fatal("the VPN zone was lost when the firewall changed")
	}
	if err := m.Apply(ctx, Config{}); err == nil {
		t.Fatal("the firewall must not switch off while remote access is on")
	}
	// A refused script leaves the previous zone in force.
	rec.fail = true
	if err := m.ApplyRemote(ctx, nil); err == nil {
		t.Fatal("expected nft failure")
	}
	rec.fail = false
	if err := m.Reapply(ctx); err != nil || !strings.Contains(last(), "zone_vpn") {
		t.Fatalf("the VPN zone must remain after a failed removal: %v", err)
	}
}
