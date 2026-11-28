//go:build linux

package gateway

import (
	"strings"
	"testing"
)

func TestFullConeRenderAndValidate(t *testing.T) {
	ifaces := []Interface{{ID: "wan0", Name: "eth0", Role: "wan"}}
	cfg := NATConfig{Enabled: true, Rules: []NATRule{{ID: "game", Type: "masquerade", WANInterfaceID: "wan0", SourceCIDR: "192.168.10.0/24", FullCone: true}}}
	if err := cfg.Validate(ifaces); err != nil {
		t.Fatal(err)
	}
	script, err := renderNATScript(cfg, ifaces, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"add map inet gamebond_nat fullcone",
		"fullcone_learn { type filter hook postrouting priority srcnat + 1",
		"ct original ip saddr 192.168.10.0/24 update @fullcone { udp sport timeout 2m : ct original ip saddr . ct original proto-src }",
		"dnat ip addr . port to udp dport map @fullcone",
		" masquerade comment",
		"map @fullcone comment",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q:\n%s", want, script)
		}
	}
	plain := NATConfig{Enabled: true, Rules: []NATRule{{ID: "g", Type: "masquerade", WANInterfaceID: "wan0"}}}
	if s, _ := renderNATScript(plain, ifaces, false); strings.Contains(s, "fullcone") {
		t.Errorf("full cone leaked into a plain masquerade rule:\n%s", s)
	}
	for name, rule := range map[string]NATRule{
		"tcp":  {ID: "a", Type: "masquerade", WANInterfaceID: "wan0", Protocol: "tcp", FullCone: true},
		"snat": {ID: "b", Type: "snat", WANInterfaceID: "wan0", TargetAddress: "203.0.113.5", FullCone: true},
	} {
		bad := NATConfig{Enabled: true, Rules: []NATRule{rule}}
		if err := bad.Validate(ifaces); err == nil {
			t.Errorf("%s: full_cone accepted", name)
		}
	}
}
