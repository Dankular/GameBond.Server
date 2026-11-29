package firewall

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const forwardConfig = `{"enabled":true,"default_inbound":"deny",
 "zones":[{"name":"gaming","members":["10.77.0.3"]}],
 "rules":[{"id":"deny-bad","enabled":true,"action":"deny","direction":"inbound","source":"203.0.113.0/24"}],
 "port_forwards":[
  {"id":"mc","enabled":true,"proto":"tcp","public_port":25565,"target":"10.77.0.3","comment":"Minecraft"},
  {"id":"game-udp","enabled":true,"proto":"udp","public_port":27015,"target":"10.77.0.3","target_port":27016,"sources":["198.51.100.0/24","192.0.2.7"]},
  {"id":"off","enabled":false,"proto":"tcp","public_port":2222,"target":"10.77.0.4"}]}`

func TestPortForwardGolden(t *testing.T) {
	got := render(t, parse(t, forwardConfig), Inputs{})
	golden := filepath.Join("testdata", "port_forward.golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	norm := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
	if norm(got) != norm(string(want)) {
		t.Fatalf("rendered script differs from %s (run with -update after reviewing):\n%s", golden, got)
	}
}

func TestPortForwardRenderOrderAndDisabled(t *testing.T) {
	s := render(t, parse(t, forwardConfig), Inputs{})
	if strings.Contains(s, "pf_off") || strings.Contains(s, "pfa_off") {
		t.Fatal("a disabled forward must not be rendered")
	}
	// An explicit deny rule beats a forward; a forward beats the default inbound deny; one transaction.
	fwd := s[strings.Index(s, "chain forward"):]
	deny, accept, def := strings.Index(fwd, `comment "deny-bad"`), strings.Index(fwd, `comment "pfa_mc"`), strings.Index(fwd, `comment "default_in"`)
	if !(deny >= 0 && deny < accept && accept < def) {
		t.Fatalf("forward chain order wrong (%d %d %d):\n%s", deny, accept, def, fwd)
	}
	if strings.Count(s, "delete table") != 1 || !strings.HasPrefix(s, "add table ip "+Table+"\ndelete table ip "+Table+"\ntable ip") {
		t.Fatalf("forwards must be part of the one atomic table replacement:\n%s", s)
	}
	if !strings.Contains(s, "ip saddr { 198.51.100.0/24, 192.0.2.7 } udp dport 27015 counter dnat to 10.77.0.3:27016") {
		t.Fatalf("source allow-list or target port missing:\n%s", s)
	}
	none := render(t, parse(t, `{"enabled":true}`), Inputs{})
	if strings.Contains(none, "port_forward") {
		t.Fatal("no forwards, no nat chain")
	}
}

func TestPortForwardValidation(t *testing.T) {
	pf := func(extra string) string {
		return `{"enabled":true,"port_forwards":[` + extra + `]}`
	}
	ok := `{"id":"a","enabled":true,"proto":"tcp","public_port":8080,"target":"10.77.0.5"}`
	parse(t, pf(ok))
	parseErr(t, pf(`{"id":"A!","proto":"tcp","public_port":8080,"target":"10.77.0.5"}`), "id")
	parseErr(t, pf(ok+`,`+ok), "used twice")
	parseErr(t, pf(ok+`,{"id":"b","proto":"tcp","public_port":8080,"target":"10.77.0.6"}`), "already used by forward")
	parse(t, pf(ok+`,{"id":"b","proto":"udp","public_port":8080,"target":"10.77.0.6"}`)) // other protocol is fine
	parseErr(t, pf(`{"id":"a","proto":"icmp","public_port":8080,"target":"10.77.0.5"}`), "tcp or udp")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":0,"target":"10.77.0.5"}`), "public_port")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":70000,"target":"10.77.0.5"}`), "public_port")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":80,"target_port":70000,"target":"10.77.0.5"}`), "target_port")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":80,"target":"192.168.1.5"}`), "not a tunnel device address")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":80,"target":"10.77.0.1"}`), "not a tunnel device address")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":80,"target":"example.com"}`), "not an IPv4")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":80,"target":"10.77.0.5","sources":["any"]}`), "source")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":80,"target":"10.77.0.5","sources":["zone:x"]}`), "source")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":80,"target":"10.77.0.5","comment":"x\";flush ruleset"}`), "comment")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":80,"target":"10.77.0.5","typo":1}`), "unknown field")
	// the server's own services
	parseErr(t, pf(`{"id":"a","proto":"udp","public_port":53,"target":"10.77.0.5"}`), "DNS")
	parseErr(t, pf(`{"id":"a","proto":"tcp","public_port":53,"target":"10.77.0.5"}`), "DNS")
	parseErr(t, pf(`{"id":"a","proto":"udp","public_port":4436,"target":"10.77.0.5"}`), "stream gateway")
	// forwards need the firewall
	parseErr(t, `{"enabled":false,"port_forwards":[`+ok+`]}`, "switched on")
	parse(t, `{"enabled":false,"port_forwards":[{"id":"a","enabled":false,"proto":"tcp","public_port":8080,"target":"10.77.0.5"}]}`)
}

func TestPortForwardHostReservedPorts(t *testing.T) {
	c := parse(t, `{"enabled":true,"port_forwards":[{"id":"a","enabled":true,"proto":"tcp","public_port":8443,"target":"10.77.0.5"},{"id":"b","enabled":true,"proto":"udp","public_port":9000,"target":"10.77.0.5"}]}`)
	c.ReservedPorts = []ReservedPort{{"tcp", 8443, "the admin portal"}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "admin portal") {
		t.Fatalf("admin portal port must be refused: %v", err)
	}
	c.ReservedPorts = []ReservedPort{{"both", 9000, "the bond transport"}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "bond transport") {
		t.Fatalf("bond port must be refused: %v", err)
	}
	if _, _, err := Render(c, Inputs{}); err == nil {
		t.Fatal("Render must refuse too, so an invalid forward can never reach nft")
	}
}

func TestPortForwardLimits(t *testing.T) {
	var parts []string
	for i := 0; i < MaxPortForwards+1; i++ {
		parts = append(parts, `{"id":"f`+itoa(i)+`","enabled":true,"proto":"tcp","public_port":`+itoa(10000+i)+`,"target":"10.77.0.`+itoa(10+i%200)+`"}`)
	}
	parseErr(t, `{"enabled":true,"port_forwards":[`+strings.Join(parts, ",")+`]}`, "at most 64 port forwards")
	parts = parts[:0]
	for i := 0; i < MaxForwardsPerTarget+1; i++ {
		parts = append(parts, `{"id":"f`+itoa(i)+`","enabled":true,"proto":"tcp","public_port":`+itoa(10000+i)+`,"target":"10.77.0.9"}`)
	}
	parseErr(t, `{"enabled":true,"port_forwards":[`+strings.Join(parts, ",")+`]}`, "to one device")
}
