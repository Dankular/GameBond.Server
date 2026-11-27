package edge

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Dankular/GameBond.Core/bond"
)

func authoritativeFixture(hosts []map[string]any, extra map[string]any) map[string]any {
	input := configFixture()
	bridge := map[string]any{
		"address": "10.78.0.1/24", "dhcp_start": "10.78.0.100", "dhcp_end": "10.78.0.150", "dns": []string{"1.1.1.1", "9.9.9.9"},
		"client_authoritative": true,
	}
	if hosts != nil {
		bridge["hosts"] = hosts
	}
	for k, v := range extra {
		bridge[k] = v
	}
	input["l2"] = map[string]any{"enabled": true, "segment_id": "venue-1", "bridge": bridge}
	input["provisioning"] = map[string]any{"revision": 10, "topology_id": "t", "segment_id": "venue-1", "exit_id": "e", "mode": "primary",
		"dhcp_authority_id": "e", "link": map[string]any{"client_address": "10.78.0.2/24", "exit_address": "10.78.0.1", "mtu": 1400}}
	return input
}

func captureSegmentWarnings(t *testing.T) *[]string {
	t.Helper()
	var warnings []string
	previous := segmentStateWarn
	segmentStateWarn = func(msg string) { warnings = append(warnings, msg) }
	t.Cleanup(func() { segmentStateWarn = previous })
	return &warnings
}

func writeSegmentState(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestClientAuthoritativeDoesNotNeedHostsAndAdvertisesListedOnes(t *testing.T) {
	_, options, _, _, err := DecodeConfig(mustJSON(authoritativeFixture(nil, nil)))
	if err != nil || len(options.GatewayProvisioning.ClientHosts) != 0 {
		t.Fatalf("authoritative without hosts: %v %+v", err, options.GatewayProvisioning)
	}
	// A listed host is advertised whether or not it carries client_dhcp, and client_dhcp is not an error.
	hosts := []map[string]any{
		{"mac": "02:11:22:33:44:55", "ip": "10.78.0.50", "name": "ps5", "client_dhcp": true},
		{"mac": "9e:b8:14:e2:7d:98", "ip": "10.78.0.51", "name": "laptop"},
	}
	_, options, _, _, err = DecodeConfig(mustJSON(authoritativeFixture(hosts, nil)))
	if err != nil {
		t.Fatal(err)
	}
	p := options.GatewayProvisioning
	if len(p.ClientHosts) != 2 || p.ClientHosts[1] != (bond.GatewayClientHost{MAC: "9e:b8:14:e2:7d:98", IP: "10.78.0.51", Name: "laptop"}) || len(p.ClientDNS) != 2 {
		t.Fatalf("listed hosts were not advertised: %+v", p)
	}
}

func TestClientAuthoritativeRequiresPrimaryProvisioning(t *testing.T) {
	input := authoritativeFixture(nil, nil)
	delete(input, "provisioning")
	_, _, _, _, err := DecodeConfig(mustJSON(input))
	if err == nil || !strings.Contains(err.Error(), "client_authoritative requires primary gateway provisioning") {
		t.Fatalf("client_authoritative without primary provisioning: %v", err)
	}
	input = authoritativeFixture(nil, map[string]any{"client_authoritative": false, "segment_state_file": "/x"})
	if _, _, _, _, err = DecodeConfig(mustJSON(input)); err == nil || !strings.Contains(err.Error(), "segment_state_file requires") {
		t.Fatalf("segment_state_file without client_authoritative: %v", err)
	}
}

func TestSegmentStateMergeKeepsExplicitHostsOnConflict(t *testing.T) {
	warnings := captureSegmentWarnings(t)
	path := filepath.Join(t.TempDir(), "segment-state.json")
	writeSegmentState(t, path, `{"version":1,"segment_id":"venue-1","revision":7,"devices":[{"mac":"02:aa:aa:aa:aa:aa","ip":"10.78.0.120"}],"dhcp":{"range":"x"},
		"reservations":[
		 {"mac":"02:11:22:33:44:55","ip":"10.78.0.60","name":"override-attempt"},
		 {"mac":"02:99:99:99:99:99","ip":"10.78.0.50","name":"ip-clash"},
		 {"mac":"02:77:77:77:77:77","ip":"10.78.0.61","name":"has space"},
		 {"mac":"not-a-mac","ip":"10.78.0.62"},
		 {"mac":"02:88:88:88:88:88","ip":"192.168.9.9"}]}`)
	hosts := []map[string]any{{"mac": "02:11:22:33:44:55", "ip": "10.78.0.50", "name": "ps5"}}
	_, options, _, _, err := DecodeConfig(mustJSON(authoritativeFixture(hosts, map[string]any{"segment_state_file": path})))
	if err != nil {
		t.Fatal(err)
	}
	p := options.GatewayProvisioning
	want := []bond.GatewayClientHost{
		{MAC: "02:11:22:33:44:55", IP: "10.78.0.50", Name: "ps5"},
		{MAC: "02:77:77:77:77:77", IP: "10.78.0.61", Name: "has-space"},
	}
	if !reflect.DeepEqual(p.ClientHosts, want) {
		t.Fatalf("merge precedence wrong: %+v", p.ClientHosts)
	}
	if p.Revision != 17 {
		t.Fatalf("provisioning revision should carry the segment revision (10+7), got %d", p.Revision)
	}
	if revision, loaded := SegmentStateRevision(path); !loaded || revision != 7 {
		t.Fatalf("revision not exposed: %d %v", revision, loaded)
	}
	if len(*warnings) != 2 {
		t.Fatalf("expected warnings for the bad mac and the out-of-subnet address only: %q", *warnings)
	}
}

func TestBadOrStaleSegmentStateIsIgnored(t *testing.T) {
	warnings := captureSegmentWarnings(t)
	path := filepath.Join(t.TempDir(), "segment-state.json")
	decode := func() *bond.GatewayProvisioning {
		t.Helper()
		_, options, _, _, err := DecodeConfig(mustJSON(authoritativeFixture(nil, map[string]any{"segment_state_file": path})))
		if err != nil {
			t.Fatalf("a bad segment-state file must never fail the config: %v", err)
		}
		return options.GatewayProvisioning
	}
	good := func(revision, ip string) string {
		return `{"version":1,"segment_id":"venue-1","revision":` + revision + `,"reservations":[{"mac":"02:55:55:55:55:55","ip":"` + ip + `","name":"a"}]}`
	}
	if p := decode(); len(p.ClientHosts) != 0 || p.Revision != 10 { // missing file
		t.Fatalf("missing file changed the advertisement: %+v", p)
	}
	writeSegmentState(t, path, good("5", "10.78.0.70"))
	if p := decode(); len(p.ClientHosts) != 1 || p.ClientHosts[0].IP != "10.78.0.70" || p.Revision != 15 {
		t.Fatalf("good file not applied: %+v", p)
	}
	for name, body := range map[string]string{
		"invalid json":   `{"version":1,`,
		"old version":    `{"version":2,"segment_id":"venue-1","revision":99}`,
		"other segment":  `{"version":1,"segment_id":"elsewhere","revision":99,"reservations":[{"mac":"02:55:55:55:55:56","ip":"10.78.0.71"}]}`,
		"older revision": good("4", "10.78.0.72"),
	} {
		before := len(*warnings)
		writeSegmentState(t, path, body)
		p := decode()
		if len(p.ClientHosts) != 1 || p.ClientHosts[0].IP != "10.78.0.70" || p.Revision != 15 {
			t.Fatalf("%s: last good state was not kept: %+v", name, p)
		}
		if len(*warnings) == before {
			t.Fatalf("%s: no warning was logged", name)
		}
	}
}

func TestSegmentStateReloadRaisesRevisionWithoutRestartOrRoleChange(t *testing.T) {
	captureSegmentWarnings(t)
	path := filepath.Join(t.TempDir(), "segment-state.json")
	writeSegmentState(t, path, `{"version":1,"segment_id":"venue-1","revision":1,"reservations":[{"mac":"02:55:55:55:55:55","ip":"10.78.0.70"}]}`)
	raw := mustJSON(authoritativeFixture(nil, map[string]any{"segment_state_file": path}))
	first, _, _, _, err := DecodeConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	writeSegmentState(t, path, `{"version":1,"segment_id":"venue-1","revision":2,"reservations":[{"mac":"02:55:55:55:55:55","ip":"10.78.0.70"},{"mac":"02:55:55:55:55:56","ip":"10.78.0.71"}]}`)
	second, _, _, _, err := DecodeConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	a, b := first.Provisioning, second.Provisioning
	if b.Revision <= a.Revision || len(b.ClientHosts) != 2 {
		t.Fatalf("reload did not advance the advertisement: %d -> %d, %+v", a.Revision, b.Revision, b.ClientHosts)
	}
	// Everything the control loop restarts on is unchanged: role, link, attachment and the bridge settings.
	if a.Mode != b.Mode || a.Link != b.Link || first.L2.SegmentID != second.L2.SegmentID || !reflect.DeepEqual(first.L2.Bridge, second.L2.Bridge) {
		t.Fatal("a new segment-state file changed something that needs a restart")
	}
}
