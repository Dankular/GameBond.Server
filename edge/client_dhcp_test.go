package edge

import (
	"testing"

	"github.com/Dankular/GameBond.Core/bond"
)

func clientDHCPFixture(host map[string]any) map[string]any {
	input := configFixture()
	input["l2"] = map[string]any{"enabled": true, "segment_id": "venue-1", "bridge": map[string]any{
		"address": "10.78.0.1/24", "dhcp_start": "10.78.0.100", "dhcp_end": "10.78.0.150", "dns": []string{"1.1.1.1", "9.9.9.9"},
		"hosts": []map[string]any{host},
	}}
	input["provisioning"] = map[string]any{"revision": 1, "topology_id": "t", "segment_id": "venue-1", "exit_id": "e", "mode": "primary",
		"dhcp_authority_id": "e", "link": map[string]any{"client_address": "10.78.0.2/24", "exit_address": "10.78.0.1", "mtu": 1400}}
	return input
}

func TestClientDHCPHostIsAdvertisedInProvisioning(t *testing.T) {
	input := clientDHCPFixture(map[string]any{"mac": "02:11:22:33:44:55", "ip": "10.78.0.50", "name": "ps5", "client_dhcp": true})
	_, options, _, _, err := DecodeConfig(mustJSON(input))
	if err != nil {
		t.Fatal(err)
	}
	p := options.GatewayProvisioning
	if p == nil || len(p.ClientHosts) != 1 || p.ClientHosts[0] != (bond.GatewayClientHost{MAC: "02:11:22:33:44:55", IP: "10.78.0.50", Name: "ps5"}) ||
		len(p.ClientDNS) != 2 || p.ClientDNS[0] != "1.1.1.1" {
		t.Fatalf("provisioning did not carry the client-served host: %+v", p)
	}
}

func TestHostWithoutClientDHCPLeavesProvisioningUnchanged(t *testing.T) {
	input := clientDHCPFixture(map[string]any{"mac": "02:11:22:33:44:55", "ip": "10.78.0.50", "name": "ps5"})
	_, options, _, _, err := DecodeConfig(mustJSON(input))
	if err != nil || len(options.GatewayProvisioning.ClientHosts) != 0 || len(options.GatewayProvisioning.ClientDNS) != 0 {
		t.Fatalf("an ordinary fixed host must not change the provisioning: %v %+v", err, options.GatewayProvisioning)
	}
}

func TestClientDHCPRequiresPrimaryProvisioning(t *testing.T) {
	input := clientDHCPFixture(map[string]any{"mac": "02:11:22:33:44:55", "ip": "10.78.0.50", "client_dhcp": true})
	delete(input, "provisioning")
	if _, _, _, _, err := DecodeConfig(mustJSON(input)); err == nil {
		t.Fatal("client_dhcp without primary gateway provisioning was accepted")
	}
}
