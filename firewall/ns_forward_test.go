//go:build linux

package firewall

import (
	"context"
	"testing"
)

// Root-only: needs ip, nft and python3 (see needTools); skips otherwise.
func TestPortForwardInRealNamespaces(t *testing.T) {
	buildTopology(t)
	m := NewManager(nsRunner{})
	const pub = "198.51.100.2" // the server's public address; T (198.51.100.1) plays the internet
	const t1 = "198.51.100.1"
	expect(t, "before: T -> server:8080 has nothing behind it", connects(t, "T", t1, pub, 8080), false)

	apply(t, m, `{"enabled":true,"default_inbound":"deny","port_forwards":[
	  {"id":"web","enabled":true,"proto":"tcp","public_port":8080,"target":"10.77.0.3","target_port":6000},
	  {"id":"only-other","enabled":true,"proto":"tcp","public_port":8081,"target":"10.77.0.3","target_port":6000,"sources":["203.0.113.0/24"]}]}`)
	expect(t, "T -> server:8080 reaches D1:6000 through the forward", connects(t, "T", t1, pub, 8080), true)
	expect(t, "T -> server:8082 has no forward and default inbound is deny", connects(t, "T", t1, pub, 8082), false)
	expect(t, "T -> server:8081 is limited to other sources", connects(t, "T", t1, pub, 8081), false)
	st := m.Status(context.Background())
	if st.Counters["pf_web"].Packets == 0 || st.Counters["pfa_web"].Packets == 0 {
		t.Errorf("forward counters must show traffic: %+v", st.Counters)
	}

	// An explicit deny rule beats the forward, and removing the forward closes the port.
	apply(t, m, `{"enabled":true,"rules":[{"id":"nope","enabled":true,"action":"deny","direction":"inbound","source":"198.51.100.1"}],
	  "port_forwards":[{"id":"web","enabled":true,"proto":"tcp","public_port":8080,"target":"10.77.0.3","target_port":6000}]}`)
	expect(t, "deny rule wins over the forward", connects(t, "T", t1, pub, 8080), false)
	apply(t, m, `{"enabled":true}`)
	expect(t, "forward removed", connects(t, "T", t1, pub, 8080), false)
	apply(t, m, `{"enabled":true,"port_forwards":[{"id":"web","enabled":true,"proto":"tcp","public_port":8080,"target":"10.77.0.3","target_port":6000}]}`)
	expect(t, "forward back", connects(t, "T", t1, pub, 8080), true)

	// An invalid forward is refused before nft is touched, and the previous ruleset stays in force.
	bad := parse(t, `{"enabled":true}`)
	bad.PortForwards = []PortForward{{ID: "x", Enabled: true, Proto: "tcp", PublicPort: 53, Target: "10.77.0.3"}}
	if err := m.Apply(context.Background(), bad); err == nil {
		t.Fatal("a forward on the DNS port must be refused")
	}
	expect(t, "previous ruleset still in force", connects(t, "T", t1, pub, 8080), true)
}
