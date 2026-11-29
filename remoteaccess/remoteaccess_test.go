package remoteaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Dankular/GameBond.Server/firewall"
)

func pub(t *testing.T) string {
	t.Helper()
	_, p, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustParse(t *testing.T, s string) Config {
	t.Helper()
	c, err := Parse(json.RawMessage(s))
	if err != nil {
		t.Fatalf("%v\n%s", err, s)
	}
	return c
}

func parseErr(t *testing.T, s, want string) {
	t.Helper()
	if _, err := Parse(json.RawMessage(s)); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("expected %q for %s, got %v", want, s, err)
	}
}

func TestDefaultIsOff(t *testing.T) {
	for _, raw := range []string{"", "null", "{}"} {
		c, err := Parse(json.RawMessage(raw))
		if err != nil || c.Enabled {
			t.Fatalf("%q must parse as disabled: %+v %v", raw, c, err)
		}
		if c.Subnet != DefaultSubnet || c.ListenPort != DefaultPort || c.Interface != DefaultIface || !c.MasqueradeOn() {
			t.Fatalf("defaults: %+v", c)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	parseErr(t, `{"enabled":true,"typo":1}`, "unknown field")
	parseErr(t, `{"enabled":true}`, "endpoint")
	parseErr(t, `{"enabled":true,"endpoint":"vpn.example.com"}`, "host:port")
	parseErr(t, `{"endpoint":"vpn.example.com:99999"}`, "port")
	parseErr(t, `{"endpoint":"-bad-:51821"}`, "valid name")
	parseErr(t, `{"listen_port":80}`, "listen_port")
	parseErr(t, `{"listen_port":4436}`, "bond ports")
	parseErr(t, `{"interface":"gamebond0"}`, "in use")
	parseErr(t, `{"interface":"1bad"}`, "interface")
	parseErr(t, `{"subnet":"10.78.0.5/24"}`, "subnet")
	parseErr(t, `{"subnet":"8.8.8.0/24"}`, "private")
	parseErr(t, `{"subnet":"10.77.0.0/24"}`, "overlap")
	parseErr(t, `{"subnet":"10.0.0.0/8"}`, "/16 and /29")
	parseErr(t, `{"subnet":"10.78.0.0/31"}`, "/16 and /29")
	parseErr(t, `{"dns":"example.com"}`, "dns")
	parseErr(t, `{"routes":["0.0.0.0/0"]}`, "never carries the internet")
	parseErr(t, `{"routes":["8.8.8.0/24"]}`, "private")
	parseErr(t, `{"enabled":true,"endpoint":"a.example:1"} {}`, "trailing")

	k := pub(t)
	peer := func(extra string) string {
		return fmt.Sprintf(`{"peers":[{"name":"phone","public_key":%q,"address":"10.78.0.2"%s}]}`, k, extra)
	}
	mustParse(t, peer(""))
	mustParse(t, peer(`,"allowed_zones":["lan","gaming"]`))
	parseErr(t, peer(`,"allowed_zones":["Bad Zone"]`), "allowed_zones")
	parseErr(t, peer(`,"allowed_zones":["lan","lan"]`), "allowed_zones")
	parseErr(t, strings.Replace(peer(""), `"phone"`, `"Phone!"`, 1), "name")
	parseErr(t, strings.Replace(peer(""), "10.78.0.2", "10.78.0.1", 1), "server address")
	parseErr(t, strings.Replace(peer(""), "10.78.0.2", "10.78.0.255", 1), "broadcast")
	parseErr(t, strings.Replace(peer(""), "10.78.0.2", "10.78.0.0", 1), "network")
	parseErr(t, strings.Replace(peer(""), "10.78.0.2", "10.79.0.2", 1), "not inside")
	parseErr(t, strings.Replace(peer(""), k, "not-a-key", 1), "public_key")
	parseErr(t, strings.Replace(peer(""), k, strings.Repeat("A", 43)+"=", 1), "all zero")
	dup := fmt.Sprintf(`{"peers":[{"name":"a","public_key":%q,"address":"10.78.0.2"},{"name":"b","public_key":%q,"address":"10.78.0.3"}]}`, k, k)
	parseErr(t, dup, "another peer")
	dupName := fmt.Sprintf(`{"peers":[{"name":"a","public_key":%q,"address":"10.78.0.2"},{"name":"a","public_key":%q,"address":"10.78.0.3"}]}`, k, pub(t))
	parseErr(t, dupName, "used twice")
	dupAddr := fmt.Sprintf(`{"peers":[{"name":"a","public_key":%q,"address":"10.78.0.2"},{"name":"b","public_key":%q,"address":"10.78.0.2"}]}`, k, pub(t))
	parseErr(t, dupAddr, "used twice")
}

func TestAddressAllocation(t *testing.T) {
	c := mustParse(t, `{"subnet":"10.78.0.0/29"}`) // hosts .1 (server) .2 .. .6, .7 broadcast
	var got []string
	for i := 0; i < 5; i++ {
		next, p, err := c.WithPeer(Peer{Name: fmt.Sprintf("p%d", i), PublicKey: pub(t)})
		if err != nil {
			t.Fatalf("peer %d: %v", i, err)
		}
		got = append(got, p.Address)
		c = next
	}
	if strings.Join(got, ",") != "10.78.0.2,10.78.0.3,10.78.0.4,10.78.0.5,10.78.0.6" {
		t.Fatalf("allocation order: %v", got)
	}
	if _, _, err := c.WithPeer(Peer{Name: "full", PublicKey: pub(t)}); err == nil || !strings.Contains(err.Error(), "no free addresses") {
		t.Fatalf("a full subnet must be refused: %v", err)
	}
	// A removed peer's address is reused (lowest free first).
	c, err := c.WithoutPeer("p1")
	if err != nil {
		t.Fatal(err)
	}
	if _, p, err := c.WithPeer(Peer{Name: "again", PublicKey: pub(t)}); err != nil || p.Address != "10.78.0.3" {
		t.Fatalf("freed address not reused: %+v %v", p, err)
	}
	if _, err := c.WithoutPeer("nobody"); err == nil {
		t.Fatal("removing an unknown peer must fail")
	}
	if sp, _ := c.ServerAddr(); sp.String() != "10.78.0.1/29" {
		t.Fatalf("server address %s", sp)
	}
}

func TestRendering(t *testing.T) {
	c := mustParse(t, `{"enabled":true,"endpoint":"vpn.example.com:51821","dns":"10.77.0.1"}`)
	c, p, err := c.WithPeer(Peer{Name: "phone", PublicKey: pub(t), AllowedZones: []string{"lan"}})
	if err != nil {
		t.Fatal(err)
	}
	server := ServerConfig(c, "SERVERPRIV")
	for _, want := range []string{"PrivateKey = SERVERPRIV", "ListenPort = 51821", "PublicKey = " + p.PublicKey, "AllowedIPs = 10.78.0.2/32"} {
		if !strings.Contains(server, want) {
			t.Errorf("server config lacks %q:\n%s", want, server)
		}
	}
	priv, pubKey, _ := GenerateKeyPair()
	text := PeerConfig(c, p, pubKey, priv)
	want := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.78.0.2/32\nDNS = 10.77.0.1\n\n" +
		"[Peer]\nPublicKey = " + pubKey + "\nEndpoint = vpn.example.com:51821\nAllowedIPs = 10.78.0.0/24, 10.77.0.0/24\nPersistentKeepalive = 25\n"
	if text != want {
		t.Fatalf("peer config:\n%s\nwant:\n%s", text, want)
	}
	if strings.Contains(text, "0.0.0.0/0") {
		t.Fatal("the VPN must never route the whole internet")
	}
	if ph := PeerConfig(c, p, pubKey, ""); !strings.Contains(ph, PrivateKeyPlaceholder) {
		t.Fatal("without the key a placeholder is shown")
	}
}

func TestKeys(t *testing.T) {
	priv, p, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := PublicFromPrivate(priv); err != nil || got != p {
		t.Fatalf("derive: %v %v", got, err)
	}
	if err := ValidPublicKey(p); err != nil {
		t.Fatal(err)
	}
	if _, err := PublicFromPrivate("short"); err == nil {
		t.Fatal("a short key must be refused")
	}
}

// fakeRun records commands and fails on demand.
type fakeRun struct {
	cmds  []string
	stdin []string
	links map[string]bool
	fail  string // fail any command containing this text
}

func (f *fakeRun) Run(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	f.stdin = append(f.stdin, stdin)
	if f.fail != "" && strings.Contains(line, f.fail) {
		return nil, errors.New("boom " + stdin)
	}
	if f.links == nil {
		f.links = map[string]bool{}
	}
	switch {
	case strings.HasPrefix(line, "ip link show"):
		if !f.links[args[3]] {
			return nil, errors.New("Device does not exist")
		}
	case strings.HasPrefix(line, "ip link add"):
		f.links[args[2]] = true
	case strings.HasPrefix(line, "ip link del"):
		delete(f.links, args[2])
	}
	return nil, nil
}

type fakeFW struct {
	zones   []string
	remote  *firewall.Remote
	applied int
	fail    bool
}

func (f *fakeFW) ApplyRemote(_ context.Context, r *firewall.Remote) error {
	if f.fail {
		return errors.New("firewall refused")
	}
	f.remote, f.applied = r, f.applied+1
	return nil
}
func (f *fakeFW) Zones() []string { return f.zones }

func newTestManager(t *testing.T) (*Manager, *fakeFW, *fakeRun, string) {
	t.Helper()
	fw, run := &fakeFW{zones: []string{"lan", "gaming"}}, &fakeRun{}
	keyFile := filepath.Join(t.TempDir(), "sub", "server.key")
	return New(fw, run), fw, run, keyFile
}

func section(keyFile string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"enabled":true,"endpoint":"vpn.example.com:51821","private_key_file":%q}`, keyFile))
}

func TestManagerDisabledDoesNothing(t *testing.T) {
	m, fw, run, _ := newTestManager(t)
	if _, err := m.Apply(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(run.cmds) != 0 || fw.applied != 0 {
		t.Fatalf("off must touch nothing: %v, firewall applied %d times", run.cmds, fw.applied)
	}
}

func TestManagerApplyAndPeers(t *testing.T) {
	m, fw, run, keyFile := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Apply(ctx, section(keyFile)); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(keyFile); err != nil || st.Size() == 0 {
		t.Fatalf("server key not created: %v", err)
	}
	if fw.remote == nil || fw.remote.Iface != "gbra0" {
		t.Fatal("the firewall zone was not installed")
	}
	res, sec, err := m.AddPeer(ctx, "phone", "", []string{"lan"})
	if err != nil {
		t.Fatal(err)
	}
	if res.PrivateKey == "" || !strings.Contains(res.Config, res.PrivateKey) || res.Peer.Address != "10.78.0.2" {
		t.Fatalf("generated peer: %+v", res)
	}
	// Never stored: not in the section to save, not in the live config, not in the overview.
	for name, blob := range map[string]string{"section": string(sec), "overview": fmt.Sprint(m.Overview(ctx))} {
		if strings.Contains(blob, res.PrivateKey) {
			t.Fatalf("the peer private key leaked into the %s", name)
		}
	}
	if b, _ := json.Marshal(m.Config()); strings.Contains(string(b), res.PrivateKey) {
		t.Fatal("the peer private key was stored")
	}
	if len(fw.remote.Peers) != 1 || fw.remote.Peers[0].Zones[0] != "lan" {
		t.Fatalf("firewall peers: %+v", fw.remote.Peers)
	}
	// A stored peer's config download has a placeholder, and a wrong key is refused.
	text, err := m.PeerConfig("phone", "")
	if err != nil || !strings.Contains(text, PrivateKeyPlaceholder) {
		t.Fatalf("%v %s", err, text)
	}
	if got, err := m.PeerConfig("phone", res.PrivateKey); err != nil || !strings.Contains(got, res.PrivateKey) {
		t.Fatalf("with the right key: %v", err)
	}
	other, _, _ := GenerateKeyPair()
	if _, err := m.PeerConfig("phone", other); err == nil {
		t.Fatal("a private key from another peer must be refused")
	}
	// A peer that supplies its own public key gets no private key at all.
	res2, _, err := m.AddPeer(ctx, "laptop", pub(t), nil)
	if err != nil || res2.PrivateKey != "" || res2.Peer.Address != "10.78.0.3" {
		t.Fatalf("supplied key: %+v %v", res2, err)
	}
	// The server key reached wg through stdin, not through argv.
	keyData, _ := os.ReadFile(keyFile)
	serverPriv := strings.TrimSpace(string(keyData))
	for _, c := range run.cmds {
		if strings.Contains(c, serverPriv) || strings.Contains(c, res.PrivateKey) {
			t.Fatalf("a private key appeared on a command line: %s", c)
		}
	}
	if _, err := m.RemovePeer(ctx, "phone"); err != nil {
		t.Fatal(err)
	}
	if len(fw.remote.Peers) != 1 {
		t.Fatalf("removal not applied: %+v", fw.remote.Peers)
	}
	// Turning it off removes the zone and the interface.
	if _, err := m.Apply(ctx, json.RawMessage(`{"enabled":false}`)); err != nil {
		t.Fatal(err)
	}
	if fw.remote != nil || run.links["gbra0"] {
		t.Fatalf("off must remove the zone and the interface: %+v %v", fw.remote, run.links)
	}
}

func TestManagerIsAllOrNone(t *testing.T) {
	m, fw, run, keyFile := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Apply(ctx, section(keyFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.AddPeer(ctx, "phone", pub(t), nil); err != nil {
		t.Fatal(err)
	}
	before := m.Config()
	beforeRemote := fw.remote

	// An interface failure rolls the firewall zone back and keeps the old configuration.
	run.fail = "wg syncconf"
	kd, _ := os.ReadFile(keyFile)
	if _, _, err := m.AddPeer(ctx, "tablet", pub(t), nil); err == nil || strings.Contains(err.Error(), strings.TrimSpace(string(kd))) {
		t.Fatalf("expected a scrubbed failure, got %v", err)
	}
	run.fail = ""
	if len(m.Config().Peers) != len(before.Peers) || fw.remote != beforeRemote && len(fw.remote.Peers) != 1 {
		t.Fatalf("a failed apply must change nothing: %+v / %+v", m.Config().Peers, fw.remote)
	}
	// A firewall refusal leaves the interface alone.
	fw.fail = true
	cmdsBefore := len(run.cmds)
	if _, err := m.RemovePeer(ctx, "phone"); err == nil {
		t.Fatal("expected a firewall failure")
	}
	fw.fail = false
	if len(run.cmds) != cmdsBefore || len(m.Config().Peers) != 1 {
		t.Fatal("the interface was touched although the firewall refused")
	}
	// An unknown zone is refused before anything is applied.
	applied := fw.applied
	if _, _, err := m.AddPeer(ctx, "ghost", pub(t), []string{"nosuchzone"}); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("unknown zone: %v", err)
	}
	if fw.applied != applied {
		t.Fatal("the firewall was changed for an invalid peer")
	}
	// A first-time failure removes the interface it created.
	m2, _, run2, key2 := newTestManager(t)
	run2.fail = "ip address replace"
	if _, err := m2.Apply(ctx, section(key2)); err == nil {
		t.Fatal("expected failure")
	}
	if run2.links["gbra0"] {
		t.Fatal("a half-created interface was left behind")
	}
}

func TestManagerNeedsEndpointForPeers(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	if _, _, err := m.AddPeer(context.Background(), "phone", "", nil); err == nil || !strings.Contains(err.Error(), "endpoint") {
		t.Fatalf("%v", err)
	}
}

// Root-only behaviour (a real WireGuard interface, nft and routing) is not covered here: it needs namespaces like
// firewall/ns_test.go. The packet-level policy is covered by the rendered-ruleset tests in the firewall package.
