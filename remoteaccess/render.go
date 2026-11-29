package remoteaccess

import (
	"fmt"
	"strings"
)

// PrivateKeyPlaceholder stands in for a peer's private key in a config the server renders after the fact: the
// server does not have it.
const PrivateKeyPlaceholder = "<PASTE-PEER-PRIVATE-KEY>"

// ServerConfig renders what `wg syncconf` takes: the server's interface and every peer. It contains the server
// private key, so it is fed through stdin and never written to disk or logged.
func ServerConfig(c Config, serverPrivate string) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", serverPrivate)
	fmt.Fprintf(&b, "ListenPort = %d\n", c.ListenPort)
	for _, p := range c.Peers {
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "# %s\n", p.Name)
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		fmt.Fprintf(&b, "AllowedIPs = %s/32\n", p.Address)
	}
	return b.String()
}

// PeerConfig renders the config text a peer imports (paste it, or turn it into a QR code: the WireGuard mobile apps
// scan exactly this text). privateKey is the peer's private key, or empty to leave a placeholder; the server never
// stores it.
func PeerConfig(c Config, p Peer, serverPublic, privateKey string) string {
	if privateKey == "" {
		privateKey = PrivateKeyPlaceholder
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", privateKey)
	// /32: the peer's own address; the subnet and LAN arrive through AllowedIPs below.
	fmt.Fprintf(&b, "Address = %s/32\n", p.Address)
	if c.DNS != "" {
		fmt.Fprintf(&b, "DNS = %s\n", c.DNS)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", serverPublic)
	fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	routes := append([]string{c.Subnet}, c.Routes...)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(dedupe(routes), ", "))
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", DefaultKeepalive)
	return b.String()
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
