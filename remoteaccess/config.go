// Package remoteaccess is an optional road-warrior WireGuard VPN: a phone or laptop connects to the exit and
// reaches the LAN behind it. It is off unless the server config has a "remote_access" section with
// "enabled": true.
//
// Peers are a firewall zone (firewall.Remote): by default they reach the tunnel LAN only, never the exit host and
// never the internet through the exit, and your firewall rules can match them ("direction": "remote",
// "zone:vpn"). The server stores only each peer's public key; a peer's private key exists once, in the response
// that created it (or never reaches the server at all when the peer supplies its own public key).
//
// This package has its own WireGuard interface and does not touch the bond tunnel, the backbone mesh or the
// exit's other interfaces.
package remoteaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	MaxPeers         = 64
	MaxPeerZones     = 8
	MaxRoutes        = 8
	DefaultIface     = "gbra0"
	DefaultPort      = 51821
	DefaultSubnet    = "10.78.0.0/24"
	DefaultKeyFile   = "/var/lib/gamebond-remoteaccess/server.key"
	DefaultKeepalive = 25
)

// DefaultRoutes is what a peer sends into the tunnel: the LAN behind the exit, never the whole internet.
var DefaultRoutes = []string{"10.77.0.0/24"}

// Config is the "remote_access" section of the server configuration.
type Config struct {
	Enabled bool `json:"enabled"`
	// Interface is the WireGuard interface this package owns.
	Interface string `json:"interface"`
	// ListenPort is the UDP port the exit listens on. It must be reachable from the internet (forward it, or open
	// it in the provider's firewall) for peers to connect; nothing here opens it for you.
	ListenPort int `json:"listen_port"`
	// Endpoint is the public host:port peers connect to (given to peers in their config). Required when enabled.
	Endpoint string `json:"endpoint"`
	// Subnet is the dedicated VPN network. The server takes its first host; peers get the rest.
	Subnet string `json:"subnet"`
	// PrivateKeyFile holds the server's WireGuard private key (created on first use, mode 0600).
	PrivateKeyFile string `json:"private_key_file"`
	// DNS is optional: the resolver written into peer configs (for example the exit's filtering DNS on 10.77.0.1).
	DNS string `json:"dns"`
	// Routes is what peers send through the VPN (their AllowedIPs). Default: the tunnel LAN, 10.77.0.0/24.
	Routes []string `json:"routes"`
	// Masquerade (default true) hides the VPN subnet behind the server's tunnel address, because LAN devices have
	// no route back to the VPN subnet.
	Masquerade *bool  `json:"masquerade,omitempty"`
	Peers      []Peer `json:"peers"`
}

// Peer is one remote device. Only its public key is stored.
type Peer struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	// Address is the peer's address in Subnet (assigned when left empty).
	Address string `json:"address"`
	// AllowedZones limits the peer to these firewall zones. Empty: the whole LAN.
	AllowedZones []string `json:"allowed_zones"`
}

var (
	ifacePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)
	namePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,23}$`)
	zonePattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,23}$`)
	hostPattern  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?$`)
)

// Parse decodes and validates the section. Unknown keys are refused, so a typo cannot silently leave something
// open. An absent or null section is the default: off.
func Parse(raw json.RawMessage) (Config, error) {
	var c Config
	t := bytes.TrimSpace(raw)
	if len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return c, fmt.Errorf("remote_access: %w", err)
		}
		var extra any
		if dec.Decode(&extra) == nil {
			return c, errors.New("remote_access: trailing data")
		}
	}
	c = c.Normalised()
	return c, c.Validate()
}

// Normalised fills defaults. It never changes what a configured value means.
func (c Config) Normalised() Config {
	if c.Interface == "" {
		c.Interface = DefaultIface
	}
	if c.ListenPort == 0 {
		c.ListenPort = DefaultPort
	}
	if c.Subnet == "" {
		c.Subnet = DefaultSubnet
	}
	if c.PrivateKeyFile == "" {
		c.PrivateKeyFile = DefaultKeyFile
	}
	if len(c.Routes) == 0 {
		c.Routes = append([]string(nil), DefaultRoutes...)
	}
	if c.Peers == nil {
		c.Peers = []Peer{}
	}
	peers := make([]Peer, len(c.Peers))
	copy(peers, c.Peers)
	for i := range peers {
		if peers[i].AllowedZones == nil {
			peers[i].AllowedZones = []string{}
		}
	}
	c.Peers = peers
	return c
}

// MasqueradeOn reports whether the VPN subnet is hidden behind the server's tunnel address (default yes).
func (c Config) MasqueradeOn() bool { return c.Masquerade == nil || *c.Masquerade }

// JSON is the section with every default filled in, ready to be stored in the config file.
func (c Config) JSON() json.RawMessage {
	b, _ := json.Marshal(c.Normalised())
	return b
}

// ServerAddr is the server's address on the VPN: the first host of the subnet.
func (c Config) ServerAddr() (netip.Prefix, error) {
	p, err := netip.ParsePrefix(c.Subnet)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(p.Addr().Next(), p.Bits()), nil
}

var tunnelNet = netip.MustParsePrefix("10.77.0.0/24")

// Validate checks every field. Peers are checked even while remote access is off, so a saved list is always sound.
func (c Config) Validate() error {
	if !ifacePattern.MatchString(c.Interface) {
		return errors.New("remote_access: interface must be 1 to 15 letters, digits, . _ - starting with a letter")
	}
	if c.Interface == "gamebond0" || c.Interface == "lo" {
		return fmt.Errorf("remote_access: interface %q is in use by something else", c.Interface)
	}
	if c.ListenPort < 1024 || c.ListenPort > 65535 {
		return errors.New("remote_access: listen_port must be 1024 to 65535")
	}
	if c.ListenPort == 4433 || c.ListenPort == 4436 {
		return errors.New("remote_access: listen_port collides with the bond ports (4433, 4436)")
	}
	subnet, err := netip.ParsePrefix(c.Subnet)
	if err != nil || !subnet.Addr().Is4() || subnet.Masked() != subnet {
		return fmt.Errorf("remote_access: subnet %q must be an IPv4 network such as %s", c.Subnet, DefaultSubnet)
	}
	if subnet.Bits() < 16 || subnet.Bits() > 29 {
		return errors.New("remote_access: subnet must be between /16 and /29")
	}
	if !subnet.Addr().IsPrivate() {
		return errors.New("remote_access: subnet must be a private (RFC 1918) network")
	}
	if subnet.Overlaps(tunnelNet) {
		return errors.New("remote_access: subnet must not overlap the tunnel network 10.77.0.0/24")
	}
	if c.PrivateKeyFile == "" || strings.ContainsAny(c.PrivateKeyFile, "\x00\n\r") {
		return errors.New("remote_access: private_key_file is not a usable path")
	}
	if c.DNS != "" {
		if a, err := netip.ParseAddr(c.DNS); err != nil || !a.Is4() {
			return errors.New("remote_access: dns must be an IPv4 address")
		}
	}
	if c.Enabled {
		if err := validEndpoint(c.Endpoint); err != nil {
			return err
		}
	} else if c.Endpoint != "" {
		if err := validEndpoint(c.Endpoint); err != nil {
			return err
		}
	}
	if len(c.Routes) > MaxRoutes {
		return fmt.Errorf("remote_access: at most %d routes", MaxRoutes)
	}
	for _, r := range c.Routes {
		p, err := netip.ParsePrefix(r)
		if err != nil || !p.Addr().Is4() || p.Masked() != p {
			return fmt.Errorf("remote_access: route %q must be an IPv4 network such as 10.77.0.0/24", r)
		}
		if p.Bits() < 8 || !p.Addr().IsPrivate() {
			return fmt.Errorf("remote_access: route %q must be a private network of /8 or smaller; the VPN never carries the internet", r)
		}
	}
	if len(c.Peers) > MaxPeers {
		return fmt.Errorf("remote_access: at most %d peers", MaxPeers)
	}
	server := subnet.Addr().Next()
	names, keys, addrs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, p := range c.Peers {
		at := fmt.Sprintf("remote_access: peer %d", i+1)
		if !namePattern.MatchString(p.Name) {
			return fmt.Errorf("%s: name %q must be 1 to 24 lowercase letters, digits, hyphens or underscores", at, p.Name)
		}
		if names[p.Name] {
			return fmt.Errorf("%s: name %q is used twice", at, p.Name)
		}
		names[p.Name] = true
		if err := ValidPublicKey(p.PublicKey); err != nil {
			return fmt.Errorf("%s (%s): %w", at, p.Name, err)
		}
		if keys[p.PublicKey] {
			return fmt.Errorf("%s (%s): public key is used by another peer", at, p.Name)
		}
		keys[p.PublicKey] = true
		a, err := netip.ParseAddr(p.Address)
		if err != nil || !a.Is4() || a.String() != p.Address || !subnet.Contains(a) {
			return fmt.Errorf("%s (%s): address %q is not inside %s", at, p.Name, p.Address, subnet)
		}
		if a == subnet.Addr() || a == lastAddr(subnet) || a == server {
			return fmt.Errorf("%s (%s): address %s is the network, broadcast or server address", at, p.Name, p.Address)
		}
		if addrs[p.Address] {
			return fmt.Errorf("%s (%s): address %s is used twice", at, p.Name, p.Address)
		}
		addrs[p.Address] = true
		if len(p.AllowedZones) > MaxPeerZones {
			return fmt.Errorf("%s (%s): at most %d allowed zones", at, p.Name, MaxPeerZones)
		}
		seen := map[string]bool{}
		for _, z := range p.AllowedZones {
			if !zonePattern.MatchString(z) || seen[z] {
				return fmt.Errorf("%s (%s): allowed_zones must be unique firewall zone names", at, p.Name)
			}
			seen[z] = true
		}
	}
	return nil
}

func validEndpoint(e string) error {
	host, port, err := net.SplitHostPort(e)
	if err != nil || host == "" {
		return errors.New("remote_access: endpoint must be host:port (the public address peers connect to)")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("remote_access: endpoint port must be 1 to 65535")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() {
			return errors.New("remote_access: endpoint must be an IPv4 address or a host name")
		}
		return nil
	}
	if !hostPattern.MatchString(host) {
		return errors.New("remote_access: endpoint host is not a valid name")
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := 32 - p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << host) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// AllocateAddress returns the lowest free peer address in the subnet.
func (c Config) AllocateAddress() (string, error) {
	subnet, err := netip.ParsePrefix(c.Subnet)
	if err != nil {
		return "", err
	}
	used := map[netip.Addr]bool{subnet.Addr(): true, subnet.Addr().Next(): true, lastAddr(subnet): true}
	for _, p := range c.Peers {
		if a, err := netip.ParseAddr(p.Address); err == nil {
			used[a] = true
		}
	}
	for a := subnet.Addr().Next().Next(); subnet.Contains(a); a = a.Next() {
		if !used[a] {
			return a.String(), nil
		}
	}
	return "", errors.New("remote_access: the VPN subnet has no free addresses")
}

// WithPeer returns the configuration with a peer added (address assigned when empty) and revalidated. The zones
// are firewall zone names; whether they exist is checked when the firewall applies.
func (c Config) WithPeer(p Peer) (Config, Peer, error) {
	c = c.Normalised()
	if p.Address == "" {
		a, err := c.AllocateAddress()
		if err != nil {
			return c, p, err
		}
		p.Address = a
	}
	if p.AllowedZones == nil {
		p.AllowedZones = []string{}
	}
	next := c
	next.Peers = append(append([]Peer(nil), c.Peers...), p)
	if err := next.Validate(); err != nil {
		return c, p, err
	}
	return next, p, nil
}

// WithoutPeer returns the configuration with the named peer removed.
func (c Config) WithoutPeer(name string) (Config, error) {
	c = c.Normalised()
	out := make([]Peer, 0, len(c.Peers))
	found := false
	for _, p := range c.Peers {
		if p.Name == name {
			found = true
			continue
		}
		out = append(out, p)
	}
	if !found {
		return c, fmt.Errorf("remote_access: no peer named %q", name)
	}
	c.Peers = out
	return c, nil
}

// Peer finds a peer by name.
func (c Config) Peer(name string) (Peer, bool) {
	for _, p := range c.Peers {
		if p.Name == name {
			return p, true
		}
	}
	return Peer{}, false
}
