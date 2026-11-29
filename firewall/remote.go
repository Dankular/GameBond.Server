package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
)

// RemoteZone is the reserved zone name for remote-access VPN peers. Rules can use "zone:vpn" and the "remote"
// direction (traffic arriving from a VPN peer).
const RemoteZone = "vpn"

// DefaultRemoteIface is used in rules when remote access is off, so a "remote" rule is harmless but still valid.
const DefaultRemoteIface = "gbra0"

var remoteIfacePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)

// Remote describes the remote-access VPN to the firewall: one WireGuard interface, its subnet and its peers.
// By default peers may open connections to the tunnel LAN only; the exit host and the internet are denied.
type Remote struct {
	Iface      string
	Subnet     netip.Prefix
	Masquerade bool
	Peers      []RemotePeer
}

// RemotePeer is one VPN peer. Zones, when set, limits it to those firewall zones.
type RemotePeer struct {
	Address string
	Zones   []string
}

func (r *Remote) validate(c Config) error {
	if !remoteIfacePattern.MatchString(r.Iface) {
		return fmt.Errorf("firewall: remote access interface %q is not a valid name", r.Iface)
	}
	if !r.Subnet.IsValid() || !r.Subnet.Addr().Is4() {
		return errors.New("firewall: remote access subnet must be an IPv4 network")
	}
	zones := map[string]bool{}
	for _, z := range c.Zones {
		zones[z.Name] = true
	}
	for _, p := range r.Peers {
		a, err := netip.ParseAddr(p.Address)
		if err != nil || !a.Is4() || !r.Subnet.Contains(a) {
			return fmt.Errorf("firewall: remote access peer address %q is not inside %s", p.Address, r.Subnet)
		}
		for _, z := range p.Zones {
			if !zones[z] {
				return fmt.Errorf("firewall: remote access peer %s names zone %q, which does not exist", p.Address, z)
			}
		}
	}
	return nil
}

// ApplyRemote installs the firewall with the given remote-access zone (nil removes it), all or none: if nftables
// refuses the script, the previous rules and the previous zone stay in force. The firewall must be enabled.
func (m *Manager) ApplyRemote(ctx context.Context, r *Remote) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r != nil && (!m.applied || !m.cfg.Enabled) {
		return errors.New("remote access needs the firewall switched on: VPN peers are a firewall zone")
	}
	prev := m.remote
	m.remote = r
	if !m.applied {
		return nil
	}
	if err := m.applyLocked(ctx, m.cfg); err != nil {
		m.remote = prev
		return err
	}
	return nil
}

// Zones names the zones of the active configuration (for validating remote-access peers).
func (m *Manager) Zones() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.cfg.Zones))
	for _, z := range m.cfg.Zones {
		out = append(out, z.Name)
	}
	return out
}

// Enabled reports whether the firewall is applied and on.
func (m *Manager) Enabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applied && m.cfg.Enabled
}
