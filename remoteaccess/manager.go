package remoteaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Dankular/GameBond.Server/firewall"
)

// Firewall is what the manager needs from the firewall. *firewall.Manager satisfies it.
type Firewall interface {
	ApplyRemote(ctx context.Context, r *firewall.Remote) error
	Zones() []string
}

// Manager owns the VPN interface and keeps the firewall zone in step with it.
type Manager struct {
	FW  Firewall
	Run firewall.Runner // ip and wg; nil runs the real ones

	mu     sync.Mutex
	cfg    Config
	loaded bool
	up     bool // the interface exists because of us
}

// New builds a manager; nothing is applied until Apply.
func New(fw Firewall, run firewall.Runner) *Manager {
	if run == nil {
		run = firewall.ExecRunner{}
	}
	return &Manager{FW: fw, Run: run, cfg: Config{}.Normalised()}
}

// Config returns the configuration in force.
func (m *Manager) Config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// Apply validates and installs a configuration from its JSON section, returning it normalised for storage in the
// config file. All or none: the firewall zone goes first (so peers are never reachable without its rules), then
// the interface; if either fails the previous state is restored and the error is returned.
func (m *Manager) Apply(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	c, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.applyLocked(ctx, c); err != nil {
		return nil, err
	}
	return c.JSON(), nil
}

func remoteFor(c Config) (*firewall.Remote, error) {
	subnet, err := netip.ParsePrefix(c.Subnet)
	if err != nil {
		return nil, err
	}
	r := &firewall.Remote{Iface: c.Interface, Subnet: subnet, Masquerade: c.MasqueradeOn()}
	for _, p := range c.Peers {
		r.Peers = append(r.Peers, firewall.RemotePeer{Address: p.Address, Zones: append([]string(nil), p.AllowedZones...)})
	}
	return r, nil
}

func (m *Manager) applyLocked(ctx context.Context, c Config) error {
	if !c.Enabled {
		if !m.up && !m.loaded {
			// Never enabled in this process: nothing to tear down and nothing to ask of the firewall.
			m.cfg, m.loaded = c, true
			return nil
		}
		if err := m.FW.ApplyRemote(ctx, nil); err != nil {
			return err
		}
		if err := m.deleteLink(ctx, m.cfg.Interface); err != nil {
			return err
		}
		m.cfg, m.up, m.loaded = c, false, true
		return nil
	}
	for _, p := range c.Peers {
		for _, z := range p.AllowedZones {
			if !contains(m.FW.Zones(), z) {
				return fmt.Errorf("remote_access: peer %s names firewall zone %q, which does not exist", p.Name, z)
			}
		}
	}
	key, _, err := m.serverKey(c)
	if err != nil {
		return err
	}
	rem, err := remoteFor(c)
	if err != nil {
		return err
	}
	var prevRemote *firewall.Remote
	if m.cfg.Enabled && m.up {
		if prevRemote, err = remoteFor(m.cfg); err != nil {
			return err
		}
	}
	if err := m.FW.ApplyRemote(ctx, rem); err != nil {
		return err
	}
	created, err := m.applyLink(ctx, c, key)
	if err != nil {
		// Put the firewall back the way it was; never leave a zone for an interface that did not come up.
		if rerr := m.FW.ApplyRemote(ctx, prevRemote); rerr != nil {
			err = fmt.Errorf("%w (and the firewall could not be restored: %v)", err, rerr)
		}
		if created {
			_ = m.deleteLink(ctx, c.Interface)
		}
		return err
	}
	// An interface rename leaves the old one behind: remove it.
	if m.up && m.cfg.Interface != c.Interface {
		_ = m.deleteLink(ctx, m.cfg.Interface)
	}
	m.cfg, m.up, m.loaded = c, true, true
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// applyLink brings the interface to the configuration: create if absent, sync keys and peers in one step, set the
// address and bring it up. created reports whether this call made the interface.
func (m *Manager) applyLink(ctx context.Context, c Config, serverPrivate string) (created bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, e := m.Run.Run(cctx, "", "ip", "link", "show", "dev", c.Interface); e != nil {
		if _, e := m.Run.Run(cctx, "", "ip", "link", "add", "dev", c.Interface, "type", "wireguard"); e != nil {
			return false, fmt.Errorf("remote access: cannot create the WireGuard interface (does the container have NET_ADMIN and the wireguard module?): %w", e)
		}
		created = true
	}
	// The key travels on stdin only. syncconf replaces the peer list atomically and keeps live sessions.
	if _, e := m.Run.Run(cctx, ServerConfig(c, serverPrivate), "wg", "syncconf", c.Interface, "/dev/stdin"); e != nil {
		return created, fmt.Errorf("remote access: wg syncconf: %w", scrub(e, serverPrivate))
	}
	sp, e := c.ServerAddr()
	if e != nil {
		return created, e
	}
	if _, e := m.Run.Run(cctx, "", "ip", "address", "replace", sp.String(), "dev", c.Interface); e != nil {
		return created, fmt.Errorf("remote access: %w", e)
	}
	if _, e := m.Run.Run(cctx, "", "ip", "link", "set", "up", "dev", c.Interface); e != nil {
		return created, fmt.Errorf("remote access: %w", e)
	}
	return created, nil
}

func (m *Manager) deleteLink(ctx context.Context, iface string) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := m.Run.Run(cctx, "", "ip", "link", "show", "dev", iface); err != nil {
		return nil // already gone
	}
	if _, err := m.Run.Run(cctx, "", "ip", "link", "del", "dev", iface); err != nil {
		return fmt.Errorf("remote access: %w", err)
	}
	return nil
}

// scrub keeps a key out of an error message.
func scrub(err error, secret string) error {
	if secret == "" {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), secret, "[key]"))
}

// serverKey returns the server's private and public key, creating the key file (mode 0600) on first use.
func (m *Manager) serverKey(c Config) (private, public string, err error) {
	path := c.PrivateKeyFile
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		private, public, err = GenerateKeyPair()
		if err != nil {
			return "", "", err
		}
		if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", "", fmt.Errorf("remote access: %w", err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", "", fmt.Errorf("remote access: %w", err)
		}
		_, werr := f.WriteString(private + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(path)
			return "", "", fmt.Errorf("remote access: %w", werr)
		}
		return private, public, nil
	}
	if err != nil {
		return "", "", fmt.Errorf("remote access: %w", err)
	}
	private = strings.TrimSpace(string(data))
	public, err = PublicFromPrivate(private)
	if err != nil {
		return "", "", fmt.Errorf("remote access: %s does not hold a WireGuard private key: %w", path, err)
	}
	return private, public, nil
}

// PeerResult is what adding a peer returns. PrivateKey is set only when the server generated the peer's key; it
// is shown once and not kept.
type PeerResult struct {
	Peer       Peer   `json:"peer"`
	Config     string `json:"config"`
	PrivateKey string `json:"private_key,omitempty"`
}

// AddPeer adds a peer and applies the result (all or none). With publicKey empty the server generates a key pair,
// keeps the public key and returns the private key once, inside Config. section is the normalised configuration
// to store.
func (m *Manager) AddPeer(ctx context.Context, name, publicKey string, zones []string) (PeerResult, json.RawMessage, error) {
	var res PeerResult
	m.mu.Lock()
	defer m.mu.Unlock()
	priv := ""
	if publicKey == "" {
		var err error
		if priv, publicKey, err = GenerateKeyPair(); err != nil {
			return res, nil, err
		}
	}
	next, peer, err := m.cfg.WithPeer(Peer{Name: name, PublicKey: publicKey, AllowedZones: zones})
	if err != nil {
		return res, nil, err
	}
	if next.Endpoint == "" {
		return res, nil, errors.New("remote_access: set endpoint (the public host:port peers connect to) before adding peers")
	}
	_, serverPub, err := m.serverKey(next)
	if err != nil {
		return res, nil, err
	}
	if err := m.applyLocked(ctx, next); err != nil {
		return res, nil, err
	}
	res = PeerResult{Peer: peer, Config: PeerConfig(next, peer, serverPub, priv), PrivateKey: priv}
	return res, next.JSON(), nil
}

// RemovePeer removes a peer and applies the result.
func (m *Manager) RemovePeer(ctx context.Context, name string) (json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next, err := m.cfg.WithoutPeer(name)
	if err != nil {
		return nil, err
	}
	if err := m.applyLocked(ctx, next); err != nil {
		return nil, err
	}
	return next.JSON(), nil
}

// PeerConfig renders a stored peer's config text for download. The server does not have the peer's private key, so
// it is a placeholder unless the caller passes the key (which is used for this response only).
func (m *Manager) PeerConfig(name, privateKey string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.cfg.Peer(name)
	if !ok {
		return "", fmt.Errorf("remote_access: no peer named %q", name)
	}
	if m.cfg.Endpoint == "" {
		return "", errors.New("remote_access: set endpoint (the public host:port) before downloading peer configs")
	}
	if privateKey != "" {
		pub, err := PublicFromPrivate(privateKey)
		if err != nil {
			return "", err
		}
		if pub != p.PublicKey {
			return "", errors.New("remote_access: that private key does not belong to this peer")
		}
	}
	_, serverPub, err := m.serverKey(m.cfg)
	if err != nil {
		return "", err
	}
	return PeerConfig(m.cfg, p, serverPub, privateKey), nil
}

// Overview is what the portal lists. It holds no private keys.
func (m *Manager) Overview(ctx context.Context) any {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cfg
	out := map[string]any{
		"enabled": c.Enabled, "active": m.up, "interface": c.Interface, "listen_port": c.ListenPort,
		"endpoint": c.Endpoint, "subnet": c.Subnet, "routes": c.Routes, "dns": c.DNS, "masquerade": c.MasqueradeOn(),
		"peers": c.Peers, "zones": m.FW.Zones(),
	}
	if _, pub, err := m.serverKeyIfExists(c); err == nil && pub != "" {
		out["server_public_key"] = pub
	}
	return out
}

// serverKeyIfExists reads the server key without creating it.
func (m *Manager) serverKeyIfExists(c Config) (string, string, error) {
	data, err := os.ReadFile(c.PrivateKeyFile)
	if err != nil {
		return "", "", err
	}
	priv := strings.TrimSpace(string(data))
	pub, err := PublicFromPrivate(priv)
	return priv, pub, err
}
