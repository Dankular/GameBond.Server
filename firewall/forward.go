package firewall

import (
	"fmt"
	"strings"
)

// Limits for managed port forwards.
const (
	MaxPortForwards      = 64
	MaxForwardsPerTarget = 16
	MaxForwardSources    = 8
)

// PortForward publishes one port of the server's public address on a tunnel device: new connections (tcp) or
// flows (udp) that arrive from outside on PublicPort are rewritten to Target:TargetPort. It is rendered into the
// same nftables table, and the same atomic transaction, as every other firewall rule.
type PortForward struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Proto      string `json:"proto"`       // tcp or udp (one forward per protocol)
	PublicPort int    `json:"public_port"` // the port on the server's public address
	Target     string `json:"target"`      // a tunnel device address, 10.77.0.2 to 10.77.0.254
	TargetPort int    `json:"target_port"` // 0 means the same as public_port
	// Sources optionally limits who may use the forward to these IPv4 addresses or networks. Empty means anyone.
	Sources []string `json:"sources,omitempty"`
	Comment string   `json:"comment"`
}

// ReservedPort is a public port the server itself needs. Forwards may not use it.
type ReservedPort struct {
	Proto string // tcp, udp or both
	Port  int
	Why   string
}

// builtinReserved are the services the server always runs on addresses a forward could shadow.
var builtinReserved = []ReservedPort{
	{"both", 53, "DNS"},
	{"tcp", 853, "DNS over TLS block"},
	{"udp", 4436, "the stream gateway"},
	{"tcp", 9445, "the TLS inspection proxy"},
}

func (r ReservedPort) covers(proto string, port int) bool {
	return r.Port == port && (r.Proto == "both" || r.Proto == proto)
}

// TargetPortOrPublic is the port the device receives on.
func (f PortForward) TargetPortOrPublic() int {
	if f.TargetPort == 0 {
		return f.PublicPort
	}
	return f.TargetPort
}

func validPortNumber(p int) bool { return p >= 1 && p <= 65535 }

// validateForwards checks every forward. A target must be inside the tunnel subnet, which every zone member is by
// construction, so a device is never forwarded to unless the server already knows its address range.
func (c Config) validateForwards() error {
	if len(c.PortForwards) > MaxPortForwards {
		return fmt.Errorf("firewall: at most %d port forwards", MaxPortForwards)
	}
	reserved := append(append([]ReservedPort(nil), builtinReserved...), c.ReservedPorts...)
	ids := map[string]bool{}
	taken := map[string]string{} // proto/port -> forward id
	perTarget := map[string]int{}
	anyEnabled := false
	for i, f := range c.PortForwards {
		at := fmt.Sprintf("firewall: port forward %d", i+1)
		if !idPattern.MatchString(f.ID) {
			return fmt.Errorf("%s: id %q must be 1 to 24 lowercase letters, digits, hyphens or underscores", at, f.ID)
		}
		if ids[f.ID] {
			return fmt.Errorf("%s: id %q is used twice", at, f.ID)
		}
		ids[f.ID] = true
		if f.Proto != "tcp" && f.Proto != "udp" {
			return fmt.Errorf("%s: protocol must be tcp or udp", at)
		}
		if !validPortNumber(f.PublicPort) {
			return fmt.Errorf("%s: public_port must be 1 to 65535", at)
		}
		if f.TargetPort != 0 && !validPortNumber(f.TargetPort) {
			return fmt.Errorf("%s: target_port must be 1 to 65535 (or 0 for the same as public_port)", at)
		}
		if err := tunnelAddr(f.Target); err != nil {
			return fmt.Errorf("%s: target: %w", at, err)
		}
		if len(f.Sources) > MaxForwardSources {
			return fmt.Errorf("%s: at most %d sources", at, MaxForwardSources)
		}
		for _, s := range f.Sources {
			if s == "any" || strings.HasPrefix(s, "zone:") || c.endpoint(s, nil) != nil {
				return fmt.Errorf("%s: source %q must be an IPv4 address or network", at, s)
			}
		}
		if len(f.Comment) > maxComment || !commentPattern.MatchString(f.Comment) {
			return fmt.Errorf("%s: the comment may use letters, digits, spaces and . , : ( ) / + - up to %d characters", at, maxComment)
		}
		key := fmt.Sprintf("%s/%d", f.Proto, f.PublicPort)
		if other, ok := taken[key]; ok {
			return fmt.Errorf("%s: public port %s is already used by forward %q", at, key, other)
		}
		taken[key] = f.ID
		for _, r := range reserved {
			if r.covers(f.Proto, f.PublicPort) {
				return fmt.Errorf("%s: public port %s is used by the server (%s)", at, key, r.Why)
			}
		}
		if perTarget[f.Target]++; perTarget[f.Target] > MaxForwardsPerTarget {
			return fmt.Errorf("%s: at most %d forwards to one device", at, MaxForwardsPerTarget)
		}
		anyEnabled = anyEnabled || f.Enabled
	}
	if anyEnabled && !c.Enabled {
		return fmt.Errorf("firewall: port forwards are rules of the firewall, so it must be switched on")
	}
	return nil
}

// renderNAT writes the nat chain that rewrites the destination of matching inbound packets.
func (c Config) renderNAT(b *strings.Builder, tun string) {
	any := false
	for _, f := range c.PortForwards {
		any = any || f.Enabled
	}
	if !any {
		return
	}
	b.WriteString("\tchain port_forward {\n\t\ttype nat hook prerouting priority -100; policy accept;\n")
	for _, f := range c.PortForwards {
		if !f.Enabled {
			continue
		}
		fmt.Fprintf(b, "\t\tiifname != \"%s\" fib daddr type local%s %s dport %d counter dnat to %s:%d comment \"pf_%s\"\n",
			tun, forwardSources(f), f.Proto, f.PublicPort, f.Target, f.TargetPortOrPublic(), f.ID)
	}
	b.WriteString("\t}\n")
}

func forwardSources(f PortForward) string {
	if len(f.Sources) == 0 {
		return ""
	}
	return " ip saddr { " + strings.Join(f.Sources, ", ") + " }"
}

// renderForwardAccept writes the forward-chain accepts that let the translated connections through, ahead of the
// default inbound policy but after the operator's own rules (so an explicit deny rule still wins).
func (c Config) renderForwardAccept(b *strings.Builder, tun string) {
	for _, f := range c.PortForwards {
		if !f.Enabled {
			continue
		}
		fmt.Fprintf(b, "\t\tct state new iifname != \"%s\" oifname \"%s\" ct status dnat ip daddr %s %s dport %d counter accept comment \"pfa_%s\"\n",
			tun, tun, f.Target, f.Proto, f.TargetPortOrPublic(), f.ID)
	}
}
