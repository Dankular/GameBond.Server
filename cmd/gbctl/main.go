// Command gbctl is the operator CLI for GameBond exits. It is a thin front end: the behaviour lives in
// GameBond.Core (heal, exitops, hostforward, recovery) and in this module's backbone package.
//
//	gbctl node join      plan adding a node to the backbone mesh (dry run unless -out is given)
//	gbctl node apply     apply a saved join plan to the live mesh members and start the new node
//	gbctl deploy         roll an image out to an exit with watchdog pause, bridge guard and rollback
//	gbctl role           run the standby role arbiter on this host
//	gbctl cleanup        remove stale configs/images on an exit (dry run unless -apply)
//	gbctl recover        run the recovery watchdog (the old exit-recovery) from exits.json
//	gbctl host-forward   reconcile the reverse-forward rules on this host once
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dankular/GameBond.Core/exitops"
	"github.com/Dankular/GameBond.Core/heal"
	"github.com/Dankular/GameBond.Core/hostforward"
	"github.com/Dankular/GameBond.Core/recovery"
	"github.com/Dankular/GameBond.Server/backbone"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "node" {
		if len(args) < 1 || (args[0] != "join" && args[0] != "apply") {
			usage()
		}
		cmd, args = "node-"+args[0], args[1:]
	}
	var err error
	switch cmd {
	case "node-apply":
		err = nodeApply(args)
	case "node-join":
		err = nodeJoin(args)
	case "fleet":
		err = fleetCmd(args)
	case "deploy":
		err = deploy(args)
	case "role":
		err = role(args)
	case "cleanup":
		err = cleanup(args)
	case "recover":
		err = recoverCmd(args)
	case "host-forward":
		err = hostForward(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gbctl:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: gbctl node join|node apply|fleet|deploy|role|cleanup|recover|host-forward [flags]")
	os.Exit(2)
}

func hostFor(dest, sshArgs string) exitops.Host {
	if dest == "" || dest == "local" {
		return exitops.LocalHost{}
	}
	return exitops.SSHHost{Dest: dest, Args: strings.Fields(sshArgs)}
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// nodeJoin plans adding a node. Existing configs come as -member name=ip=path, one per mesh member.
func nodeJoin(args []string) error {
	fs := flag.NewFlagSet("node join", flag.ExitOnError)
	name := fs.String("name", "", "new node name")
	ip := fs.String("ip", "", "new node public IPv4")
	peers := fs.String("peers", "", "comma-separated existing nodes to peer with")
	out := fs.String("out", "", "directory to write the plan to (configs and the new node's keys); omit for a dry run")
	var members listFlag
	fs.Var(&members, "member", "existing member as name=public-ip=path-to-backbone.json (repeatable)")
	fs.Parse(args)
	addr, err := netip.ParseAddr(*ip)
	if err != nil {
		return fmt.Errorf("-ip: %w", err)
	}
	var mesh []backbone.Member
	for _, m := range members {
		p := strings.SplitN(m, "=", 3)
		if len(p) != 3 {
			return fmt.Errorf("-member %q: want name=ip=path", m)
		}
		ma, err := netip.ParseAddr(p[1])
		if err != nil {
			return fmt.Errorf("-member %s: %w", p[0], err)
		}
		raw, err := os.ReadFile(p[2])
		if err != nil {
			return err
		}
		var c backbone.Config
		if err := json.Unmarshal(raw, &c); err != nil {
			return fmt.Errorf("%s: %w", p[2], err)
		}
		mesh = append(mesh, backbone.Member{Name: p[0], PublicIP: ma, Config: c})
	}
	plan, err := backbone.PlanJoin(mesh, *name, addr, strings.Split(*peers, ","))
	if err != nil {
		return err
	}
	fmt.Printf("%s joins as router %s AS %d\n", *name, plan.New.RouterID, plan.New.LocalAS)
	for _, l := range plan.Links {
		fmt.Printf("  link %-8s %s  %s=%s  %s=%s  netcup listens %d\n", l.Peer, l.Network, l.Peer, l.PeerAddr, *name, l.NewAddr, l.NewListenPort)
	}
	if *out == "" {
		fmt.Println("dry run: nothing written (use -out DIR)")
		return nil
	}
	if err := os.MkdirAll(filepath.Join(*out, "secrets"), 0o700); err != nil {
		return err
	}
	write := func(path string, v any, mode os.FileMode) error {
		var data []byte
		switch t := v.(type) {
		case string:
			data = []byte(t + "\n")
		default:
			data, _ = json.MarshalIndent(t, "", "  ")
			data = append(data, '\n')
		}
		return os.WriteFile(path, data, mode)
	}
	if err := write(filepath.Join(*out, *name+".json"), plan.New, 0o644); err != nil {
		return err
	}
	for n, c := range plan.Updated {
		if err := write(filepath.Join(*out, n+".json"), c, 0o644); err != nil {
			return err
		}
	}
	for f, k := range plan.Keys {
		if err := write(filepath.Join(*out, "secrets", f), k, 0o600); err != nil {
			return err
		}
	}
	fmt.Println("plan written to", *out, "(secrets/ holds the new node's private keys: place them on that node only)")
	return nil
}

func deploy(args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ExitOnError)
	host := fs.String("host", "local", "user@host to deploy on over ssh, or local")
	sshArgs := fs.String("ssh-args", "", "extra ssh arguments")
	n := exitops.Node{}
	fs.StringVar(&n.Name, "name", "", "exit name")
	fs.StringVar(&n.Project, "project", "", "compose project")
	fs.StringVar(&n.Workdir, "workdir", "", "release directory")
	fs.StringVar(&n.Service, "service", "server", "compose service")
	fs.StringVar(&n.Container, "container", "", "container name")
	var guarded listFlag
	fs.Var(&guarded, "guard", "config (relative to workdir) that must keep its bridge block (repeatable)")
	image := fs.String("image", "", "image reference to deploy")
	dry := fs.Bool("dry-run", false, "print the plan and change nothing")
	hostForwardCtr := fs.String("host-forward", "", "re-apply host-forward for this container after the recreate")
	fs.Parse(args)
	n.GuardedConfigs = guarded
	n.ComposeFiles = []string{"compose.yaml"}
	h := hostFor(*host, *sshArgs)
	opts := exitops.Options{Image: *image, DryRun: *dry, Logf: log.Printf}
	if *hostForwardCtr != "" {
		opts.AfterRecreate = func(ctx context.Context) error {
			_, err := h.Run(ctx, "/opt/gamebond/host-forward.sh apply "+*hostForwardCtr, nil, 2*time.Minute)
			return err
		}
	}
	res, err := (&exitops.Deployer{Host: h}).Deploy(context.Background(), n, opts)
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	return err
}

func role(args []string) error {
	fs := flag.NewFlagSet("role", flag.ExitOnError)
	a := &exitops.Arbiter{Host: exitops.LocalHost{}, Logf: log.Printf}
	fs.StringVar(&a.Container, "container", "", "exit container")
	fs.StringVar(&a.Config, "config", "", "live config the container mounts")
	fs.StringVar(&a.PrimaryCfg, "primary-config", "", "config to run as primary")
	fs.StringVar(&a.Passthrough, "passthrough-config", "", "config to run as passthrough")
	fs.StringVar(&a.PeerBroker, "peer-broker", "", "host:port of the preferred primary's segment broker")
	fs.BoolVar(&a.DryRun, "dry-run", false, "log what would happen, change nothing")
	fs.Parse(args)
	if a.Container == "" || a.Config == "" || a.PrimaryCfg == "" || a.Passthrough == "" || a.PeerBroker == "" {
		return fmt.Errorf("role needs -container -config -primary-config -passthrough-config -peer-broker")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if msg := a.Tick(time.Now()); msg != "" {
			log.Print(msg)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func cleanup(args []string) error {
	fs := flag.NewFlagSet("cleanup", flag.ExitOnError)
	host := fs.String("host", "local", "user@host over ssh, or local")
	sshArgs := fs.String("ssh-args", "", "extra ssh arguments")
	apply := fs.Bool("apply", false, "archive and delete (default is a dry run)")
	fs.Parse(args)
	r, err := exitops.Cleanup(context.Background(), hostFor(*host, *sshArgs), *apply, time.Now())
	out, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(out))
	return err
}

func recoverCmd(args []string) error {
	fs := flag.NewFlagSet("recover", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/gb-recovery/exits.json", "exits.json")
	once := fs.Bool("once", false, "single pass")
	dry := fs.Bool("dry-run", false, "log repairs without doing them")
	fs.Parse(args)
	cfg, err := recovery.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o755); err != nil {
		return err
	}
	m := &recovery.Manager{Config: cfg, Remote: recovery.SSHRemote{}, Logf: log.Printf}
	e := &heal.Engine{DryRun: *dry, Log: log.Printf}
	for _, c := range m.Components() {
		e.Add(c)
	}
	if *once {
		for _, o := range e.Step(context.Background(), time.Now()) {
			fmt.Printf("%s: %s (failed=%d repaired=%t snapshotted=%t err=%v)\n", o.Name, o.Verdict, o.Failed, o.Repaired, o.Snapshotted, o.Err)
		}
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	e.Run(ctx, time.Duration(cfg.Interval*float64(time.Second)))
	return nil
}

func hostForward(args []string) error {
	fs := flag.NewFlagSet("host-forward", flag.ExitOnError)
	container := fs.String("container", "", "exit container")
	dry := fs.Bool("dry-run", false, "report only")
	fs.Parse(args)
	if *container == "" {
		return fmt.Errorf("-container is required")
	}
	r := &hostforward.Reconciler{Container: *container, Run: hostforward.ExecRunner{}, Timeout: 30 * time.Second}
	res, err := r.Reconcile(context.Background(), *dry)
	fmt.Printf("changed=%t flushed=%d %s\n", res.Changed, res.Flushed, res.Detail)
	return err
}

// invNode is one mesh member in the inventory file. Members with Apply=false (sw01) are only read for planning.
type invNode struct {
	Name           string   `json:"name"`
	IP             string   `json:"ip"`
	SSH            string   `json:"ssh"`
	SSHArgs        string   `json:"ssh_args"`
	Container      string   `json:"container"`
	Config         string   `json:"config"`
	AlsoConfigs    []string `json:"also_configs"`
	FirewallScript string   `json:"firewall_script"`
	FirewallUnit   string   `json:"firewall_unit"`
	MembersFile    string   `json:"members_file"`
	Start          string   `json:"start"` // new node only: shell command that starts its container
	Apply          bool     `json:"apply"`
}

// nodeApply applies a plan written by `node join -out` to the live members (one at a time, with backups and
// rollback), starts the new node and waits for BGP from every member.
func nodeApply(args []string) error {
	fs := flag.NewFlagSet("node apply", flag.ExitOnError)
	name := fs.String("name", "", "new node name")
	planDir := fs.String("plan", "", "directory written by `node join -out`")
	invPath := fs.String("inventory", "", "inventory JSON: {\"nodes\":[...]} including the new node")
	dry := fs.Bool("dry-run", false, "show what would change; touch nothing")
	fs.Parse(args)
	raw, err := os.ReadFile(*invPath)
	if err != nil {
		return err
	}
	var inv struct {
		Nodes []invNode `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &inv); err != nil {
		return err
	}
	var newNode *invNode
	for i := range inv.Nodes {
		if inv.Nodes[i].Name == *name {
			newNode = &inv.Nodes[i]
		}
	}
	if newNode == nil {
		return fmt.Errorf("inventory has no node %q", *name)
	}
	newHost := hostFor(newNode.SSH, newNode.SSHArgs)
	ctx := context.Background()
	// the new node's broker attachment: identity from its session, token from its secrets
	cfgRaw, err := newHost.Run(ctx, "cat "+newNode.Config, nil, 30*time.Second)
	if err != nil {
		return err
	}
	var nc struct {
		Session string `json:"session"`
		Prov    struct {
			ExitID string `json:"exit_id"`
		} `json:"provisioning"`
		BB struct {
			Peers []struct {
				PrivateKeyFile string `json:"private_key_file"`
			} `json:"peers"`
		} `json:"exit_backbone"`
	}
	if err := json.Unmarshal(cfgRaw, &nc); err != nil {
		return err
	}
	if len(nc.BB.Peers) == 0 {
		return fmt.Errorf("%s config has no exit_backbone peers: install its config first", *name)
	}
	tokPath := filepath.ToSlash(filepath.Join(filepath.Dir(newNode.Config), "..", "secrets", "backbone", "segment-attachment.token"))
	tok, err := newHost.Run(ctx, "cat "+tokPath, nil, 30*time.Second)
	if err != nil {
		return err
	}
	member := map[string]any{
		"identity":       "exit-" + nc.Prov.ExitID + "-session-" + nc.Session,
		"token_hex":      strings.TrimSpace(string(tok)),
		"mobility_group": "home-exit-mesh",
		"vlan":           map[string]any{},
	}
	var changes []exitops.JoinChange
	type verify struct {
		host      exitops.Host
		container string
		neighbor  string
		name      string
	}
	var verifies []verify
	for _, n := range inv.Nodes {
		if n.Name == *name || !n.Apply {
			continue
		}
		pr, err := os.ReadFile(filepath.Join(*planDir, n.Name+".json"))
		if err != nil {
			return fmt.Errorf("plan has no %s.json: %w", n.Name, err)
		}
		var pc struct {
			Peers []map[string]any `json:"peers"`
		}
		if err := json.Unmarshal(pr, &pc); err != nil {
			return err
		}
		var add []map[string]any
		neighbor := ""
		for _, p := range pc.Peers {
			if p["id"] == *name {
				add = append(add, p)
				if ips, ok := p["allowed_ips"].([]any); ok && len(ips) > 0 {
					neighbor = strings.TrimSuffix(fmt.Sprint(ips[0]), "/32")
				}
			}
		}
		if len(add) == 0 || neighbor == "" {
			return fmt.Errorf("plan gives %s no peer for %s", n.Name, *name)
		}
		h := hostFor(n.SSH, n.SSHArgs)
		c := exitops.JoinChange{Name: n.Name, Host: h, ConfigPath: n.Config, Container: n.Container, AlsoConfigs: n.AlsoConfigs,
			FirewallScript: n.FirewallScript, FirewallUnit: n.FirewallUnit, AllowIP: newNode.IP, AddPeers: add}
		if n.MembersFile != "" {
			c.MembersFile, c.AddMember = n.MembersFile, member
		}
		changes = append(changes, c)
		verifies = append(verifies, verify{h, n.Container, neighbor, n.Name})
	}
	logf := func(f string, a ...any) { fmt.Println(fmt.Sprintf(f, a...)) }
	if err := exitops.ApplyJoin(ctx, changes, exitops.JoinOptions{DryRun: *dry, Logf: logf}); err != nil {
		return err
	}
	if *dry {
		fmt.Println("dry run: nothing changed")
		return nil
	}
	start := newNode.Start
	if start == "" {
		start = "docker restart " + newNode.Container
	}
	logf("%s: starting", *name)
	if _, err := newHost.Run(ctx, start, nil, 180*time.Second); err != nil {
		return err
	}
	for _, v := range verifies {
		if err := exitops.WaitBGP(ctx, v.host, v.container, v.neighbor, 150*time.Second, nil); err != nil {
			return fmt.Errorf("%s: %w", v.name, err)
		}
		logf("%s: BGP established with %s (%s)", v.name, *name, v.neighbor)
	}
	return nil
}
