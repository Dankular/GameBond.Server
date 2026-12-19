package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Dankular/GameBond.Core/exitops"
	"github.com/Dankular/GameBond.Server/fleet"
)

// fleetApply converges every exit on what fleet.json says: one image, every managed file generated from the fleet,
// the mesh keys, the segment members/tokens and the backbone firewall. Nothing about a node is decided here that is
// not in the fleet file. Each node keeps exitops' deploy safety flow (watchdogs paused, files and image restored if
// the container does not come up healthy); all nodes are applied at the same time because the mesh keys change on all
// of them at once and the exits can only reach each other when they restart together.
func fleetApply(args []string) error {
	fs := flag.NewFlagSet("fleet apply", flag.ContinueOnError)
	file := fs.String("f", "fleet/fleet.json", "fleet definition")
	keys := fs.String("keys", "", "directory holding <node>.wg.key private keys (from gbctl fleet keygen)")
	image := fs.String("image", "", "full image reference every exit runs")
	only := fs.String("only", "", "comma-separated node names (default all)")
	dry := fs.Bool("dry-run", false, "show what would change; touch nothing")
	home, _ := os.UserHomeDir()
	sshArgs := fs.String("ssh-args", "-i "+filepath.ToSlash(filepath.Join(home, ".ssh", "privkey_from_ppk")), "extra ssh arguments")
	overlay := fs.String("overlay", "compose.backbone.legacy.yaml", "compose overlay every exit uses for the backbone")
	registry := fs.String("registry-from", "", "node whose /root/.docker/config.json is used to pull the image (default: first non-gateway node)")
	sequential := fs.Bool("sequential", false, "apply the nodes one at a time in -only order, stopping at the first failure (a rolling deploy: later nodes are untouched when an earlier one fails)")
	keysLive := fs.Bool("keys-live", false, "take each node's WireGuard private key from the node itself instead of -keys, so no key file has to leave the machine that holds it")
	drainWait := fs.Duration("drain-wait", 0, "before restarting each node, tell it to announce that it is draining (SIGWINCH) and wait this long, so a client carrying traffic moves to a ready exit first; 0 = off. Needs the running image to have the drain handler (an older one ignores the signal)")
	wait := fs.Duration("health-wait", 120*time.Second, "how long each container has to become healthy")
	if err := fs.Parse(args); err != nil {
		return err
	}
	f, err := fleet.Load(*file)
	if err != nil {
		return err
	}
	if *image == "" || (*keys == "" && !*keysLive) {
		return fmt.Errorf("apply needs -image and either -keys or -keys-live")
	}
	overlayData, err := os.ReadFile(*overlay)
	if err != nil {
		return err
	}
	ctx := context.Background()
	hostOf := func(n *fleet.Node) exitops.Host {
		return exitops.SSHHost{Dest: n.Deploy.Host, Args: strings.Fields(*sshArgs)}
	}
	gw := f.Gateway()
	gwHost := hostOf(gw)
	read := func(h exitops.Host, path string) ([]byte, error) {
		return h.Run(ctx, "cat '"+path+"'", nil, 30*time.Second)
	}

	// The session is shared by every exit and is a secret, so it comes from the live gateway, not the fleet file.
	liveGW, err := read(gwHost, gw.Deploy.Config)
	if err != nil {
		return fmt.Errorf("read gateway config: %w", err)
	}
	var gwCfg struct {
		Session string `json:"session"`
	}
	if err := json.Unmarshal(liveGW, &gwCfg); err != nil || gwCfg.Session == "" {
		return fmt.Errorf("gateway config has no session")
	}
	session := gwCfg.Session

	// Tokens: keep the gateway's existing member tokens, create one for any node that has none.
	secretsDir := func(n *fleet.Node) string { return n.Deploy.WorkDir + "/secrets/backbone" }
	tokens := map[string]string{}
	if raw, err := read(gwHost, secretsDir(gw)+"/segment-members.json"); err == nil {
		var cur []struct {
			Identity string `json:"identity"`
			TokenHex string `json:"token_hex"`
		}
		if json.Unmarshal(raw, &cur) == nil {
			for i := range f.Nodes {
				for _, m := range cur {
					if m.Identity == fleet.MemberIdentity(&f.Nodes[i], session) {
						tokens[f.Nodes[i].Name] = m.TokenHex
					}
				}
			}
		}
	}
	for i := range f.Nodes {
		if tokens[f.Nodes[i].Name] == "" {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				return err
			}
			tokens[f.Nodes[i].Name] = hex.EncodeToString(b)
		}
	}
	members, err := f.Members(session, tokens)
	if err != nil {
		return err
	}

	// Registry login used only to pull the image on hosts that lack it.
	regNode := f.Gateway()
	for i := range f.Nodes {
		if (*registry != "" && f.Nodes[i].Name == *registry) || (*registry == "" && f.Nodes[i].Role != fleet.RoleGateway) {
			regNode = &f.Nodes[i]
			break
		}
	}
	auth, err := read(hostOf(regNode), "/root/.docker/config.json")
	if err != nil {
		return fmt.Errorf("read registry login from %s: %w", regNode.Name, err)
	}

	want := map[string]bool{}
	for _, n := range strings.Split(*only, ",") {
		if n = strings.TrimSpace(n); n != "" {
			want[n] = true
		}
	}

	var logMu sync.Mutex
	type outcome struct {
		node string
		res  exitops.Result
		err  error
	}
	var release func()
	if !*dry {
		cpDest := f.ControlPlane.Host
		if !strings.Contains(cpDest, "@") {
			cpDest = "root@" + cpDest
		}
		lock := exitops.RecoveryLock{Host: exitops.SSHHost{Dest: cpDest, Args: strings.Fields(*sshArgs)}}
		if r, lerr := lock.Take(ctx); lerr != nil {
			fmt.Fprintf(os.Stderr, "recovery watchdog lock not taken: %v\n", lerr)
		} else if r != nil {
			release = r
			defer release()
		}
	}

	results := make(chan outcome, len(f.Nodes))
	var wg sync.WaitGroup
	for _, n := range applyOrder(f, *only, *sequential) {
		if len(want) > 0 && !want[n.Name] {
			continue
		}
		cfg, err := f.RenderExit(n.Name, fleet.Identity{Session: session})
		if err != nil {
			return err
		}
		var key []byte
		if *keysLive {
			key, err = read(hostOf(n), secretsDir(n)+"/wg.key")
		} else {
			key, err = os.ReadFile(filepath.Join(*keys, n.Name+".wg.key"))
		}
		if err != nil || len(strings.TrimSpace(string(key))) == 0 {
			return fmt.Errorf("private key for %s: %v", n.Name, err)
		}
		files := []exitops.ManagedFile{
			{Path: fleet.FirewallUnitPath, Data: fleet.FirewallUnit(), Mode: "644", After: "systemctl daemon-reload"},
			{Path: fleet.FirewallScriptPath, Data: f.FirewallScript(n), Mode: "755", After: "systemctl enable " + fleet.FirewallUnitName + " >/dev/null 2>&1; systemctl restart " + fleet.FirewallUnitName},
			{Path: n.Deploy.WorkDir + "/compose.backbone.legacy.yaml", Data: overlayData, Mode: "644"},
			{Path: secretsDir(n) + "/wg.key", Data: key, Mode: "600"},
		}
		if n.Role == fleet.RoleGateway {
			files = append(files, exitops.ManagedFile{Path: secretsDir(n) + "/segment-members.json", Data: members, Mode: "600"})
		} else {
			files = append(files, exitops.ManagedFile{Path: secretsDir(n) + "/segment-attachment.token", Data: []byte(tokens[n.Name] + "\n"), Mode: "600"})
		}
		files = append(files, exitops.ManagedFile{Path: n.Deploy.Config, Data: cfg, Mode: "644"})

		node := exitops.Node{Name: n.Name, Project: n.Deploy.Project, Workdir: n.Deploy.WorkDir, Service: n.Deploy.Service, Container: n.Deploy.Container}
		if n.Role == fleet.RoleGateway {
			node.GuardedConfigs = []string{strings.TrimPrefix(n.Deploy.Config, n.Deploy.WorkDir+"/")}
		}
		opts := exitops.Options{
			Image: *image, Files: files, PullAuth: auth, DryRun: *dry, HealthWait: *wait,
			Logf: func(format string, a ...any) {
				logMu.Lock()
				defer logMu.Unlock()
				fmt.Printf("[%s] "+format+"\n", append([]any{n.Name}, a...)...)
			},
		}
		deploy := func() error {
			if *drainWait > 0 && !*dry {
				// Make before break: the exit says it is going away, the client moves to a ready exit, then it restarts.
				if _, derr := hostOf(n).Run(ctx, drainCommand(n.Deploy.Container), nil, 30*time.Second); derr != nil {
					fmt.Printf("[%s] drain request failed (%v); restarting without it\n", n.Name, derr)
				} else {
					fmt.Printf("[%s] draining; waiting %s for clients to move\n", n.Name, *drainWait)
					time.Sleep(*drainWait)
				}
			}
			res, err := (&exitops.Deployer{Host: hostOf(n)}).Deploy(ctx, node, opts)
			results <- outcome{n.Name, res, err}
			return err
		}
		if *sequential {
			if err := deploy(); err != nil {
				break // the failed node restored itself; the nodes after it are not touched
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = deploy()
		}()
	}
	wg.Wait()
	close(results)
	failed := 0
	for r := range results {
		fmt.Printf("%s: health=%s rolled_back=%v\n", r.node, r.res.Health, r.res.RolledBack)
		for _, line := range r.res.Plan {
			fmt.Printf("  plan: %s\n", line)
		}
		if r.err != nil {
			failed++
			fmt.Printf("  ERROR: %v\n", r.err)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d node(s) failed; each failed node was restored to its previous files and image", failed)
	}
	if *dry {
		return nil
	}

	// Verify: no drift against the fleet, and every BGP neighbour established.
	bad := 0
	for i := range f.Nodes {
		n := &f.Nodes[i]
		if len(want) > 0 && !want[n.Name] {
			continue
		}
		h := hostOf(n)
		live, err := read(h, n.Deploy.Config)
		if err != nil {
			fmt.Printf("%s: cannot read live config: %v\n", n.Name, err)
			bad++
			continue
		}
		d, err := f.Drift(n.Name, live)
		if err != nil || len(d) > 0 {
			fmt.Printf("%s: DRIFT %v %v\n", n.Name, d, err)
			bad++
		}
		var summary []byte
		for try := 0; try < 6; try++ {
			summary, _ = h.Run(ctx, "docker exec "+n.Deploy.Container+" vtysh -c 'show bgp summary' 2>&1", nil, 30*time.Second)
			if allEstablished(f, n, string(summary)) {
				break
			}
			time.Sleep(5 * time.Second)
		}
		if !allEstablished(f, n, string(summary)) {
			fmt.Printf("%s: BGP not established with every peer\n%s\n", n.Name, summary)
			bad++
		} else {
			fmt.Printf("%s: no drift, BGP established with every peer\n", n.Name)
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d node(s) not converged", bad)
	}
	return nil
}

func allEstablished(f *fleet.Fleet, n *fleet.Node, summary string) bool {
	bb, err := f.Backbone(n)
	if err != nil {
		return false
	}
	for _, p := range bb.Peers {
		if !exitops.BGPEstablished(summary, p.PeerAddress) {
			return false
		}
	}
	return true
}

// applyOrder is the order nodes are applied in. Concurrent applies keep the fleet order. A sequential (rolling) apply
// follows the order the operator gave in -only, so the exit carrying traffic can be put last.
func applyOrder(f *fleet.Fleet, only string, sequential bool) []*fleet.Node {
	var out []*fleet.Node
	if sequential && strings.TrimSpace(only) != "" {
		for _, name := range strings.Split(only, ",") {
			name = strings.TrimSpace(name)
			for i := range f.Nodes {
				if f.Nodes[i].Name == name {
					out = append(out, &f.Nodes[i])
				}
			}
		}
		return out
	}
	for i := range f.Nodes {
		out = append(out, &f.Nodes[i])
	}
	return out
}

// drainCommand signals the exit process itself. The container's PID 1 is tini and then an entrypoint script, so
// `docker kill` would reach the script and not the exit; this walks /proc for the process named gamebond-native* instead.
func drainCommand(container string) string {
	return "docker exec " + container + ` sh -c 'for p in /proc/[0-9]*; do read c < $p/comm 2>/dev/null; case "$c" in gamebond-native*) kill -WINCH ${p#/proc/};; esac; done'`
}
