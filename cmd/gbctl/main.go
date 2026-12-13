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
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Dankular/GameBond.Core/exitops"
	"github.com/Dankular/GameBond.Core/heal"
	"github.com/Dankular/GameBond.Core/hostforward"
	"github.com/Dankular/GameBond.Core/recovery"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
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
	fmt.Fprintln(os.Stderr, "usage: gbctl fleet|deploy|role|cleanup|recover|host-forward [flags]")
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

