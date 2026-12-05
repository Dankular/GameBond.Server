// Command exit-recovery watches every exit from outside (run it on a host that is not an exit) and puts an exit
// that stays unhealthy back to its last known-good image and config. It replaces tools/exit-recovery/watchdog.py and
// reads the same exits.json.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/Dankular/GameBond.Core/heal"
	"github.com/Dankular/GameBond.Server/recovery"
)

func main() {
	cfgPath := flag.String("config", "/etc/gb-recovery/exits.json", "exits.json")
	once := flag.Bool("once", false, "run a single pass and exit")
	dry := flag.Bool("dry-run", false, "log what a repair would do without doing it")
	flag.Parse()
	cfg, err := recovery.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o755); err != nil {
		log.Fatal(err)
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
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	log.Printf("exit-recovery: %d exits, every %.0fs, repair after %d failed checks", len(cfg.Exits), cfg.Interval, cfg.Failures)
	e.Run(ctx, time.Duration(cfg.Interval*float64(time.Second)))
}
