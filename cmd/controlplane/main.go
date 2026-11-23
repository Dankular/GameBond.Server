// Command controlplane serves the topology control-plane API.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Dankular/GameBond.Server/controlplane"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8480", "API listen address (keep it private)")
	topology := flag.String("topology", "/etc/gamebond-controlplane/topology.json", "topology file")
	tokenFile := flag.String("token-file", "/etc/gamebond-controlplane/token", "file holding the API bearer token")
	targets := flag.String("targets", "", "JSON file mapping exit ID to its ssh/config/container target; omit for a plan-only server")
	watch := flag.Bool("watch", true, "check the primary's health and decide on automatic promotion")
	enforce := flag.Bool("watch-enforce", false, "apply automatic promotions; without it the watchdog only logs and records what it would do")
	watchInterval := flag.Duration("watch-interval", 2*time.Second, "primary health check interval")
	watchFailures := flag.Int("watch-failures", 3, "consecutive failed checks before the primary is considered down")
	watchCooldown := flag.Duration("watch-cooldown", 10*time.Minute, "minimum time between automatic promotions")
	self := flag.String("self", "", "exit ID running beside this watchdog; when set the watchdog only ever promotes that exit")
	healthTimeout := flag.Duration("health-timeout", 8*time.Second, "bound for one exit health probe; a hung host fails it")
	grace := flag.Duration("watch-grace", 120*time.Second, "no automatic promotion this long after start (host reboots bring the control plane up before the exits)")
	flag.Parse()
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		log.Fatalf("token: %v", err)
	}
	var applier controlplane.Applier
	if *targets != "" {
		data, err := os.ReadFile(*targets)
		if err != nil {
			log.Fatalf("targets: %v", err)
		}
		docker := &controlplane.DockerApplier{HealthTimeout: *healthTimeout}
		if err := json.Unmarshal(data, &docker.Targets); err != nil {
			log.Fatalf("targets: %v", err)
		}
		applier = docker
	}
	server, err := controlplane.NewServer(*topology, []byte(strings.TrimSpace(string(token))), applier)
	if err != nil {
		log.Fatalf("control plane: %v", err)
	}
	if *watch && applier != nil {
		go server.Run(controlplane.WatchdogConfig{Interval: *watchInterval, Failures: *watchFailures, Cooldown: *watchCooldown, Enforce: *enforce, Self: *self, Grace: *grace}, make(chan struct{}), log.Printf)
		log.Printf("watchdog on (enforce=%t, %s x%d, cooldown %s)", *enforce, *watchInterval, *watchFailures, *watchCooldown)
	}
	log.Printf("controlplane listening on %s (applier=%t)", *listen, applier != nil)
	srv := &http.Server{Addr: *listen, Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 2 * time.Minute}
	log.Fatal(srv.ListenAndServe())
}
