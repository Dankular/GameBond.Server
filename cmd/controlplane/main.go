// Command controlplane serves the topology control-plane API.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Dankular/GameBond.Core/hostforward"
	"github.com/Dankular/GameBond.Server/controlplane"
)

// ports parses "4433,8443" into port numbers; bad entries are fatal so a typo cannot silently forward a port.
func ports(flagName, s string) []int {
	var out []int
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := strconv.Atoi(f)
		if err != nil || p < 1 || p > 65535 {
			log.Fatalf("-%s: %q is not a port", flagName, f)
		}
		out = append(out, p)
	}
	return out
}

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
	hostForward := flag.String("host-forward", "", "exit container name on this host; keep the host's reverse-forward rules (every unused public port into that container) correct, repairing them after a container is recreated")
	hostForwardTCP := flag.String("host-forward-keep-tcp", "", "extra TCP ports the host keeps (comma-separated), besides the ones it listens on")
	hostForwardUDP := flag.String("host-forward-keep-udp", "", "extra UDP ports the host keeps (comma-separated)")
	hostForwardDry := flag.Bool("host-forward-dry-run", false, "only log what host-forward would repair")
	// Off by default: promotion moves the gateway role (L2 bridge, DHCP authority, reservations), which is not a
	// load decision. Which exit carries traffic under load is the client's job (client/overload.go). Opt in only
	// if you really want the gateway role to follow load.
	overPSI := flag.Float64("overload-psi", 0, "primary CPU stall percent (PSI avg10) that counts as overloaded; 0 with -overload-load-per-core 0 disables load-based promotion")
	overLoad := flag.Float64("overload-load-per-core", 0, "primary load1 per core that counts as overloaded")
	overHold := flag.Duration("overload-hold", 90*time.Second, "how long the primary must stay overloaded before a quieter exit is promoted")
	overHeadroom := flag.Float64("overload-headroom", 0.6, "a standby must be below this pressure (1.0 = the overload line) to take over")
	overRatio := flag.Float64("overload-ratio", 0.7, "a standby must also be at most this fraction of the primary's pressure")
	healInterval := flag.Duration("heal-interval", 5*time.Second, "how often the self-repair steps run")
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
		go server.Run(controlplane.WatchdogConfig{Interval: *watchInterval, Failures: *watchFailures, Cooldown: *watchCooldown, Enforce: *enforce, Self: *self, Grace: *grace, Overload: controlplane.OverloadConfig{PSI: *overPSI, LoadPerCore: *overLoad, Hold: *overHold, Headroom: *overHeadroom, HeadroomRatio: *overRatio}}, make(chan struct{}), log.Printf)
		log.Printf("watchdog on (enforce=%t, %s x%d, cooldown %s)", *enforce, *watchInterval, *watchFailures, *watchCooldown)
	}
	if *hostForward != "" {
		server.AddHealer(&hostforward.Reconciler{Container: *hostForward, Run: hostforward.ExecRunner{}, Timeout: 30 * time.Second,
			ExtraExcludeTCP: ports("host-forward-keep-tcp", *hostForwardTCP), ExtraExcludeUDP: ports("host-forward-keep-udp", *hostForwardUDP), DryRun: *hostForwardDry})
		log.Printf("host-forward reconcile on (container=%s dry-run=%t)", *hostForward, *hostForwardDry)
	}
	go server.RunHealers(*healInterval, make(chan struct{}), log.Printf)
	log.Printf("controlplane listening on %s (applier=%t)", *listen, applier != nil)
	srv := &http.Server{Addr: *listen, Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 2 * time.Minute}
	log.Fatal(srv.ListenAndServe())
}
