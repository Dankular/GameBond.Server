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
		docker := &controlplane.DockerApplier{}
		if err := json.Unmarshal(data, &docker.Targets); err != nil {
			log.Fatalf("targets: %v", err)
		}
		applier = docker
	}
	server, err := controlplane.NewServer(*topology, []byte(strings.TrimSpace(string(token))), applier)
	if err != nil {
		log.Fatalf("control plane: %v", err)
	}
	log.Printf("controlplane listening on %s (applier=%t)", *listen, applier != nil)
	srv := &http.Server{Addr: *listen, Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 2 * time.Minute}
	log.Fatal(srv.ListenAndServe())
}
