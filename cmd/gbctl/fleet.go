package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Dankular/GameBond.Server/fleet"
	"golang.org/x/crypto/curve25519"
)

// fleetCmd: gbctl fleet validate|render|check -f fleet.json ...
// It touches nothing live: render writes files, check compares files, validate only reads.
func fleetCmd(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: gbctl fleet validate|render|check -f fleet.json [flags]")
	}
	sub := args[0]
	if sub == "apply" {
		return fleetApply(args[1:])
	}
	fs := flag.NewFlagSet("fleet "+sub, flag.ContinueOnError)
	file := fs.String("f", "fleet.json", "fleet definition")
	out := fs.String("out", "", "render: directory for generated <node>.json files")
	node := fs.String("node", "", "render/check: node name (default all)")
	live := fs.String("live", "", "check: live exit config file for -node")
	client := fs.String("client", "", "check: live client config file")
	session := fs.String("session", "", "render: node session (32 hex); required for render")
	base := fs.String("base", "", "client: machine-local client config to overlay the fleet-owned keys on")
	drop := fs.String("drop", "", "client: comma-separated legacy keys to remove")
	uplinks := fs.String("uplinks", "", "client: comma-separated adapter names (uplink order) to detect bind, gateways and interface ids from")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if sub == "keygen" {
		return fleetKeygen(*file, *out)
	}
	f, err := fleet.Load(*file)
	if err != nil {
		return err
	}
	switch sub {
	case "validate":
		for _, n := range f.Nodes {
			if _, err := f.RenderExit(n.Name, fleet.Identity{Session: "00000000000000000000000000000000"}); err != nil {
				return err
			}
		}
		fmt.Printf("fleet ok: revision %d, %d nodes, gateway %s\n", f.Revision, len(f.Nodes), f.Gateway().Name)
		return nil
	case "render":
		if *out == "" || *session == "" {
			return fmt.Errorf("render needs -out and -session")
		}
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return err
		}
		for _, n := range f.Nodes {
			if *node != "" && *node != n.Name {
				continue
			}
			raw, err := f.RenderExit(n.Name, fleet.Identity{Session: *session})
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(*out, n.Name+".json"), raw, 0o644); err != nil {
				return err
			}
		}
		owned, err := f.ClientOwned()
		if err != nil {
			return err
		}
		raw, _ := json.MarshalIndent(owned, "", "  ")
		return os.WriteFile(filepath.Join(*out, "client-owned.json"), append(raw, '\n'), 0o644)
	case "client":
		if *base == "" || *out == "" {
			return fmt.Errorf("client needs -base (current client config) and -out (new file; swap it in atomically after validating)")
		}
		raw, err := os.ReadFile(*base)
		if err != nil {
			return err
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
		for _, k := range strings.Split(*drop, ",") {
			delete(cfg, strings.TrimSpace(k))
		}
		owned, err := f.ClientOwned()
		if err != nil {
			return err
		}
		for k, v := range owned {
			cfg[k] = v
		}
		if *uplinks != "" {
			var names []string
			for _, n := range strings.Split(*uplinks, ",") {
				names = append(names, strings.TrimSpace(n))
			}
			local, err := detectUplinks(names)
			if err != nil {
				return err
			}
			for k, v := range local {
				cfg[k] = v
			}
		}
		merged, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(*out, append(merged, '\n'), 0o644)
	case "check":
		drift := 0
		if *live != "" {
			if *node == "" {
				return fmt.Errorf("check -live needs -node")
			}
			raw, err := os.ReadFile(*live)
			if err != nil {
				return err
			}
			d, err := f.Drift(*node, raw)
			if err != nil {
				return err
			}
			for _, line := range d {
				fmt.Printf("DRIFT %s: %s\n", *node, line)
			}
			drift += len(d)
		}
		if *client != "" {
			raw, err := os.ReadFile(*client)
			if err != nil {
				return err
			}
			d, err := f.ClientDrift(raw)
			if err != nil {
				return err
			}
			for _, line := range d {
				fmt.Printf("DRIFT client: %s\n", line)
			}
			drift += len(d)
		}
		if drift > 0 {
			return fmt.Errorf("%d drifting settings", drift)
		}
		fmt.Println("no drift")
		return nil
	}
	return fmt.Errorf("unknown fleet command %q", sub)
}

// fleetKeygen creates a WireGuard key for every node whose wg_public_key is empty, writes the private keys to
// outDir/<node>.wg.key (deployed to the node as its wg.key; never commit them) and stores the public key in the
// fleet file. Existing keys are never replaced.
func fleetKeygen(file, outDir string) error {
	if outDir == "" {
		return fmt.Errorf("keygen needs -out (a directory outside the repository)")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	var nodes []map[string]any
	if err := json.Unmarshal(doc["nodes"], &nodes); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	made := 0
	for _, n := range nodes {
		if k, _ := n["wg_public_key"].(string); k != "" {
			continue
		}
		var priv [32]byte
		if _, err := rand.Read(priv[:]); err != nil {
			return err
		}
		priv[0] &= 248
		priv[31] = (priv[31] & 127) | 64
		pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
		if err != nil {
			return err
		}
		name, _ := n["name"].(string)
		if err := os.WriteFile(filepath.Join(outDir, name+".wg.key"), []byte(base64.StdEncoding.EncodeToString(priv[:])+"\n"), 0o600); err != nil {
			return err
		}
		n["wg_public_key"] = base64.StdEncoding.EncodeToString(pub)
		made++
	}
	doc["nodes"], _ = json.Marshal(nodes)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(file, append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("generated %d node keys in %s\n", made, outDir)
	return nil
}
