package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Target says where one exit runs and how to reload it.
type Target struct {
	// SSH is the ssh destination ("root@host"); empty means the exit runs on this host.
	SSH string `json:"ssh,omitempty"`
	// SSHArgs are extra ssh arguments (identity file, host key options).
	SSHArgs    []string `json:"ssh_args,omitempty"`
	ConfigPath string   `json:"config_path"`
	Container  string   `json:"container"`
	// TopologyPath is where this exit's host keeps its control plane's topology file. After a promotion the new
	// topology is written there so the control plane on that host agrees about who is primary.
	TopologyPath string `json:"topology_path,omitempty"`
	// SegmentStatePath is where this exit reads the client-declared segment-state document (read-only for the
	// exit). Empty disables publishing to this exit.
	SegmentStatePath string `json:"segment_state_path,omitempty"`
}

// DockerApplier writes a config in place (keeping a timestamped backup) and sends the exit container SIGHUP,
// which makes the edge validate the config, push new provisioning to clients, and restart itself on a role change.
type DockerApplier struct {
	Targets map[string]Target
	// Timeout bounds one apply step; HealthTimeout bounds one health probe and should be short, so a hung host
	// (sshd accepting but never answering) counts as down in seconds instead of stalling the watchdog.
	Timeout       time.Duration
	HealthTimeout time.Duration
}

func (a *DockerApplier) target(id string) (Target, error) {
	t, ok := a.Targets[id]
	if !ok || t.ConfigPath == "" || t.Container == "" {
		return t, fmt.Errorf("no target configured for exit %q", id)
	}
	return t, nil
}

func (a *DockerApplier) run(t Target, stdin []byte, script string) ([]byte, error) {
	timeout := a.Timeout
	if timeout == 0 {
		timeout = 45 * time.Second
	}
	return a.runWithin(timeout, t, stdin, script)
}

func (a *DockerApplier) runWithin(timeout time.Duration, t Target, stdin []byte, script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var cmd *exec.Cmd
	if t.SSH == "" {
		cmd = exec.CommandContext(ctx, "sh", "-c", script)
	} else {
		args := append(append([]string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=10"}, t.SSHArgs...), t.SSH, script)
		cmd = exec.CommandContext(ctx, "ssh", args...)
	}
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Apply installs the config and signals the container. The previous file is kept as <path>.bak-<unix>.
func (a *DockerApplier) Apply(id string, config []byte) error {
	t, err := a.target(id)
	if err != nil {
		return err
	}
	stamp := time.Now().Unix()
	// Write in place: the config is a single-file bind mount, and a rename would leave the container on the old inode.
	install := fmt.Sprintf("set -e; p=%s; cp -p \"$p\" \"$p.bak-%d\"; cat > \"$p\"", quote(t.ConfigPath), stamp)
	if _, err := a.run(t, config, install); err != nil {
		return fmt.Errorf("install config: %w", err)
	}
	// A role change makes the edge exit; docker does not restart a container stopped by `docker kill`, so start it
	// again after a pause (a no-op when the container kept running for an in-place reload).
	if _, err := a.run(t, nil, "docker kill -s HUP "+quote(t.Container)+"; i=0; while [ \"$(docker inspect -f '{{.State.Running}}' "+quote(t.Container)+")\" = true ] && [ $i -lt 24 ]; do sleep 0.25; i=$((i+1)); done; docker start "+quote(t.Container)+" >/dev/null"); err != nil {
		return fmt.Errorf("signal %s: %w", t.Container, err)
	}
	return nil
}

// Health returns the exit's last stats line plus container state.
func (a *DockerApplier) Health(id string) (map[string]any, error) {
	t, err := a.target(id)
	if err != nil {
		return nil, err
	}
	probe := a.HealthTimeout
	if probe == 0 {
		probe = 8 * time.Second
	}
	// One round trip: state, then the last stats line. Two ssh sessions per probe doubled the detection time.
	c := quote(t.Container)
	out, err := a.runWithin(probe, t, nil, "docker inspect -f '{{.State.Status}} {{.State.Health.Status}} {{.RestartCount}}' "+c+" && docker logs --tail 1 "+c+" 2>&1 && echo "+loadMarker+" && (cat /proc/pressure/cpu 2>/dev/null; cat /proc/loadavg; nproc)")
	if err != nil {
		return nil, err
	}
	out, loadText, _ := bytes.Cut(out, []byte(loadMarker))
	state, logs, _ := bytes.Cut(out, []byte{'\n'})
	result := map[string]any{"container": strings.TrimSpace(string(state))}
	if load := parseHostLoad(string(loadText)); load != nil {
		result["load"] = load
	}
	var stats map[string]any
	if json.Unmarshal(bytes.TrimSpace(logs), &stats) == nil {
		result["stats"] = stats
	}
	return result, nil
}

// PublishTopology writes the topology file on the exit's host (no signal, no restart).
func (a *DockerApplier) PublishTopology(id string, data []byte) error {
	t, ok := a.Targets[id]
	if !ok || t.TopologyPath == "" {
		return nil
	}
	_, err := a.runWithin(15*time.Second, t, data, "set -e; p="+quote(t.TopologyPath)+"; cat > \"$p.tmp\" && chmod 600 \"$p.tmp\" && mv \"$p.tmp\" \"$p\"")
	return err
}

// PublishSegmentState writes the client-declared segment state on the exit's host (no signal, no restart).
func (a *DockerApplier) PublishSegmentState(id string, data []byte) error {
	t, ok := a.Targets[id]
	if !ok || t.SegmentStatePath == "" {
		return nil
	}
	_, err := a.runWithin(15*time.Second, t, data, "set -e; p="+quote(t.SegmentStatePath)+"; cat > \"$p.tmp\" && chmod 600 \"$p.tmp\" && mv \"$p.tmp\" \"$p\"")
	return err
}

// loadMarker separates the container state and last stats line from the host load text in one probe.
const loadMarker = "@@load"

// parseHostLoad reads "/proc/pressure/cpu", "/proc/loadavg" and "nproc" output (in that order; the pressure file
// is absent on old kernels) into psi (the "some" avg10, percent), load1 and cores. nil when it cannot tell.
func parseHostLoad(text string) map[string]any {
	load := map[string]any{}
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "some ") {
			for _, f := range strings.Fields(l) {
				if v, ok := strings.CutPrefix(f, "avg10="); ok {
					if x, err := strconv.ParseFloat(v, 64); err == nil {
						load["psi"] = x
					}
				}
			}
		}
	}
	if len(lines) >= 2 {
		if cores, err := strconv.Atoi(lines[len(lines)-1]); err == nil && cores > 0 {
			load["cores"] = float64(cores)
		}
		if f := strings.Fields(lines[len(lines)-2]); len(f) > 0 {
			if x, err := strconv.ParseFloat(f[0], 64); err == nil {
				load["load1"] = x
			}
		}
	}
	if _, ok := load["cores"]; !ok {
		return nil
	}
	return load
}
