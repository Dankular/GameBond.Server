# GameBond.Server

The GameBond edge server: the `cmd/edge` binary, its container image, and the update probe.

- Image: built by GitHub Actions on every push to `main` and published as
  `ghcr.io/dankular/gamebond-server:<commit>` (the commit is also what the server reports to clients).
- `tools/host-forward.sh`: run on the Docker host (not in the container) to forward every public port the host does not use into the container; the container then forwards them to the tunnel client, which answers only where a program is listening (reverse proxy). `GAMEBOND_REVERSE_FORWARD=0` disables the container side; `GAMEBOND_REVERSE_DENY_TCP` / `_UDP` list ports never forwarded (defaults 8443 and 4433).
- `tools/server-probe.sh` + `tools/gamebond-probe.service`: run on the VPS; watch this repo's
  `server-image` workflow and, on a new successful build, pull the image, recreate the container,
  wait for readiness and roll back if it does not come up.
- Shared protocol code lives in [GameBond.Core](https://github.com/Dankular/GameBond.Core);
  the client is [GameBond.Client](https://github.com/Dankular/GameBond.Client).

## Operations notes

**Profiling an exit.** With `"pprof_addr": "127.0.0.1:6060"` (set in `fleet/fleet.json`; loopback only, and the container has no curl) run on the host: `nsenter -t $(docker inspect -f '{{.State.Pid}}' gamebond-native-server-1) -n curl -s 'http://127.0.0.1:6060/cpu?seconds=10' > cpu.prof`, then `go tool pprof -top cpu.prof`. `/allocs` is also served. The exit's per-second status JSON (`docker logs --since 2s <container> | tail -1`) carries `queues.transmit`, `transport.send` (including the `BulkHold*` counters) and per-path budget stats.

**Rolling deploy without dropping the client.** Deploy the standbys first with the client running (`tools\deploy-exits.ps1 -ImageTag <sha> -KeysDir <keys> -OnlyNodes apps`, then `ionos`). To update the active exit, send SIGWINCH to the exit process (a `/proc` scan inside the container, not tini) so it announces a drain and the client moves to a ready standby in about two seconds, deploy that node, then drain the standby and send SIGCONT to bring the client back. `sw01` is a control plane, never an exit: always pass `-OnlyNodes`.

Environment variables read by the edge (all optional):

| Variable | Effect |
| --- | --- |
| `GAMEBOND_STREAM=0` | do not start the TCP stream gateway |
| `GAMEBOND_STREAM_ALLOW_PRIVATE=1` | let the gateway connect to private/loopback/reserved addresses (refused by default) |
| `GAMEBOND_STREAM_LOG_INTERVAL` | how often an active stream logs its counters (Go duration, default `10s`, minimum `1s`) |
| `GAMEBOND_METRICS_ADDR` | serve Prometheus metrics on this **loopback IPv4** `host:port` (e.g. `127.0.0.1:9100`); reach it with `docker exec` or publish it deliberately |
| `GAMEBOND_SYSLOG_ADDR` | export standard-library log records as RFC 5424 over UDP to `host:port`, or over TLS with RFC 5425 octet counting to `tls://host:port`; bounded queue drops are counted |
| `GAMEBOND_SYSLOG_CA_FILE` | optional PEM CA bundle added to system roots for verifying a private TLS syslog collector; requires `GAMEBOND_SYSLOG_ADDR=tls://host:port` |

V1 scope is generic Linux nodes (FRR, mstpd, Keepalived, hostapd and wpa_supplicant), one host, and
real-time emulation. Vendor control planes, clustered execution and accelerated simulation are outside
this version. Set `lab_mode: true` in the edge JSON config when studying deliberately impaired paths;
it disables adaptive loss protection and jitter-based reorder smoothing for GameBond sessions.

### Single-host network labs

The Admin portal's **Labs → Topology Designer** page and the Speedify dashboard editor save and apply
versioned topology definitions. The Linux Docker backend starts one isolated container per node and
one internal Docker bridge network per point-to-point link. Build the generic node image with
`docker build -f Dockerfile.lab-node -t gamebond-lab-node:0.1 .`. The Docker host must have the `runsc`
runtime installed and registered with Docker. Configure the edge process with
`GAMEBOND_LAB_DOCKER_SOCKET`, `GAMEBOND_LAB_RUNTIME=runsc`, and `GAMEBOND_LAB_NODE_IMAGE=gamebond-lab-node:0.1`.
The opt-in `compose.lab.yaml` override mounts the socket and sets these values; use it with
`docker compose -f compose.yaml -f compose.lab.yaml up -d`. The engine applies
per-node memory, PID, and CPU-share limits; per-link delay, jitter, loss, corruption, and bandwidth;
and provides pause/resume, node restart, link fault actions, counters, packet capture, and allowlisted
assertions. Node CPU and memory use Docker stats, while link counters feed the topology flow display.
The node image includes FRR, mstpd, Keepalived, hostapd, wpa_supplicant, and Net-SNMP. Nodes may enable
`snmpd` with an explicit `daemon_config.snmpd` access policy, or `sflow` with
`daemon_config.sflow` JSON such as `{"collector":"192.0.2.10:6343","agent_ip":"192.0.2.1","polling_seconds":30}`.
The built-in sFlow v5 exporter sends generic interface counter samples; its collector must be reachable
over the lab topology. The designer shows live per-link counters and offers bounded packet captures.
The override also starts the `labd` host-shaper sidecar. It needs the Docker network namespace
directory mounted read-only and `SYS_ADMIN`/`NET_ADMIN` capabilities to apply qdiscs inside only
containers labeled as GameBond lab nodes. The node containers themselves run under `runsc` with a
read-only root filesystem, dropped capabilities, and per-node resource limits.

The admin portal supports `system-admin`, `team-admin`, `editor`, and `viewer` roles through the
protected `admin.users` setting. Each user record has `username`, `team` (lowercase team ID), `role`,
and a scrypt `password_hash`. Every configured team must have at least one system-admin or team-admin.
Team admins can add and remove editors/viewers from their team; system admins can provision teams.
Saved topologies and active runtime managers are separated by team. Editors can author, apply,
configure, and open node consoles; viewers can inspect, capture, and run declared checks. The legacy
`admin.password_hash` login remains a system-admin in team `default` when `admin.users` is absent.

The authenticated JSON API is the v1 automation hook for Ansible and Python. It uses the portal login
endpoint to issue an HttpOnly session cookie plus CSRF token; see [Lab API](docs/lab-api.md) for the
topology, status, action, capture, check, and team-user endpoints. Dedicated NETCONF and gNMI services
are not part of the generic Linux v1 runtime.

The Docker Engine socket is a host-control interface, so keep this opt-in and restrict access to the
trusted host. With no socket/runtime/image configuration, topology save and editing remain available,
but the portal reports that no lab runtime is connected.

Container entrypoint: `GAMEBOND_ALLOW_PRIVATE_FORWARD=1` disables the forward filter that stops tunnel
clients reaching private ranges (the container bridge, the Docker host, RFC 1918, ...) through the server.
Traffic between tunnel addresses is still forwarded.

Layer 2 RA Guard is opt-in per ingress port. Set `l2.ra_guard_tunnel` for the bond/tunnel port, or
`ra_guard: true` on an authorized session in the broker members file. Keep gateway service ports unguarded;
the config validator rejects `l2.ra_guard_exit` when the gVisor gateway owns that port.

The gVisor gateway can also police control frames delivered to its service port. Set
`l2.control_plane_pps` to an aggregate rate from 1 to 1,000,000 frames per second; zero leaves it off.
For independent protocol limits, set `l2.control_plane_rates` with class rates such as `arp_pps`,
`dhcpv4_pps`, `dhcpv6_pps`, `neighbor_discovery_pps`, `router_advertisement_pps`,
`multicast_control_pps`, `mdns_pps`, `lldp_pps`, `eapol_pps`, and `other_pps`; zero leaves a class
unlimited by its class bucket. `burst_seconds` sets the shared class-bucket burst window (default 1 s).
For example, `{"control_plane_rates":{"arp_pps":20,"dhcpv4_pps":100,"burst_seconds":2}}`.
The switch preserves ordinary IP data traffic and counts control-plane drops as `drop_copp`.

Probe watchdog: while watching, `tools/server-probe.sh` recreates the container after
`GAMEBOND_WATCHDOG_STRIKES` (3) consecutive polls where it is exited, missing or unhealthy, at most
`GAMEBOND_WATCHDOG_MAX_RESTARTS` (3) times per `GAMEBOND_WATCHDOG_WINDOW` (600 s). It does nothing during an
update. `touch /var/lib/gamebond-probe/hold` pauses it, for example while you stop the container on purpose.

Tests: `go test ./...` (CI also runs `go vet`, `gofmt -l`, `-race`), `bash tools/test-probe.sh` (watchdog and
update lock against a fake `docker`), and `sudo bash tools/test-forward-filter.sh` (forward filter in network
namespaces; needs root, `ip`, `nft`, `ping`).

**CI gate (needs one manual step):** the probe deploys whatever `main` publishes, and the live
`.github/workflows/server-image.yml` builds and pushes the image without running any tests.
`tools/ci/server-image.yml` is the replacement: it adds a `test` job (gofmt, vet, build, `go test -race`, the shell
tests) that the `image` job needs, and also runs on pull requests. It is kept here because the automation that
prepared it could not push to `.github/workflows/` (the token lacks the `workflow` scope). Install it with:

```bash
cp tools/ci/server-image.yml .github/workflows/server-image.yml
```

## Security

Firewall, country filter, DNS ad/content blocking and intrusion detection: see [docs/security.md](docs/security.md).

## Changelog

Newest first. The server has no version tags: a release is a commit on `main`, built into
`ghcr.io/dankular/gamebond-server:<commit>`, and that commit is what the server reports to clients. Each entry was
written from the diff of that commit. Add an entry under **Unreleased** with every change that alters behaviour and
give it the commit once it is pushed. Most commits here only move the [GameBond.Core](https://github.com/Dankular/GameBond.Core)
pin; the Core changelog has the detail, summarised below.

### Unreleased

2026-12-19, exit throughput and CPU (Core pins in the commit subjects):
- `91ca050` `pprof_addr`: optional loopback-only CPU and allocation profile endpoint. A profile showed 36% of exit CPU was failover state sync encoding.
- `f78ec88` A standby no longer counts its own L2 frames as client data (it never applied failover snapshots because it thought it was serving). Continuous failover sync now carries 128 KiB of repairs per snapshot; the full 8 MiB repair cache is sent only while draining. Netcup idle CPU fell from 62% to about 41%. Standbys still reject snapshots with `restore-invalid GameBond recovery state` and `delta-base`; that restore bug is open.
- `882c64c`, `83c9e05` CoDel removed from the exits; the `codel` key is accepted and ignored.
- Core pins `022f78f`, `4c7a853`, `097d7e3`, `b1f877c`, `a2000b8`, `bed778e`: the bloat guard, pinned-flow spill, deeper transmit queue, small-copy exemption, pacer burst credit and hold counters described in the Core changelog. The exits run `bed778e`.
- **`spin_window_us` is off, deliberately.** It was removed in `9494688` because the exit burned more than one of its two cores polling, re-enabled in `7b6d21f` on the theory that 1 ms epoll rounding capped the ramp, and removed again in `51873bd`: it made no measurable difference (the real cause was the pacer burst credit) and it held netcup's load average near 2.9. Do not turn it on without a measurement that shows a gain.
- `strict_duplication`, `evidence_hold`, `policy_seed`, `repair_fast_dup`, `short_striped` and `send_batch` exist as config keys and are off by default.

- Security: stateful firewall with segmentation, region and common-service rules; DNS domain/ad/content filtering; bounded flow identification; behaviour-based IDS/IPS; optional TCP/TLS HTTP/1.1 inspection with URL path rules and a configurable concurrent-session cap. TLS inspection is off by default and requires installing the server's exported CA on each device. Managed through the admin portal (`/api/security`).

### 2026-11-12, Core v0.1.5 to v0.1.17
- `1df93fe` Core v0.1.17: a line is no longer declared down because BFD frames were lost while data still arrives.
- `dbc77fe` Core v0.1.16: loss feedback is sent the moment a gap shows, supervision frames keep their cadence through bursts.
- `d09cb1f` Core v0.1.15: receiver feedback now carries the selective-ack bitmap (it was never filled in).
- `c61794a` Core v0.1.14: redundancy copies still go to a BFD-down line, so a false failure cannot leave one copy.
- `b880fff` Core v0.1.13: stream acks no longer walk the whole connection history (this skips v0.1.12, which only added drop counters).
- `3527a44` Core v0.1.11: gentler stream delay shrink, 4 MiB windows.
- `11418f1` Core v0.1.10: striping only while every path is calm.
- `b91d10d` Core v0.1.9: striped flows protected by adaptive parity.
- `7369d12` Core v0.1.8 and **new config key `stripe_above_mbps`** (0 to 1000, 0 keeps every flow duplicated): a bulk flow above
  this sustained rate is split across the paths instead of duplicated. Out-of-range values are rejected at load.
- `fce91f3` Core v0.1.7: bonded TCP is delivered on first arrival.
- `66e74fc` Core v0.1.6: IEC 62439-3 / 802.1CB elimination window, UDP first-arrival, supervision frames.
- `41142b6` **stream moved to Core v0.1.5**: 1,889 lines (`stream/conn.go`, `endpoint.go`, `gateway.go`) removed from this
  repo; `cmd/edge` imports Core's `stream`.
- `ec1abdc` Core v0.1.4 and **CAKE egress queue.** `tools/container-entrypoint.sh` sets CAKE with `diffserv4 flows ecn` on the WAN
  device and `gamebond0` (falls back to `fq_codel ecn`, then continues without). Set `GAMEBOND_EGRESS_MBIT` to shape to a known
  uplink; unset leaves it unshaped.
- `5c5f826` Core v0.1.3: assertive delay floor 40 ms, copy-carrying paths can grow.
- `f1af690` Core v0.1.2: fixed 10% delay back-off, deeper bulk queue.

### 2026-11-12, hardening (merge of PR #1, `c5efc5e`)
- `b2f8215` **stream: acknowledge only stored data.** An ack for data that was discarded made the sender drop it from its
  retransmission state and the stream stalled. Reaped or failed streams now release the upstream socket, and the gateway
  refuses destinations that are not globally routable unicast IPv4 (loopback, RFC 1918, link-local, CGNAT, multicast,
  reserved), checked on the address actually connected to.
  `GAMEBOND_STREAM_ALLOW_PRIVATE=1` turns it off; `GAMEBOND_STREAM_LOG_INTERVAL` sets how often a stream logs (default 10 s).
- `3e24644` **adminportal:** password hashing is bounded (scrypt needs about 32 MiB each, so a parallel burst of logins could exhaust the
  container); a config save is read back and the old text restored if it differs, so a short write cannot leave a file the
  entrypoint refuses to start from.
- `6ec3098` **edge:** transient receive errors (buffer or memory pressure, ICMP surfaced on read) no longer stop the server;
  opt-in Prometheus metrics with `GAMEBOND_METRICS_ADDR`, loopback IPv4 only because the endpoint has no authentication.
- `01963b9` **deploy:** the update probe doubles as a watchdog (recreates the container after 3 bad polls, at most 3 times per 600 s,
  never during an update, paused by a `hold` file); the container entrypoint filters forwarded traffic so tunnel clients cannot
  reach the container bridge, the Docker host or private ranges (`GAMEBOND_ALLOW_PRIVATE_FORWARD=1` turns it off); the probe's
  update lock is released after each update (it used to stay held); a proposed CI workflow adds a test gate in `tools/ci/`.

### 2026-11-12, Core v0.1.0 and v0.1.1
- `24b7f2c` Core v0.1.1: rate controller ramps through random loss, CoDel sized for LEO paths.
- `66f4fb7` Depends on the published GameBond.Core v0.1.0; builds with Go 1.26.
- `cb040c5` Initial import of the server from GameBond.Client: `cmd/edge`, `edge`, `adminportal`, `adminauth`, `stream`, `tools`
  (entrypoint, probe, systemd unit), Dockerfile and the image workflow (38 files, 5,247 lines).
