# Port forwards and dynamic DNS

Inbound reachability for tunnel devices (10.77.0.2 to 10.77.0.254) behind the exit. Both features live in the
`security` block of the server config and are applied live from the admin portal (`/api/security`), like the rest of
the security settings. Neither touches the bond or tunnel data path: forwards are nftables rules in the existing
`gamebond_fw` table, and dynamic DNS is a small HTTPS client.

## Managed port forwards (`security.firewall.port_forwards`)

```json
"firewall": {
  "enabled": true,
  "port_forwards": [
    { "id": "mc", "enabled": true, "proto": "tcp", "public_port": 25565,
      "target": "10.77.0.3", "target_port": 25565, "sources": ["198.51.100.0/24"], "comment": "Minecraft" }
  ]
}
```

| field | meaning |
| --- | --- |
| `id` | 1 to 24 lowercase letters, digits, `-` or `_`; unique. Counters are reported as `pf_<id>` (address rewrite) and `pfa_<id>` (accepted) |
| `proto` | `tcp` or `udp`. One forward per protocol and port; to publish both, add two forwards |
| `public_port` | port on the server's public address, 1 to 65535 |
| `target`, `target_port` | the device's tunnel address and port; `target_port` 0 means the same as `public_port` |
| `sources` | optional allow-list of IPv4 addresses or networks. Other sources are not rewritten, so they reach nothing |
| `enabled`, `comment` | disabled forwards are kept but not rendered |

How it is rendered, all inside the same `nft -f -` transaction that replaces the table:

- a `port_forward` nat chain (prerouting, priority -100) rewrites traffic that arrives on a non-tunnel interface
  for one of the server's own addresses (`fib daddr type local`) to `target:target_port`;
- the forward chain accepts the translated new connections (`ct status dnat`, to that device and port). They sit
  after the operator's own rules and before segmentation and the default inbound policy. So an explicit `deny`
  rule still wins over a forward, a forward works with `default_inbound: deny`, and intrusion-prevention and
  country blocks (which come first) still apply. Replies need no rule (conntrack).

Validation (the whole apply is refused, and the previous rules stay in force, on any failure):

- the target must be a tunnel device address (10.77.0.2 to 10.77.0.254). Zone members are validated to that same
  range, so a known zone member is always acceptable and an address outside the subnet never is;
- a public port may not repeat for the same protocol, and may not be a port the server uses: DNS (53 tcp and udp),
  853 tcp, 4436 udp (stream gateway), 9445 tcp (TLS inspection), the bond transport port and the admin portal port.
  The last two are supplied by the host process (`security.Options.ReservedPorts`, wired in `cmd/edge`), so they
  follow the running configuration;
- at most 64 forwards, at most 16 per device, at most 8 sources per forward; comments use the same restricted
  character set as rules, so nothing can break out of the nft script;
- enabled forwards need the firewall switched on (they are firewall rules).

Notes: the device must route its replies through the tunnel (it does, the server is its default gateway). A
forward does not cut connections already open when it is removed (use `flush_connections`). Hairpin access (a
device using the public address) is not handled.

## Dynamic DNS (`security.ddns`)

```json
"ddns": {
  "enabled": true,
  "provider": "cloudflare",
  "interval_seconds": 300,
  "cloudflare": { "zone_id": "<32 hex>", "record_name": "home.example.com", "ttl": 1, "proxied": false }
}
```

```json
"ddns": {
  "enabled": true,
  "provider": "generic",
  "generic": { "url": "https://dyn.example.com/update?host=home&ip={ip}", "token_mode": "bearer" }
}
```

The updater asks `ip_source_url` (default `https://api.ipify.org`, must be https) for the public address, accepts
only a public IPv4 address, and calls the provider **only when the address differs from the one it last
published** (or after a configuration change, a new token, or the `ddns_update_now` action). After a restart it
publishes once; the Cloudflare provider first reads the record and writes nothing if it is already correct.

Providers:

- `generic`: an HTTPS update URL. `{ip}` is replaced by the address (omit it if the service uses the request's
  source address). `method` GET (default), POST or PUT. `token_mode`: `bearer` (Authorization header, default),
  `basic` (with `username`; for dyndns2-style services), `url` (the `{token}` placeholder), or `none`.
  `success_contains` can require a word in the body for services that answer 200 with `badauth`.
- `cloudflare`: keeps one A record current through the Cloudflare API (create if missing, update in place). Use an
  API token limited to "Zone.DNS: Edit" on that zone. Two A records with the same name are refused.

Failures (address lookup, provider, missing token) back off 30 s, 1 min, 2 min ... up to 1 hour, then return to
the normal interval after a success. The last error, public and published address, next check and failure count
are in the portal overview (`ddns`).

### The token is a secret

It is never part of `security` settings: it is not saved in the config file, returned by `/api/security`, or shown
in a form. Set it with the portal actions (`POST /api/security/action`):

- `ddns_set_token` with `{"token": "..."}` (printable characters, no spaces, up to 512), `ddns_clear_token`,
  `ddns_update_now`.

It is stored in `/var/lib/gamebond-ddns/token` (0600, directory 0700; keep that path on a persistent volume, like
`/var/lib/gamebond-inspection`). Every error text is scrubbed of the token before it is stored or logged, transport
errors never include the request URL (which holds the token in `url` mode), and the overview only says
`token_set`. Redirects are followed only to https and at most three times. Operators who put the token in the
`generic.url` themselves will have it saved in the config file, so use `{token}` instead.

## UPnP / NAT-PMP request service: not implemented

LAN devices asking the server to open their own ports was left out on purpose. It cannot be done safely enough
here without a larger change:

- Devices find a UPnP gateway through SSDP multicast and talk NAT-PMP/PCP to their default gateway. The tunnel is
  a routed TUN with /32 devices, so the multicast discovery and a per-device source check would need new listeners
  on the tunnel interface (and the server-protection rules would have to be opened for them), which is data-path
  adjacent and out of scope.
- Any device that can speak the protocol could then open ports to the internet. A safe version needs a per-device
  allowlist, a port allowlist, a short lease with renewal, hard limits on mappings per device and in total, and
  audit counters. That is the same machinery as the managed forwards above, so the supported route is: the
  operator creates forwards (with limits and validation) in the portal.

If this is wanted later, build it on the same `PortForward` records (a lease expiry field, an allowlist of devices
and port ranges, default off), not as a second path into nftables.
