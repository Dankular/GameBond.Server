# Remote access VPN (`remoteaccess/`)

An optional road-warrior WireGuard VPN: a phone or laptop connects to the exit and reaches the LAN behind it.
It is **off by default**. Nothing is created, opened or changed unless the server config has a `remote_access`
section with `"enabled": true`. It uses its own WireGuard interface (`gbra0`) and does not touch the bond tunnel,
the exit backbone mesh or any other interface.

```json
"remote_access": {
  "enabled": true,
  "endpoint": "vpn.example.com:51821",
  "listen_port": 51821,
  "interface": "gbra0",
  "subnet": "10.78.0.0/24",
  "private_key_file": "/var/lib/gamebond-remoteaccess/server.key",
  "dns": "10.77.0.1",
  "routes": ["10.77.0.0/24"],
  "masquerade": true,
  "peers": [
    { "name": "phone", "public_key": "<base64>", "address": "10.78.0.2", "allowed_zones": [] }
  ]
}
```

Only `enabled` and `endpoint` need setting; everything else shows its default. Unknown keys are refused (like
`security`), and the whole section is validated when the config is loaded, so a typo stops the load rather than
leaving the VPN half configured.

| Key | Meaning |
|---|---|
| `endpoint` | Public `host:port` peers connect to. Required when enabled. Written into peer configs. |
| `listen_port` | UDP port on the exit (1024-65535, not 4433/4436). Default 51821. |
| `subnet` | Dedicated private VPN network, /16 to /29, must not overlap `10.77.0.0/24`. The server takes the first host. |
| `private_key_file` | Server WireGuard key, created with mode 0600 on first use. Keep it in a persistent volume. |
| `dns` | Optional resolver for peers (for example `10.77.0.1`, the filtering DNS). |
| `routes` | What peers send into the VPN (their AllowedIPs besides the VPN subnet). Private networks only; never `0.0.0.0/0`. Default `10.77.0.0/24`. |
| `masquerade` | Default true. LAN devices have no route back to the VPN subnet, so peer traffic is rewritten to the server's tunnel address. |
| peer `name` | 1-24 of `a-z 0-9 _ -`, unique. |
| peer `public_key` | The peer's WireGuard public key. The server never stores a peer private key. |
| peer `address` | Address in `subnet`; assigned (lowest free) when added through the portal. |
| peer `allowed_zones` | Optional firewall zone names. Empty: the whole LAN. Otherwise the peer reaches only those zones. |

Limits: 64 peers, 8 zones per peer, 8 routes.

## Firewall: VPN peers are a zone

Remote access requires the firewall (`security.firewall.enabled`); it is refused otherwise, and the firewall cannot
be switched off while it is on. The peers form the reserved zone `vpn` (so a user zone cannot be named `vpn`).
Added to the `gamebond_fw` table, in the same atomic replace as every other rule:

1. Input: everything arriving on the VPN interface that is not a reply is dropped (`vpn_host`): peers cannot reach
   the exit host at all (no ping, no DNS, no admin portal). The WireGuard port itself arrives on the public
   interface and is unaffected.
2. Forward: packets from the VPN interface must come from a peer address (`vpn_spoof`).
3. Your rules (new connections, first match wins) see VPN traffic too. Use `"direction": "remote"` (traffic arriving
   from a peer; `source`/`dest` may be `zone:vpn`) or the existing `inbound` direction.
4. Then the VPN policy: per-peer allowed zones (`vpn`, then `vpn_zone` drops the rest of that peer), otherwise
   VPN to tunnel LAN is accepted (`vpn_lan`), anything else from a peer is dropped (`vpn_deny`: no internet through
   the exit), and nothing starts a connection to a peer (`vpn_in`; replies are allowed by connection tracking).
5. NAT: `masquerade` source-NATs the VPN subnet leaving through the tunnel.

This sits before `default_inbound`/`default_outbound`, so those defaults do not accidentally cut off or open up
peers. Counters for each rule show in the firewall status under the comments above.

## Applying: all or none

Adding or removing a peer, or saving the section, runs in this order: validate (config, peer zones exist), install
the firewall zone (nftables is atomic and refuses a bad script), then bring up the interface (`ip link`, `wg
syncconf` fed through stdin, `ip address`, `ip link set up`). If the interface step fails, the firewall is put
back as it was and an interface created by this call is removed; if the firewall step fails, the interface is not
touched. The config file is only written after both succeed. The server key travels on stdin and is scrubbed from
error text; it is never on a command line.

## Admin portal (same session, CSRF and config-persistence pattern as `/api/security`)

| Request | Effect |
|---|---|
| `GET /api/remote-access` | State: enabled/active, endpoint, subnet, peers (public keys), firewall zones, server public key. No private keys. |
| `POST /api/remote-access/peers` `{name, public_key?, allowed_zones?}` | Adds a peer, applies it live, saves `remote_access`. Returns `result.config` (the QR-ready text) and, only if you did not give a `public_key`, a freshly generated `result.private_key`. |
| `POST /api/remote-access/peers/remove` `{name}` | Removes a peer, applies, saves. |
| `GET /api/remote-access/config?name=` | Config text for a stored peer, with `PrivateKey = <PASTE-PEER-PRIVATE-KEY>`; `qr_text` is the same string. |

The config text is exactly what the WireGuard mobile apps scan: render `config` / `qr_text` as a QR code in the
client. When the server generates the key it is returned once in that response and is not stored anywhere (not in
the config file, the portal log or memory after the response), so show it immediately and tell the user to save
it. Generating the key on the phone and pasting only the public key avoids the server ever seeing it, and is the
preferred route.

## Not verified / limits

- Unit tests cover config validation, address allocation, config rendering, the rendered nftables policy, and the
  all-or-none apply with fake `ip`/`wg`/`nft`. Nothing here was run against a real WireGuard interface: that needs
  root, `wg`, `ip` and the kernel module (a namespace test in the style of `firewall/ns_test.go` is the next step).
- The container needs `NET_ADMIN`, the `wireguard` kernel module and `wireguard-tools` in the image, plus a
  persistent volume for the key file. Nothing in this change alters compose or the image.
- The UDP port must be reachable from the internet (provider firewall, port forward). The software does not open it.
- Peers reach the tunnel LAN `10.77.0.0/24`. Reaching other networks behind the client needs those networks in
  `routes` and a route on the exit; this is not set up for you.
- IPv4 only. No preshared keys. No per-peer bandwidth limits. A removed peer's open connections end when
  WireGuard drops its key; use "End open connections" in the firewall page to cut the rest immediately.
