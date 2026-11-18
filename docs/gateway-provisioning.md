# Exit gateway provisioning

`provisioning` is the topology assignment carried in the authenticated GB03
`READY` handshake. It contains a monotonically increasing per-exit revision,
topology/segment/exit IDs, the exit's role, and the point-to-point gVisor link
addressing. It never contains DHCP leases.

## Roles

- `primary` requires the exit's `l2.bridge` and makes that exit the sole DHCP
  authority for the segment. `dhcp_authority_id` must equal `exit_id`.
- `passthrough` requires a broker-attached segment endpoint, has no local
  `l2.bridge`, and names the primary in `dhcp_authority_id`. The endpoint can
  be a local `l2.segment_socket_path` or an authenticated TCP attachment over
  the private WireGuard mesh (`l2.segment_remote_address`). A primary can expose
  the broker through `l2.segment_listen_address`. It carries Ethernet frames to
  the shared gateway and does not run a DHCP server.
- `disabled` carries no DHCP authority and disables the client's provisioned
  gVisor route.

Example assignment for the primary:

```json
{
  "provisioning": {
    "revision": 1,
    "topology_id": "home",
    "segment_id": "home-lan",
    "exit_id": "ionos-exit",
    "mode": "primary",
    "link": {
      "client_address": "10.78.0.2/24",
      "exit_address": "10.78.0.1",
      "mtu": 1400
    },
    "gateway_address": "10.78.0.1",
    "dhcp_authority_id": "ionos-exit",
    "routes": ["192.168.50.0/24", "172.22.4.0/24"]
  }
}
```

Every passthrough exit gets its own `exit_id`, link address, and increasing
revision; it names the same `dhcp_authority_id` as the primary. Its `l2`
configuration attaches to the broker segment and omits `bridge`, so DHCP
leases remain in one gateway instance rather than being copied to exits.
When several broker member ports carry the same logical edge across exits,
give those members the same optional `mobility_group`. The switch then treats
MAC movement between those attachments as one endpoint handoff instead of a
loop, while unrelated segment members retain normal loop protection.

`routes` is optional and applies IPv4 prefixes through the provisioned exit.
Prefixes must be canonical CIDRs, cannot be the default route, and are limited
to 32 entries. The deployment helper accepts them through `-GatewayRoutes` and
assigns the same list to each exit, so the client keeps the routes when it
fails over. The field is omitted when empty to remain compatible with clients
that predate route lists. Clients must support route lists before any nonempty
list is sent.

The provisioned link client IP is added to the server session's accepted
tunnel IPs automatically. On SIGHUP, the edge validates the full replacement
config and sends a newer assignment to connected clients from the packet-loop
actor. A role, segment attachment, or link-address change exits with the
existing supervised restart code so the process starts the matching gateway
or passthrough runtime from the new config. Policy-only primary-gateway reloads
continue in place. The client applies the authenticated assignment to its
gVisor IP link; bridged Ethernet frames continue over the same bond.

This is config-backed provisioning, not automatic bootstrap enrollment: an
operator or topology controller still writes each exit's validated config and
signals SIGHUP. The current system does not discover exits or assign topology
IDs on its own.
