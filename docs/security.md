# Security: firewall, DNS filter, intrusion detection

Everything here runs in the server process and is managed from the client's GUI (Network Scanner, Security) through
the admin portal. Settings live in the `security` key of the server config. Saving from the portal applies them
see also [port-forwards-ddns.md](port-forwards-ddns.md) for inbound port forwards and dynamic DNS.
live and then stores them, keeping the other keys and their order; a configuration that does not validate, or that
nftables refuses, changes nothing (all of it applies or none of it does).

```json
"security": {
  "firewall":   { "enabled": true, "default_outbound": "allow", "default_inbound": "allow",
                  "block_dot": false, "force_dns": false,
                  "segmentation": { "isolate_devices": false, "allow": [{ "from": "gaming", "to": "lab" }] },
                  "zones": [{ "name": "gaming", "members": ["10.77.0.3"] }],
                  "rules": [{ "id": "no-telnet", "enabled": true, "action": "deny", "direction": "outbound",
                              "source": "any", "dest": "any", "proto": "tcp", "ports": ["23"], "comment": "" }],
                  "countries": { "mode": "off", "codes": [], "direction": "outbound" } },
  "dns_filter": { "enabled": true, "categories": ["ads", "trackers", "malware"], "enable_lists": [], "disable_lists": [],
                  "custom_lists": [], "block": [], "allow": [], "exempt": [], "block_mode": "nxdomain",
                  "upstreams": ["1.1.1.1:53", "9.9.9.9:53"], "refresh_hours": 12 },
  "ids":        { "mode": "detect", "sensitivity": "medium", "block_minutes": 10, "never_block": [], "detectors": {} },
  "traffic":    { "enabled": true, "rules": [{ "id": "deny-social-path", "enabled": true, "action": "deny",
                  "domains": ["social.example"], "paths": ["/restricted/"], "zones": ["gaming"] }] },
  "inspection": { "enabled": false, "max_sessions": 64, "exhaustion_action": "deny" }
}
```

Unknown keys are refused, so a typo cannot leave a protection silently off.

## Firewall (`firewall/`)

One nftables table, `gamebond_fw`, replaced atomically. A forwarded packet meets, in order: invalid state (drop),
addresses blocked by intrusion prevention (drop, even on open connections), blocked countries (drop),
established/related (accept: replies need no rule), DNS-over-TLS block, your rules (new connections only, first match
wins), segmentation exceptions, device isolation, then the default policy. The server itself is protected from the
tunnel network except for the bond port, DNS (tcp/udp 53 to 10.77.0.1) and ping. Changing a rule does not end a
connection that is already open; the GUI offers "End open connections" (conntrack).

Tested in real network namespaces (`firewall/ns_test.go`, needs root, ip, nft, python3): rule order and counters,
default deny, segmentation one way, country block and allow-only, prevention block surviving a rule change and
lifting, DoT, inbound default deny, forced DNS reaching a listener on 10.77.0.1:53, and removal when switched off.

Limits: 200 rules, 32 zones. Zone members must be 10.77.0.2 to 10.77.0.254 (10.77.0.2 is the client PC).
Rules can also match country-code regions (up to 16 per rule and 40 distinct codes overall) and the built-in
service labels `dns`, `http`, `tls`, `quic`, `ssh`, and `mail`. Service labels are port groups enforced directly by
nftables; they identify common services, not a specific vendor application. Region data must load before a rule
using it can replace the active firewall policy. Domain suffix and URL path rules are in the `traffic` section.
DNS over HTTPS cannot be blocked by port and is not.
Remote-access VPN peers (see `docs/remote-access.md`) are the reserved zone `vpn`; rules can match them with
`"direction": "remote"` or `zone:vpn`, and the firewall cannot be switched off while remote access is on.

## Domain rules and traffic identification (`traffic/`)

Domain rules are checked by the filtering DNS server before it contacts an upstream. `deny` answers NXDOMAIN,
`allow` bypasses DNS block lists for that domain, and `log` leaves the DNS result unchanged. Domain patterns are
exact names or suffixes; `*.example.com` includes the base domain and its subdomains. Rules can optionally name firewall
zones; a rule then applies only to devices in one of those zones. Leave `zones` empty to apply it to all devices. This requires devices to use
the GameBond resolver (or `firewall.force_dns`). DNS over HTTPS and DNS over TLS can bypass this policy unless the
firewall blocks DoT or the device's own DNS settings are controlled.

The traffic summary keeps a bounded set of recent IPv4 flows. It reads visible TLS SNI and cleartext HTTP Host
metadata when those fields fit in one packet, associates recent DNS answers with destinations, and labels common
services from ports. DNS/IP association is low confidence because CDNs and shared hosting reuse addresses. It does
not retain packet payloads, reassemble streams, identify vendor applications, inspect QUIC, or decrypt traffic unless
TLS inspection is explicitly enabled. Unknown traffic stays `unknown`.

Optional long-term per-device counters (off by default, counters only) are described in [traffic-history.md](traffic-history.md).

## TLS inspection and URL paths (`inspection/`)

Inspection is off by default. When enabled, the firewall redirects tunnel-device TCP/443 flows to the local
inspection proxy. It intercepts HTTP/1.1 over TLS, creates a per-host leaf certificate signed by the local GameBond
inspection CA, checks URL path-prefix rules, and opens a separate TLS connection whose upstream certificate is
verified using the system roots. The CA private key is held in the persistent Docker volume `inspection-ca` with
restricted file permissions. The portal action `export_inspection_ca` returns only the public CA certificate and
SHA-256 fingerprint; install the certificate as a trusted root on every managed device before enabling inspection.
The server cannot install trust on devices for you.

`max_sessions` is the hard cap on active intercepted TCP/TLS sessions (1 to 512; default 64). At capacity,
`exhaustion_action` is `deny` or a raw TCP `bypass` before TLS termination. Once interception has started, handshake,
certificate, or upstream errors close the connection; they never fall back to a raw relay. The proxy currently
supports TCP/TLS carrying HTTP/1.1. QUIC/UDP 443, HTTP/2-only clients, WebSocket upgrades, certificate-pinned apps,
mutual TLS, IP-literal SNI, and hidden/absent SNI are not inspectable and may fail. TLS interception is a sensitive
operation: the trusted CA can impersonate any site to devices that trust it. Back up the Docker volume securely;
replacing the CA requires exporting and installing the new certificate on every device.
The Compose service has a 1 GiB memory limit. Raising `max_sessions` above its default of 64 increases per-session
TLS and HTTP buffering; increase it only for the expected number of concurrent intercepted connections.

## Country filter (`geoip/`)

Aggregated per-country lists from ipdeny.com, fetched over https, cached under `/tmp/gamebond-geo` (tmpfs), refreshed
daily, stale data kept on failure. Allow-only mode with no data loaded is skipped with a warning rather than
black-holing the tunnel. Accuracy is that of the lists.

## DNS filter (`dnsfilter/`)

A DNS server on 10.77.0.1:53 forwards to `upstreams` and answers NXDOMAIN (or 0.0.0.0/::) for names on the active
lists. Devices use it when their DNS is 10.77.0.1, or all devices do with `firewall.force_dns` (redirects port 53).
Lists are fetched at runtime and never copied into this repository; each is conditional-GET refreshed
(`refresh_hours`), stale data is kept on failure, and only https URLs that do not resolve to private addresses are
fetched. Domains are held as 64-bit hashes (about 8 bytes each, capped at 8 million active). One tolerant parser
reads hosts files, plain domain lists, wildcard lists and the domain rules of ad-block lists (`||host^`); cosmetic
rules, paths, patterns, browser-only options and `@@` exceptions are skipped. A domain on several lists is counted
once and credited to the first.

| Project | Licence (as checked) | Used as |
|---|---|---|
| StevenBlack/hosts | MIT | unified hosts and extensions |
| hagezi/dns-blocklists | GPL-3.0 | wildcard lists via jsDelivr |
| AdguardTeam/AdGuardSDNSFilter | GPL-3.0 | filter.txt |
| blocklistproject/Lists | Unlicense | per-category lists |
| easylist/easylist | not verified | EasyList/EasyPrivacy, DNS-expressible rules only |
| badmojr/1Hosts | MPL-2.0 | Lite and Xtra |
| Perflyst/PiHoleBlocklist | MIT | smart TV and Android lists |
| sjhgvr/oisd | unconfirmed | domainswild2 |
| AdAway | GPLv3+ (project) | hosts file |
| mullvad/dns-blocklists | not verified | reference only: no downloadable list could be verified |

Because the lists are fetched from their publishers at runtime, nothing here redistributes them; they stay under
their authors' licences. Regex lists are not supported. With every default list of all twelve categories enabled the
process peaked near 95 MB resident in a test (container limit 256 MB); a very large custom selection will use more.

## Intrusion detection and prevention (`ids/`)

Follows the vocabulary of NIST SP 800-94: this is network behaviour analysis (flow and header behaviour, plus
DNS questions), not payload inspection, so on its own it cannot recognise a specific exploit (see the optional signature matcher below). Ten behaviour detectors (port scan, SYN
flood, UDP flood, ICMP flood, brute force, risky port, inbound scan, inbound flood, DNS anomaly, upload anomaly), each
with an action (alert or block) and threshold; `sensitivity` scales every threshold. Modes: `off`, `detect`,
`prevent`. Prevention adds the address to a timed block set in the firewall, longer each repeat within 24 h (cap 24 h).
10.77.0.1, 10.77.0.2 and `never_block` are never blocked. Blocking needs the firewall to be on.

### Threat feeds and payload signatures

Two further detectors, `threat_feed` and `signature`, are off until configured and, like every detector, default to
`alert`. Neither blocks anything in `detect` mode (it shows `would_block`); blocking needs `mode: "prevent"` and the
`block` action. Matching is on the packet path under the existing tap, with no per-packet allocation; matches are
queued (bounded to 256, one per rule/feed, device and remote address per 30 s) and become events on the next tick.

```json
"ids": { "mode": "detect",
  "threat_feed": { "enabled": true, "refresh_hours": 12, "max_entries": 200000,
                   "sources": [ { "id": "drop",  "url": "https://feeds.example.net/drop.txt" },
                                { "id": "local", "file": "/data/ids/blocklist.txt" } ] },
  "signatures":  { "enabled": true, "rules_file": "/data/ids/rules.json",
                   "rules": [ { "id": "c2-dns", "proto": "dns", "pattern": "evil-c2.example", "severity": "high" } ] },
  "detectors":   { "threat_feed": { "action": "block" } } }
```

**Threat feed.** IPv4 addresses and CIDRs, one per line (first field; text after `#` or `;` is ignored, so Spamhaus
DROP, FireHOL netsets and abuse.ch IP lists work). IPv6, private or reserved ranges, and prefixes broader than /8 are
skipped. A source is an `https` URL (same fetch rules as the DNS filter lists: public addresses only, https-only
redirects, conditional GET, stale data kept on failure) or an absolute local file path (re-read when it changes). Nothing
is fetched while `threat_feed.enabled` is false or the mode is `off`. Limits: 8 sources, 32 MiB per source, `max_entries`
(default 200,000, at most 2,000,000) across all sources; a source that would exceed it is not loaded and the error is
shown. Lookup is a 64K-bit /16 table in front of sorted per-prefix arrays (about 8 bytes per entry, built once per
refresh). Traffic between a tunnel device and a listed address, in either direction, is a finding. The event's
`offender` is the listed remote address (this is what prevent mode blocks, for the time in `block_minutes`), `peer` is the
device and `rule` is the source id. Only public addresses are blocked, and never `never_block` entries: add your own
upstream resolvers and anything else that must stay reachable there, since a feed can list a shared or CDN address.

**Signatures.** Literal, case-insensitive patterns only (no regular expressions, so no backtracking cost), matched
against one field the packet path can see in cleartext:

| `proto` | field matched | `match` values (default first) | default `ports` |
|---|---|---|---|
| `dns` | name of a query the filtering resolver saw | `domain` (name or subdomain), `exact`, `contains` | none (not a packet match) |
| `tls` | SNI in a ClientHello that fits one packet | `domain`, `exact`, `contains` | 443 |
| `http` | request target (`field: "uri"`, default) | `contains`, `prefix`, `exact` | 80, 8080 |
| `http` | `Host` header (`field: "host"`) | `domain`, `exact`, `contains` | 80, 8080 |

Rule fields: `id` (unique, `a-z0-9_-`, up to 48), `proto`, `pattern` (printable ASCII, at most 64 characters; domains
need two labels, `contains` needs 4 characters, a uri `prefix` starts with `/`), optional `field`, `match`, `ports` (up to
16), `severity` (`low`, `medium` default, `high`), `action` (`alert` default, or `block`, which is refused for `dns` rules
because a DNS name has no remote address and blocking the device would cut it off), `enabled`, `comment`. A rule's own
`action` wins over the detector's; without one, the detector's action (default `alert`) applies. A rules file is JSON
`{"version": 1, "rules": [...]}` with unknown fields, trailing data, duplicate ids and duplicate domain patterns refused;
it is validated when the settings are applied (a bad file rejects the whole configuration) and reloaded when its
modification time changes (a bad reload keeps the previous rules and shows the error in the status). At most 512 rules
and 1 MiB of rules file. For tls and http matches the offender is the remote address and the peer the device; for dns
the offender is the device and the peer the name.

What it does not do: reassemble streams (a ClientHello or request split across packets is missed), decode percent-escapes
or compressed bodies, read QUIC, HTTP/2, DoH or any encrypted content, or look at DNS that does not go through the
GameBond resolver. It is a tripwire for known strings, not an intrusion prevention engine, and a determined sender evades
it trivially.

## Container

`compose.yaml` adds `NET_BIND_SERVICE` (all capabilities are otherwise dropped) so the filter can bind port 53;
`conntrack` is in the image. Not verified: running the full container end to end with the filter bound to 10.77.0.1:53
on real hardware, and a real client's LAN devices using 10.77.0.1 as DNS through the client's gateway.
