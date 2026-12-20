# Documentation index (server)

Status as of 2026-12-20. **Current** = matches the code. **Design** = the design record for something built; read it for
intent, not for exact names. **Archive** = finished implementation plans (2026-11-13 to 16), kept for history.

## Current
| Document | Covers |
| --- | --- |
| [security.md](security.md) | Firewall, DNS filtering, IDS/IPS, inspection |
| [linux-router.md](linux-router.md) | Router and gateway functions on the exit (long; use the headings) |
| [gateway-provisioning.md](gateway-provisioning.md) | Provisioning the LAN gateway |
| [remote-access.md](remote-access.md), [port-forwards-ddns.md](port-forwards-ddns.md) | Remote access, port forwards, dynamic DNS |
| [backup.md](backup.md), [traffic-history.md](traffic-history.md) | Config backup, traffic history |
| [lab-api.md](lab-api.md) | The lab automation API |

## Design (`design/`)
| Document | Covers |
| --- | --- |
| [advanced-firewall-design](design/2026-11-13-advanced-firewall-design.md) | The firewall design behind `security.md` |
| [layer2-subsystem-design](design/2026-11-13-layer2-subsystem-design.md) | The L2 switch and gateway design |
| [exit-ha-backbone-design](design/2026-11-16-exit-ha-backbone-design.md) | Exit backbone and high availability |

## Archive (`archive/plans/`)
Six implementation plans: advanced firewall, linux gateway foundation, layer-2 gateway and tunnel integration, gVisor layer-2
parity, live exit backbone rollout. Their tasks are done or superseded; many file paths in them no longer exist.
