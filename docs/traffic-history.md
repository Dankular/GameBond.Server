# Traffic history (`traffic/history.go`)

A compact, bounded, on-disk time series of how much each device sent and received per service label. It answers
"what did this device use last week" without keeping flows. The live flow table in `traffic/flow.go` still holds only
the last two minutes of flows; history is separate and holds counters only.

**It is off by default.** It records who used how much and when, which is personal data about the people on the network.

## Privacy

Stored: for each bucket, device IPv4 address, service label, and four counters (up/down bytes and packets).

Never stored: payloads, packet headers, flow records, remote IP addresses, ports, domain names (SNI, HTTP Host, DNS),
URLs, or classifier evidence. The service label is derived from the protocol and remote port only (`dns`, `http`,
`tls`, `quic`, `ssh`, `mail`, `tcp`, `udp`, `icmp`, `other`), so even a domain seen by the classifier cannot leak into
history. Retention is bounded by config and by a hard size cap, and files are created `0600` in a `0700` directory
(default `/var/lib/gamebond-traffic-history`). Deleting that directory erases all history. Disabling history stops
recording but keeps existing data until it ages out or the directory is removed.

Counts are IP-keyed: a device that changes address appears as two devices.

## Configuration

Under `security.traffic.history` (strict, unknown keys are refused; saved and applied live like the rest of `security`):

```json
"traffic": { "history": { "enabled": true, "minute_hours": 48, "hourly_days": 30, "daily_days": 396, "max_megabytes": 64 } }
```

| key | default | range |
| --- | --- | --- |
| `enabled` | false | |
| `minute_hours` | 48 | 1 to 336 |
| `hourly_days` | 30 | 1 to 400 |
| `daily_days` | 396 (about 13 months) | 1 to 3660 |
| `max_megabytes` | 64 | 1 to 4096 |

`history.enabled` is independent of `traffic.enabled` (the flow classifier and domain rules).

## How it works

- **Ingest.** `security.Manager.Tap` calls `Classifier.ObservePacket`, which first calls `History.Observe`. Observe
  reads the IPv4 header only, derives (device, label), and does an atomic add on a per-key cell found through an
  atomically published copy-on-write map. There is no lock and no allocation once a key exists; taking a lock happens only
  when a new (device, label) is first seen or an idle one is dropped. Live keys are capped at 4096; further keys
  count into one overflow cell (device `0.0.0.0`, label `other`) so totals stay right.
- **Aggregate.** Every 5 s a goroutine swaps the cells to zero into the current one-minute bucket. Counters are
  therefore attributed to the minute in which they were drained (at most 5 s of skew).
- **Flush.** Every minute the new minute deltas are appended to disk, completed hours are rolled into hourly buckets,
  completed UTC days into daily buckets, retention is applied and the size cap enforced. A final flush runs on shutdown.
- **Files.** `m-<hour>.seg` (minute deltas), `h-<day>.seg` (hourly), `d-<year>.seg` (daily), all append-only. A
  record is a frame `[length][CRC-32C][batch]` written with one write and fsynced. A batch is one bucket, so a rollup
  is all-or-nothing: a torn or corrupt frame fails its checksum, is ignored and is cut off at the next start. Nothing
  is rewritten in place, so there is no half-written state to repair. Minute batches are deltas (summed on load);
  hourly and daily batches replace their bucket.
- **Retention and cap.** Buckets past their retention are dropped from memory and whole expired segment files are
  deleted. If the total size still exceeds `max_megabytes`, the oldest minute segments are deleted first, then hourly,
  then daily (fine detail is cheaper to lose than the long view).
- **Memory.** The three tiers are held in memory for querying, roughly 80 to 100 bytes per (bucket, device, label)
  entry (Go map overhead included). 30 devices with about 4 active labels each over 48 h of minutes is at most
  about 30 MB, less in practice because idle minutes have no entries. Lower `minute_hours` to shrink it.
- **Crash safety.** At most about one minute of counters is lost on a crash or power cut. Data already flushed is intact.

## API

`GET /api/traffic/history` (admin portal, same session and role rules as `/api/security`: system-admin only).

| parameter | meaning |
| --- | --- |
| `device` | IPv4 address; omit for all devices |
| `label` | one service label; omit for all |
| `from`, `to` | unix seconds or RFC 3339; default `to` = now, `from` = `to` minus 24 h |
| `step` | `1m`, `1h`, `1d` or `auto` (default: minute up to 6 h, hour up to 30 d, otherwise day) |

A query that needs more than 10000 points is refused with 400, as are an unknown label, a bad step or an unparsable
time. If history is not enabled the answer is `{"available": false, "status": {...}}`.

```json
{ "available": true,
  "result": { "from": 1773136800, "to": 1773223200, "step_seconds": 3600,
              "points": [ { "t": 1773136800, "up_bytes": 5900, "up_packets": 59, "down_bytes": 2950, "down_packets": 59 } ],
              "by_label": [ { "label": "tls", "up_bytes": 0, "up_packets": 0, "down_bytes": 0, "down_packets": 0 } ],
              "by_device": [ { "device": "10.77.0.2", "up_bytes": 0, "up_packets": 0, "down_bytes": 0, "down_packets": 0 } ],
              "total": { "up_bytes": 0, "up_packets": 0, "down_bytes": 0, "down_packets": 0 } },
  "status": { "enabled": true, "disk_bytes": 123456, "files": 4, "cap_evictions": 0 } }
```

"Up" is device to internet. Points are sparse (buckets with no traffic are absent). `by_device` (top 100) is omitted when
a device is given. The current hour or day, not yet rolled up, is derived from the finer tier, so the newest data is
included. Bytes are IP packet lengths (headers included, as seen on the tunnel).

## Benchmark

`go test ./traffic -run xxx -bench History -benchmem` (Ryzen 5 4500): `Observe` about 20 ns/op, 0 allocs, same
under parallel load; `ObservePacket` with the classifier on goes from about 99 ns to 117 ns with history on.
