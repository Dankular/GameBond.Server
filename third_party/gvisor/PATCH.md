# gVisor patch

A trimmed copy of `gvisor.dev/gvisor@v0.0.0-20250503011706-39ed1f5ac29c` (only the 44 packages the server builds, no tests),
used through the `replace` in `go.mod`. One file differs from upstream: `pkg/tcpip/stack/addressable_endpoint_state.go`.

**Why:** the L2 gateway spoofs, so it holds one temporary `/32` endpoint per live flow. On every lookup miss (the first
packet to a new destination) gVisor scanned all endpoints with a subnet-broadcast callback. A `/32` can never match that
callback, so the scan was pure cost and grew with the number of flows: 4.8 us at 100 flows, 167 us at 2,000, 3.7 ms at
20,000 (`l2gw` `BenchmarkAddressMissWithManyFlows`). On netcup it was 20% of CPU during torrenting.

**Change:** the state keeps a list of the endpoints whose prefix is shorter than the address (`wide`) and the scan walks only that list. Lookup results are unchanged: a full-length prefix cannot match the callback, and the exact-address lookup runs first.

**Upgrading gVisor:** copy the new packages, re-apply the `wide` change (search for `isWidePrefix`), re-run the benchmark.
