package edge

import (
	"os"
	"runtime"
	"runtime/debug"
)

// DefaultMemoryLimitBytes is the soft Go heap limit applied when GOMEMLIMIT is not set. The exit containers
// run under a 1 GiB cgroup; without a soft limit the collector lets the heap grow into the cgroup limit and the
// kernel OOM-kills the process instead (IONOS exit, 2026-11-20 21:14 UTC). 900 MiB leaves headroom for stacks,
// the runtime and socket buffers, and makes the collector work harder as the heap nears the cgroup ceiling.
const DefaultMemoryLimitBytes = 900 << 20

// DefaultGCPercent is applied when GOGC is not set. The live heap is small (about 50-80 MiB) but the forwarding
// path allocates tens of MiB per second, so the stock 100% setting ran a collection about every 0.8 s on the
// 1-vCPU IONOS exit. 400% ran it less often but let the heap swing to about 800 MiB of the 1 GiB cgroup (live heap
// ~100 MiB), so the soft limit was always close. The allocation churn itself was the failover snapshot (fixed in
// failover_delta.go and Sender.SnapshotState), after which 200% costs a collection every several seconds and keeps
// the heap near 300 MiB.
const DefaultGCPercent = 200

// ApplyMemoryLimit sets the GC target and the soft memory limit and returns the limit. An explicit GOGC or
// GOMEMLIMIT wins.
func ApplyMemoryLimit() int64 {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(DefaultGCPercent)
	}
	if os.Getenv("GOMEMLIMIT") != "" {
		return debug.SetMemoryLimit(-1)
	}
	debug.SetMemoryLimit(DefaultMemoryLimitBytes)
	return DefaultMemoryLimitBytes
}

// RuntimeStats reports Go runtime memory so a memory spike is visible in the stats stream before the kernel acts.
func RuntimeStats() map[string]any {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return map[string]any{
		"heap_alloc_bytes": m.HeapAlloc, "heap_inuse_bytes": m.HeapInuse, "heap_sys_bytes": m.HeapSys,
		"heap_objects": m.HeapObjects, "stack_inuse_bytes": m.StackInuse, "sys_bytes": m.Sys,
		"total_alloc_bytes": m.TotalAlloc, "num_gc": m.NumGC, "gc_pause_total_ms": float64(m.PauseTotalNs) / 1e6,
		"next_gc_bytes": m.NextGC, "goroutines": runtime.NumGoroutine(), "memory_limit_bytes": debug.SetMemoryLimit(-1),
	}
}
