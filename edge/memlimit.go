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

// ApplyMemoryLimit sets the soft memory limit and returns it. An explicit GOMEMLIMIT wins.
func ApplyMemoryLimit() int64 {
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
