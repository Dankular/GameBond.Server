package main

import (
	"log"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// limitMemoryToCgroup sets the Go runtime's soft memory limit to 80% of the container's memory limit, so a
// burst is met with harder garbage collection before the kernel kills the container. An explicit GOMEMLIMIT wins.
func limitMemoryToCgroup() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	for _, p := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		limit, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || limit <= 0 || limit >= 1<<50 { // "max" or unlimited
			return
		}
		soft := limit / 10 * 8
		debug.SetMemoryLimit(soft)
		log.Printf("memory: soft limit %d MiB (80%% of the container's %d MiB)", soft>>20, limit>>20)
		return
	}
}
