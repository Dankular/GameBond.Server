//go:build !windows

package l2gw

import (
	"syscall"
	"time"
)

// processCPU returns the cumulative user+kernel CPU time this process has consumed.
func processCPU() time.Duration {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
