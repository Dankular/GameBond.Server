package l2gw

import (
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	tpQPCT     = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryProcessCycleTime")
	tpHz       float64
	tpHzOnce   sync.Once
	tpSpinSink uint64
)

func tpCycles() uint64 {
	h, _ := syscall.GetCurrentProcess()
	var c uint64
	tpQPCT.Call(uintptr(h), uintptr(unsafe.Pointer(&c)))
	return c
}

// processCPU returns the CPU time this process has consumed. Windows' user/kernel times are sampled on
// scheduler ticks and badly undercount a process whose goroutines park and wake thousands of times a
// second, so this uses the cycle counter (QueryProcessCycleTime) converted to seconds with a one-off
// calibration against a single-threaded spin of known wall time.
func processCPU() time.Duration {
	tpHzOnce.Do(func() {
		c0, t0 := tpCycles(), time.Now()
		var x uint64
		for time.Since(t0) < 200*time.Millisecond {
			x++
		}
		tpSpinSink = x
		tpHz = float64(tpCycles()-c0) / time.Since(t0).Seconds()
	})
	return time.Duration(float64(tpCycles()) / tpHz * float64(time.Second))
}
