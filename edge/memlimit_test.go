package edge

import (
	"runtime/debug"
	"testing"
)

func TestApplyMemoryLimitSetsDefaultGCPercent(t *testing.T) {
	t.Setenv("GOGC", "")
	t.Setenv("GOMEMLIMIT", "")
	previous := debug.SetGCPercent(100)
	t.Cleanup(func() { debug.SetGCPercent(previous) })

	if got := ApplyMemoryLimit(); got != DefaultMemoryLimitBytes {
		t.Fatalf("memory limit = %d, want %d", got, DefaultMemoryLimitBytes)
	}
	if got := debug.SetGCPercent(100); got != DefaultGCPercent {
		t.Fatalf("GC percent = %d, want %d", got, DefaultGCPercent)
	}
}

func TestApplyMemoryLimitKeepsExplicitGOGC(t *testing.T) {
	t.Setenv("GOGC", "50")
	t.Setenv("GOMEMLIMIT", "")
	previous := debug.SetGCPercent(50)
	t.Cleanup(func() { debug.SetGCPercent(previous) })

	ApplyMemoryLimit()
	if got := debug.SetGCPercent(50); got != 50 {
		t.Fatalf("GC percent = %d, want the explicit 50 left alone", got)
	}
}
