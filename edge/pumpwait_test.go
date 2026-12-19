package edge

import (
	"testing"
	"time"
)

func TestPumpWaitKeepsTheMillisecondRoundingWhenSpinIsOff(t *testing.T) {
	now := time.Unix(100, 0)
	for _, c := range []struct {
		ahead time.Duration
		want  int
	}{{-time.Second, 0}, {0, 0}, {100 * time.Microsecond, 1}, {time.Millisecond, 1}, {1500 * time.Microsecond, 2}, {time.Second, 2}} {
		if got := pumpWaitMillis(now, now.Add(c.ahead), 50, 0); got != c.want {
			t.Fatalf("spin off, due in %v: waited %d ms, want %d", c.ahead, got, c.want)
		}
	}
}

func TestPumpWaitPollsOnlyForABacklogDueInsideTheSpinWindow(t *testing.T) {
	now, spin := time.Unix(100, 0), time.Millisecond
	if got := pumpWaitMillis(now, now.Add(100*time.Microsecond), 3, spin); got != 0 {
		t.Fatalf("queued packet due in 100 µs: waited %d ms, want a poll", got)
	}
	if got := pumpWaitMillis(now, now.Add(100*time.Microsecond), 0, spin); got != 1 {
		t.Fatalf("idle exit must not poll, waited %d ms", got)
	}
	if got := pumpWaitMillis(now, now.Add(1500*time.Microsecond), 3, spin); got != 2 {
		t.Fatalf("a release 1.5 ms away is outside the window, waited %d ms", got)
	}
	if got := pumpWaitMillis(now, now.Add(10*time.Millisecond), 3, spin); got != 2 {
		t.Fatalf("far release must still sleep, waited %d ms", got)
	}
}
