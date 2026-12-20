package edge

import "time"

// pumpWaitMillis is how long the exit loop sleeps in epoll before it pumps again: the time to the next paced
// release rounded up to a whole millisecond and clamped to 0..2.
//
// Rounding up makes a release that is due in 100 µs wait a full millisecond, which caps a paced bulk flow at the
// pacer's burst per wakeup. When spin is set and a paced backlog is queued, a release due inside the spin window is
// waited for by polling instead (return 0). The spin ends on its own as soon as the release is no longer inside the
// window or the queue empties, so an idle exit never polls.
func pumpWaitMillis(now, next time.Time, queued int, spin time.Duration) int {
	remaining := next.Sub(now)
	if spin > 0 && queued > 0 && remaining < spin {
		return 0
	}
	wait := int((remaining + time.Millisecond - 1) / time.Millisecond)
	if wait < 0 {
		wait = 0
	}
	if wait > 2 {
		wait = 2
	}
	return wait
}
