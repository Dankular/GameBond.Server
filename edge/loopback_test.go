package edge

import "testing"

func TestProfileAddressMustBeLoopback(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:6060": true, "[::1]:6060": true, "0.0.0.0:6060": false, "10.0.0.1:6060": false, "localhost:6060": false, ":6060": false, "garbage": false} {
		if got := loopbackAddr(addr); got != want {
			t.Fatalf("loopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}
