package l2gw

import (
	"testing"
	"time"
)

// An established UDP flow is relayed in both directions without the userspace stack, and the frames the device
// stack receives are valid (it drops bad checksums, so delivery proves them).
func TestUDPFastPathRelaysEstablishedFlow(t *testing.T) {
	r := newTPRig(t, false)
	r.g.Inbound(tpUDPFrame(64, 40000, 7)) // the first datagram creates the flow through the stack
	tpWait(func() bool { return r.pc.sunk.Load() >= 1 }, &r.last)
	for i := 0; i < 500 && r.g.udpFastUp.Load() == 0; i++ { // until the flow is established and the fast path takes over
		r.g.Inbound(tpUDPFrame(64, 40000, 7))
		time.Sleep(5 * time.Millisecond)
	}
	if r.g.udpFastUp.Load() == 0 {
		t.Fatal("the fast path never engaged")
	}
	time.Sleep(50 * time.Millisecond)
	r.last.Store(time.Now().UnixNano())
	const n = 200
	sunk, fast := r.pc.sunk.Load(), r.g.udpFastUp.Load()
	for i := 0; i < n; i++ {
		r.g.Inbound(tpUDPFrame(300, 40000, 7))
	}
	tpWait(func() bool { return r.pc.sunk.Load() >= sunk+n }, &r.last)
	if got := r.pc.sunk.Load() - sunk; got != n {
		t.Fatalf("upstream delivered %d datagrams, want %d", got, n)
	}
	if got := r.g.udpFastUp.Load() - fast; got != n {
		t.Fatalf("fast upstream relayed %d, want %d", got, n)
	}
	base, fastDown := r.outUDP.Load(), r.g.udpFastDown.Load()
	for i := 0; i < n; i++ {
		r.pc.feed <- 272
	}
	tpWait(func() bool { return r.outUDP.Load() >= base+n }, &r.last)
	if got := r.outUDP.Load() - base; got != n {
		t.Fatalf("device received %d datagrams, want %d", got, n)
	}
	if got := r.g.udpFastDown.Load() - fastDown; got != n {
		t.Fatalf("fast downstream relayed %d, want %d", got, n)
	}
}
