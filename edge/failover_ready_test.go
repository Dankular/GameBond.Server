//go:build linux

package edge

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dankular/GameBond.Core/bond"
)

// A standby that keeps rejecting snapshots must stop costing the sender an encode per snapshot,
// and one "applied" must bring the full rate back.
func TestSyncStopsEncodingForPeerThatRejects(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:51823")
	if err != nil {
		t.Skip("sync port busy:", err)
	}
	defer ln.Close()
	var frames atomic.Int64
	var verdict atomic.Int32
	verdict.Store(verdictRejected)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		head := make([]byte, 44)
		for {
			if _, err := io.ReadFull(conn, head); err != nil {
				return
			}
			n := int(head[8])<<24 | int(head[9])<<16 | int(head[10])<<8 | int(head[11])
			if _, err := io.ReadFull(conn, make([]byte, n)); err != nil {
				return
			}
			frames.Add(1)
			conn.Write([]byte{byte(verdict.Load())})
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &failoverStateSync{ctx: ctx, cancel: cancel, key: make([]byte, 32)}
	updates := make(chan bond.SessionFailoverState, 1)
	go s.peerLoop(netip.MustParseAddr("127.0.0.1"), updates)

	send := func(n int) {
		for i := 0; i < n; i++ {
			updates <- bond.SessionFailoverState{Full: true, Revision: uint64(i + 1)}
			time.Sleep(15 * time.Millisecond)
		}
	}
	send(30)
	time.Sleep(100 * time.Millisecond)
	if got := frames.Load(); got > failoverRejectLimit+2 {
		t.Fatalf("peer rejecting everything still received %d of 30 snapshots", got)
	}
	if s.skipped.Load() == 0 {
		t.Fatal("no snapshot was skipped")
	}
	verdict.Store(verdictApplied)
	// the next probe (up to failoverProbeEvery away) is answered "applied"; speed the test by waiting for it
	deadline := time.Now().Add(failoverProbeEvery + 2*time.Second)
	for time.Now().Before(deadline) && frames.Load() <= failoverRejectLimit+2 {
		send(1)
	}
	before := frames.Load()
	send(10)
	time.Sleep(100 * time.Millisecond)
	if got := frames.Load() - before; got < 8 {
		t.Fatalf("after an applied verdict only %d of 10 snapshots were sent", got)
	}
}
