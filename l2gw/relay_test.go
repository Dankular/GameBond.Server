package l2gw

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestRelayCopiesAndStopsWhenIdle(t *testing.T) {
	a1, a2 := net.Pipe() // writer -> relay input
	b1, b2 := net.Pipe() // relay output -> reader
	done := make(chan struct{})
	go func() { relay(b1, a2, 400*time.Millisecond); close(done) }()
	want := bytes.Repeat([]byte("x"), 100000)
	go func() { a1.Write(want) }()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(b2, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("relay corrupted or lost data: %v", err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not stop after the idle time")
	}
}
