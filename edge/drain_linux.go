package edge

import (
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
)

// draining says this exit is about to be upgraded or restarted on purpose. It is announced in the load report so a
// client carrying traffic here moves to a ready exit first, instead of finding out when this one goes quiet.
// SIGWINCH sets it and SIGCONT clears it (`docker kill -s WINCH <container>`), so an operator or gbctl needs no mounted
// file. Those two are chosen because a Go process ignores them by default: an exit still running an image without this
// handler is not killed by a drain request (SIGUSR1 would be). A restarted process starts with it cleared.
var draining atomic.Bool

func watchDrainSignals() {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGWINCH, syscall.SIGCONT)
	go func() {
		for s := range ch {
			draining.Store(s == syscall.SIGWINCH)
		}
	}()
}
