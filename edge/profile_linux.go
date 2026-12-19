package edge

import (
	"net/http"
	"runtime/pprof"
	"strconv"
	"time"
)

// serveProfile exposes on-demand profiles for finding where an exit's CPU goes. It listens only on a loopback address and
// only when pprof_addr is set (off by default); it deliberately avoids net/http/pprof, which registers on the default
// mux as an import side effect.
//
//	curl 'http://127.0.0.1:6060/cpu?seconds=10' > cpu.prof     # go tool pprof -top cpu.prof
//	curl 'http://127.0.0.1:6060/allocs' > allocs.prof
func serveProfile(addr string) {
	if addr == "" || !loopbackAddr(addr) {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/cpu", func(w http.ResponseWriter, r *http.Request) {
		secs, _ := strconv.Atoi(r.URL.Query().Get("seconds"))
		if secs < 1 || secs > 30 {
			secs = 10
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if err := pprof.StartCPUProfile(w); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		time.Sleep(time.Duration(secs) * time.Second)
		pprof.StopCPUProfile()
	})
	mux.HandleFunc("/allocs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_ = pprof.Lookup("allocs").WriteTo(w, 0)
	})
	go func() { _ = (&http.Server{Addr: addr, Handler: mux}).ListenAndServe() }()
}
