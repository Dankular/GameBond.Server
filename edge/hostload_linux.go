//go:build linux

package edge

import (
	"encoding/json"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// hostLoad samples the box the exit runs on. The client shows these next to each exit, because a
// starved host stalls every copy of a packet at once and first-packet-wins cannot hide that.
type hostLoad struct {
	mu                     sync.Mutex
	prevTotal, prevIdle    uint64
	prevProc               uint64
	prevAt                 time.Time
	cpuPct, procPct, psi10 float64
	started                time.Time
}

type hostLoadReport struct {
	CPU      float64 `json:"cpu"`     // whole-box CPU use, percent of all cores, since the last sample
	Proc     float64 `json:"proc"`    // this exit process alone, percent of one core
	Load1    float64 `json:"load1"`   // 1-minute load average
	Cores    int     `json:"cores"`   // logical CPUs
	PSI      float64 `json:"psi"`     // share of the last 10 s tasks waited for a CPU (percent)
	MemAvail float64 `json:"mem"`     // available memory, percent
	RcvErr   uint64  `json:"rcv_err"` // UDP datagrams the kernel dropped for a full receive buffer (this container)
	SndErr   uint64  `json:"snd_err"` // ... for a full send buffer
	Up       int64   `json:"up"`      // exit process uptime, seconds
	Drain    bool    `json:"drain,omitempty"` // this exit is about to be restarted on purpose: clients should move first
}

func newHostLoad() *hostLoad { return &hostLoad{started: time.Now()} }

func readFile(p string) string { b, _ := os.ReadFile(p); return string(b) }

// cpuTimes returns the box's busy+idle jiffies and idle jiffies from /proc/stat.
func cpuTimes() (total, idle uint64, ok bool) {
	for _, line := range strings.Split(readFile("/proc/stat"), "\n") {
		f := strings.Fields(line)
		if len(f) > 5 && f[0] == "cpu" {
			for i, v := range f[1:] {
				n, _ := strconv.ParseUint(v, 10, 64)
				if i < 8 { // user nice system idle iowait irq softirq steal
					total += n
				}
				if i == 3 || i == 4 {
					idle += n
				}
			}
			return total, idle, true
		}
	}
	return 0, 0, false
}

// procJiffies returns this process's user+system jiffies.
func procJiffies() uint64 {
	s := readFile("/proc/self/stat")
	if i := strings.LastIndexByte(s, ')'); i >= 0 {
		f := strings.Fields(s[i+1:])
		if len(f) > 13 {
			u, _ := strconv.ParseUint(f[11], 10, 64)
			k, _ := strconv.ParseUint(f[12], 10, 64)
			return u + k
		}
	}
	return 0
}

func udpSnmp() (rcv, snd uint64) {
	var names []string
	for _, line := range strings.Split(readFile("/proc/net/snmp"), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "Udp:" {
			continue
		}
		if names == nil {
			names = f
			continue
		}
		for i := 1; i < len(f) && i < len(names); i++ {
			n, _ := strconv.ParseUint(f[i], 10, 64)
			switch names[i] {
			case "RcvbufErrors":
				rcv = n
			case "SndbufErrors":
				snd = n
			}
		}
		break
	}
	return
}

func memAvailPct() float64 {
	var total, avail float64
	for _, line := range strings.Split(readFile("/proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) > 1 {
			v, _ := strconv.ParseFloat(f[1], 64)
			switch f[0] {
			case "MemTotal:":
				total = v
			case "MemAvailable:":
				avail = v
			}
		}
	}
	if total <= 0 {
		return 0
	}
	return avail / total * 100
}

func psiSome10() float64 {
	for _, line := range strings.Split(readFile("/proc/pressure/cpu"), "\n") {
		if strings.HasPrefix(line, "some ") {
			for _, kv := range strings.Fields(line) {
				if v, ok := strings.CutPrefix(kv, "avg10="); ok {
					n, _ := strconv.ParseFloat(v, 64)
					return n
				}
			}
		}
	}
	return 0
}

// Report samples the host and returns the JSON the bond layer announces to clients.
func (h *hostLoad) Report() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	total, idle, ok := cpuTimes()
	proc := procJiffies()
	if ok && !h.prevAt.IsZero() && total > h.prevTotal {
		dt := float64(total - h.prevTotal)
		h.cpuPct = 100 * (1 - float64(idle-h.prevIdle)/dt)
		// Jiffies are 1/100 s; dt is summed over every core.
		if wall := now.Sub(h.prevAt).Seconds(); wall > 0 {
			h.procPct = 100 * float64(proc-h.prevProc) / 100 / wall
		}
	}
	h.prevTotal, h.prevIdle, h.prevProc, h.prevAt = total, idle, proc, now
	load1 := 0.0
	if f := strings.Fields(readFile("/proc/loadavg")); len(f) > 0 {
		load1, _ = strconv.ParseFloat(f[0], 64)
	}
	rcv, snd := udpSnmp()
	out, err := json.Marshal(hostLoadReport{CPU: round1(h.cpuPct), Proc: round1(h.procPct), Load1: load1, Cores: runtime.NumCPU(),
		PSI: psiSome10(), MemAvail: round1(memAvailPct()), RcvErr: rcv, SndErr: snd, Up: int64(now.Sub(h.started).Seconds()), Drain: draining.Load()})
	if err != nil {
		return nil
	}
	return out
}

func round1(v float64) float64 {
	if v < 0 {
		return 0
	}
	return float64(int(v*10+0.5)) / 10
}
