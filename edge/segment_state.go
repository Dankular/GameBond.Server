package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/Dankular/GameBond.Core/bond"
)

// maxSegmentStateBytes bounds the file read; the exit only needs the reservations.
const maxSegmentStateBytes = 4 << 20

// SegmentState is the client's declared segment state (version 1). The exit treats it as read-only
// input: only the reservations are used, and the device table and other fields are ignored.
type SegmentState struct {
	Version      int                  `json:"version"`
	SegmentID    string               `json:"segment_id"`
	Revision     int64                `json:"revision"`
	Reservations []SegmentReservation `json:"reservations"`
}

// SegmentReservation is one client-declared DHCP reservation.
type SegmentReservation struct {
	MAC  string `json:"mac"`
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"`
}

// segmentStateWarn reports an ignored file. Tests replace it.
var segmentStateWarn = func(msg string) {
	fmt.Fprintf(os.Stdout, "{\"status\":\"segment_state_ignored\",\"error\":%q}\n", msg)
}

// segmentStates remembers the last good state per process so a bad, missing or older file never
// rolls back what the exit already advertises, and repeated config decodes agree with each other.
var segmentStates struct {
	sync.Mutex
	path  string
	state *SegmentState
}

func parseSegmentState(raw []byte, wantSegmentID string) (*SegmentState, error) {
	var s SegmentState
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if s.Version != 1 {
		return nil, fmt.Errorf("unsupported segment-state version %d", s.Version)
	}
	if s.Revision < 0 {
		return nil, errors.New("negative revision")
	}
	if wantSegmentID != "" && s.SegmentID != wantSegmentID {
		return nil, fmt.Errorf("segment_id %q does not match l2.segment_id %q", s.SegmentID, wantSegmentID)
	}
	return &s, nil
}

// currentSegmentState refreshes the cache from path and returns the state in force, or nil when no
// good file has ever been read. Problems are warned about and never returned as errors.
func currentSegmentState(path, segmentID string) *SegmentState {
	segmentStates.Lock()
	defer segmentStates.Unlock()
	if segmentStates.path != path {
		segmentStates.path, segmentStates.state = path, nil
	}
	f, err := os.Open(path)
	if err != nil {
		segmentStateWarn(fmt.Sprintf("segment state %s: %v", path, err))
		return segmentStates.state
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxSegmentStateBytes+1))
	if err != nil || len(raw) > maxSegmentStateBytes {
		segmentStateWarn(fmt.Sprintf("segment state %s: unreadable or larger than %d bytes", path, maxSegmentStateBytes))
		return segmentStates.state
	}
	next, err := parseSegmentState(raw, segmentID)
	if err != nil {
		segmentStateWarn(fmt.Sprintf("segment state %s: %v", path, err))
		return segmentStates.state
	}
	switch cur := segmentStates.state; {
	case cur == nil || next.Revision > cur.Revision:
		segmentStates.state = next
	case next.Revision < cur.Revision:
		segmentStateWarn(fmt.Sprintf("segment state %s: revision %d is older than loaded revision %d", path, next.Revision, cur.Revision))
	}
	return segmentStates.state
}

// SegmentStateRevision reports the revision of the segment state loaded from path, for the stats.
func SegmentStateRevision(path string) (revision int64, loaded bool) {
	if path == "" {
		return 0, false
	}
	segmentStates.Lock()
	defer segmentStates.Unlock()
	if segmentStates.path != path || segmentStates.state == nil {
		return 0, false
	}
	return segmentStates.state.Revision, true
}

// mergeSegmentState appends the client's reservations to the explicit hosts, which win on any MAC
// or IP conflict, skipping entries the provisioning would reject. The provisioning revision is raised
// by the segment revision, so a new file is pushed to the client as an ordinary provisioning update
// (no restart, no role change). It returns the merged host list.
func mergeSegmentState(p *bond.GatewayProvisioning, explicit []bond.GatewayClientHost, path, segmentID string) []bond.GatewayClientHost {
	state := currentSegmentState(path, segmentID)
	if state == nil {
		return explicit
	}
	merged := append([]bond.GatewayClientHost(nil), explicit...)
	for _, r := range state.Reservations {
		mac, err := net.ParseMAC(r.MAC)
		if err != nil || len(mac) != 6 {
			segmentStateWarn(fmt.Sprintf("segment state reservation %q ignored: bad mac", r.MAC))
			continue
		}
		candidate := bond.GatewayClientHost{MAC: mac.String(), IP: r.IP, Name: sanitizeClientHostName(r.Name)}
		conflict := false
		for _, h := range merged {
			if h.MAC == candidate.MAC || h.IP == candidate.IP {
				conflict = true
				break
			}
		}
		if conflict {
			continue // an explicit host (or an earlier reservation) owns this MAC or address
		}
		trial := *p
		trial.ClientHosts = append(append([]bond.GatewayClientHost(nil), merged...), candidate)
		if err := trial.Validate(); err != nil {
			segmentStateWarn(fmt.Sprintf("segment state reservation %s %s ignored: %v", candidate.MAC, candidate.IP, err))
			continue
		}
		merged = append(merged, candidate)
	}
	p.Revision += uint64(state.Revision)
	return merged
}

// sanitizeClientHostName makes a client-supplied name fit the provisioning rules.
func sanitizeClientHostName(name string) string {
	var b strings.Builder
	for _, c := range name {
		if c < 0x21 || c > 0x7e {
			c = '-'
		}
		b.WriteRune(c)
		if b.Len() == 32 {
			break
		}
	}
	return b.String()
}
