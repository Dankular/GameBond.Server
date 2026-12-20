package edge

import (
	"time"

	"github.com/Dankular/GameBond.Core/bond"
)

// servingWindow is how long after the client last sent user data this exit still counts as the serving exit.
const servingWindow = 3 * time.Second

// exitServing reports whether the client is currently using this exit: it sent user data within servingWindow.
// A serving exit publishes failover state and refuses incoming copies (it is the authority); an exit the
// client is not using accepts them, so it holds the active exit's packet numbering and repair cache.
func exitServing(servedAt, now time.Time) bool {
	return !servedAt.IsZero() && now.Sub(servedAt) <= servingWindow
}

// clientDataPackets counts what the client sent this exit: inbound IP packets plus inbound non-control layer 2 frames.
// Outbound packets and frames are excluded because an idle standby emits its own multicast queries and BPDUs; counting
// them made every standby think it was serving, so it refused the active exit's state and published its own.
func clientDataPackets(s bond.SessionStats) uint64 {
	return s.InboundPackets + s.L2InboundData
}
