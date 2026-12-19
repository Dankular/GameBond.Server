package edge

import (
	"testing"
	"time"

	"github.com/Dankular/GameBond.Core/bond"
)

// A standby must accept the active exit's state: its own handshake, multicast queries and BPDUs are not
// "client data", and a freshly started exit has not served anyone.
func TestStandbyIsNotServingUntilTheClientSendsData(t *testing.T) {
	now := time.Now()
	if exitServing(time.Time{}, now) {
		t.Fatal("an exit that never saw client data must not count as serving")
	}
	if !exitServing(now.Add(-time.Second), now) {
		t.Fatal("an exit that saw client data a second ago is serving")
	}
	if exitServing(now.Add(-servingWindow-time.Millisecond), now) {
		t.Fatal("an exit the client stopped using must go back to accepting state")
	}
}

func TestOwnControlTrafficIsNotClientData(t *testing.T) {
	base := bond.SessionStats{InboundPackets: 10, L2Frames: 7, L2Control: 7}
	selfFrame := base
	selfFrame.OutboundPackets += 5 // the standby's multicast queries
	if clientDataPackets(selfFrame) != clientDataPackets(base) {
		t.Fatal("outbound packets must not count as client data")
	}
	arp := base
	arp.L2Frames++
	arp.L2Control++ // an ARP/DHCP/IGMP control frame from the client
	if clientDataPackets(arp) != clientDataPackets(base) {
		t.Fatal("L2 control frames must not count as client data")
	}
	data := base
	data.InboundPackets++
	if clientDataPackets(data) == clientDataPackets(base) {
		t.Fatal("an inbound IP packet is client data")
	}
	ownL2 := base
	ownL2.L2Frames++ // a frame this exit emitted itself (multicast query, mDNS): not client data
	if clientDataPackets(ownL2) != clientDataPackets(base) {
		t.Fatal("an outbound L2 frame must not count as client data")
	}
	frame := base
	frame.L2Frames++
	frame.L2InboundData++
	if clientDataPackets(frame) == clientDataPackets(base) {
		t.Fatal("an inbound non-control L2 frame is client data")
	}
}
