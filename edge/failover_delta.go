package edge

import (
	"bytes"

	"github.com/Dankular/GameBond.Core/bond"
)

// failoverRepairBudget caps the raw repair payload bytes one replicated snapshot carries (newest first). A frame
// is refused above failoverSyncMax once JSON-encoded (base64 adds a third), so an unbounded cache used to be
// marshalled in full every cycle only to be thrown away.
const failoverRepairBudget = 8 << 20

// failoverSteadyRepairBudget is what the continuous 100 ms stream carries. A standby only needs the packet numbering and
// replay windows to take over; the repair cache is a copy of recent traffic (about the size of the traffic itself), so it
// is sent in full only when the exit announces a drain, and TCP retransmits cover what a hard failure loses.
const failoverSteadyRepairBudget = 128 << 10

// trimRepairsToBudget keeps the newest repairs whose payloads fit the budget. The input is ordered oldest-first, so
// the result is a suffix of it (no copy).
func trimRepairsToBudget(repairs []bond.RepairEntryState, budget int) []bond.RepairEntryState {
	total := 0
	for i := len(repairs) - 1; i >= 0; i-- {
		total += len(repairs[i].Payload) + 64
		if total > budget {
			return repairs[i+1:]
		}
	}
	return repairs
}

// failoverStateDelta describes what changed between two snapshots of the same session. Flow and reorder state are
// carried whole (they are small); repairs are diffed.
func failoverStateDelta(previous, current bond.SessionFailoverState) bond.SessionFailoverState {
	state := current
	state.Full = false
	state.BaseRevision = previous.Revision
	state.Sender.Full = false
	state.Sender.Flows = append([]bond.SendFlowState(nil), current.Sender.Flows...)
	state.Sender.Repairs, state.Sender.Removed = diffRepairs(previous.Sender.Repairs, current.Sender.Repairs)
	return state
}

// repairChanged reports whether an entry that exists in both snapshots differs.
func repairChanged(old, cur *bond.RepairEntryState) bool {
	return old.At != cur.At || old.Attempts != cur.Attempts || old.Sent != cur.Sent || old.Lost != cur.Lost ||
		!payloadEqual(old.Payload, cur.Payload)
}

// payloadEqual is bytes.Equal with a shortcut for payloads that share storage, which snapshots do.
func payloadEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) > 0 && &a[0] == &b[0] {
		return true
	}
	return bytes.Equal(a, b)
}

// diffRepairs returns the entries to upsert and the keys to remove to turn previous into current. Both slices are
// in cache insertion order, and the active sender only ever drops entries from the oldest end, so current is
// previous minus a prefix plus new entries at the back. That is checked as it is walked; any other shape falls
// back to diffRepairsByKey, so the result is always correct. The fast path allocates only the result: it replaces
// two maps of every cached entry, built for every peer every 100 ms.
func diffRepairs(previous, current []bond.RepairEntryState) (upserts []bond.RepairEntryState, removed []bond.MissingPacket) {
	if len(previous) == 0 {
		return append([]bond.RepairEntryState(nil), current...), nil
	}
	if len(current) == 0 {
		for i := range previous {
			removed = append(removed, previous[i].Key)
		}
		return nil, removed
	}
	drop := -1
	for i := range previous {
		if previous[i].Key == current[0].Key {
			drop = i
			break
		}
	}
	if drop < 0 {
		// Nothing of previous is at the front of current; only a full key comparison can say what survived.
		return diffRepairsByKey(previous, current)
	}
	overlap := len(previous) - drop
	if overlap > len(current) {
		return diffRepairsByKey(previous, current)
	}
	for i := 0; i < overlap; i++ {
		if previous[drop+i].Key != current[i].Key {
			return diffRepairsByKey(previous, current)
		}
	}
	for i := 0; i < drop; i++ {
		removed = append(removed, previous[i].Key)
	}
	for i := 0; i < overlap; i++ {
		if repairChanged(&previous[drop+i], &current[i]) {
			upserts = append(upserts, current[i])
		}
	}
	upserts = append(upserts, current[overlap:]...)
	return upserts, removed
}

// diffRepairsByKey is the general diff, correct for any ordering.
func diffRepairsByKey(previous, current []bond.RepairEntryState) (upserts []bond.RepairEntryState, removed []bond.MissingPacket) {
	previousByKey := make(map[bond.MissingPacket]*bond.RepairEntryState, len(previous))
	for i := range previous {
		previousByKey[previous[i].Key] = &previous[i]
	}
	currentKeys := make(map[bond.MissingPacket]struct{}, len(current))
	for i := range current {
		currentKeys[current[i].Key] = struct{}{}
		if old, exists := previousByKey[current[i].Key]; !exists || repairChanged(old, &current[i]) {
			upserts = append(upserts, current[i])
		}
	}
	for i := range previous {
		if _, exists := currentKeys[previous[i].Key]; !exists {
			removed = append(removed, previous[i].Key)
		}
	}
	return upserts, removed
}
