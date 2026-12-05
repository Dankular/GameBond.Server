package edge

import (
	"bytes"
	"fmt"
	"math/rand"
	"sort"
	"testing"
	"time"

	"github.com/Dankular/GameBond.Core/bond"
)

func repairsFixture(from, to int, payloadLen int, at time.Time) []bond.RepairEntryState {
	out := make([]bond.RepairEntryState, 0, to-from)
	for i := from; i < to; i++ {
		p := make([]byte, payloadLen)
		p[0] = byte(i)
		out = append(out, bond.RepairEntryState{Key: bond.MissingPacket{Flow: uint64(i%7 + 1), Number: uint64(i)}, Payload: p, At: at.Add(time.Duration(i) * time.Millisecond), Sent: 1})
	}
	return out
}

func sortedKeys(keys []bond.MissingPacket) []bond.MissingPacket {
	out := append([]bond.MissingPacket(nil), keys...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Flow != out[j].Flow {
			return out[i].Flow < out[j].Flow
		}
		return out[i].Number < out[j].Number
	})
	return out
}

func sortedEntries(e []bond.RepairEntryState) []bond.RepairEntryState {
	out := append([]bond.RepairEntryState(nil), e...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key.Number < out[j].Key.Number })
	return out
}

// applyDiff replays a diff onto previous the way the standby does, and returns the resulting set by key.
func applyDiff(previous, upserts []bond.RepairEntryState, removed []bond.MissingPacket) map[bond.MissingPacket]bond.RepairEntryState {
	m := map[bond.MissingPacket]bond.RepairEntryState{}
	for _, e := range previous {
		m[e.Key] = e
	}
	for _, k := range removed {
		delete(m, k)
	}
	for _, e := range upserts {
		m[e.Key] = e
	}
	return m
}

func equalSets(t *testing.T, got, want []bond.RepairEntryState) {
	t.Helper()
	g := map[bond.MissingPacket]bond.RepairEntryState{}
	for _, e := range got {
		g[e.Key] = e
	}
	if len(g) != len(want) {
		t.Fatalf("size %d, want %d", len(g), len(want))
	}
	for _, w := range want {
		e, ok := g[w.Key]
		if !ok || e.At != w.At || e.Attempts != w.Attempts || e.Sent != w.Sent || e.Lost != w.Lost || !bytes.Equal(e.Payload, w.Payload) {
			t.Fatalf("entry %v differs: %+v vs %+v", w.Key, e, w)
		}
	}
}

// The fast diff must produce exactly what the general diff produces, for the shapes the active sender makes
// (oldest dropped, new at the back, counters changed) and for shapes it should never make.
func TestDiffRepairsMatchesGeneralDiff(t *testing.T) {
	at := time.Unix(1000, 0)
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 400; round++ {
		prev := repairsFixture(0, 5+rng.Intn(60), 40, at)
		cur := append([]bond.RepairEntryState(nil), prev...)
		switch round % 5 {
		case 0: // drop oldest, append new
			cur = cur[rng.Intn(len(cur)):]
			cur = append(cur, repairsFixture(1000, 1000+rng.Intn(20), 40, at)...)
		case 1: // counters change on survivors
			for i := range cur {
				if rng.Intn(4) == 0 {
					cur[i].Attempts++
				}
			}
		case 2: // everything replaced
			cur = repairsFixture(2000, 2000+rng.Intn(30), 40, at)
		case 3: // removal from the middle (never made by the active sender)
			i := rng.Intn(len(cur))
			cur = append(append([]bond.RepairEntryState(nil), cur[:i]...), cur[i+1:]...)
		case 4: // payload rewritten in a copy
			i := rng.Intn(len(cur))
			cur[i].Payload = append([]byte(nil), cur[i].Payload...)
			cur[i].Payload[1] = 99
		}
		up, rm := diffRepairs(prev, cur)
		wantUp, wantRm := diffRepairsByKey(prev, cur)
		got := applyDiff(prev, up, rm)
		want := applyDiff(prev, wantUp, wantRm)
		if len(got) != len(cur) || len(want) != len(cur) {
			t.Fatalf("round %d: applied sizes %d/%d, want %d", round, len(got), len(want), len(cur))
		}
		for _, e := range cur {
			if g, ok := got[e.Key]; !ok || g.Attempts != e.Attempts || !bytes.Equal(g.Payload, e.Payload) {
				t.Fatalf("round %d: fast diff does not reproduce %v", round, e.Key)
			}
		}
		if fmt.Sprint(sortedKeys(rm)) != fmt.Sprint(sortedKeys(wantRm)) {
			t.Fatalf("round %d: removed %v, want %v", round, sortedKeys(rm), sortedKeys(wantRm))
		}
		if len(sortedEntries(up)) != len(sortedEntries(wantUp)) {
			t.Fatalf("round %d: %d upserts, want %d", round, len(up), len(wantUp))
		}
		// An upserted key must never also be removed: the standby refuses that snapshot.
		removedSet := map[bond.MissingPacket]bool{}
		for _, k := range rm {
			removedSet[k] = true
		}
		for _, e := range up {
			if removedSet[e.Key] {
				t.Fatalf("round %d: %v is both upserted and removed", round, e.Key)
			}
		}
	}
}

func TestDiffRepairsEmptyEnds(t *testing.T) {
	at := time.Unix(1000, 0)
	some := repairsFixture(0, 5, 10, at)
	if up, rm := diffRepairs(nil, some); len(up) != 5 || len(rm) != 0 {
		t.Fatalf("from empty: %d upserts %d removed", len(up), len(rm))
	}
	if up, rm := diffRepairs(some, nil); len(up) != 0 || len(rm) != 5 {
		t.Fatalf("to empty: %d upserts %d removed", len(up), len(rm))
	}
	if up, rm := diffRepairs(some, some); len(up) != 0 || len(rm) != 0 {
		t.Fatalf("unchanged: %d upserts %d removed", len(up), len(rm))
	}
}

func TestFailoverStateDeltaCarriesDiffAndFlows(t *testing.T) {
	at := time.Unix(1000, 0)
	prev := bond.SessionFailoverState{Full: true, Revision: 7}
	prev.Sender.Repairs = repairsFixture(0, 10, 20, at)
	cur := bond.SessionFailoverState{Full: true, Revision: 8}
	cur.Sender.Flows = []bond.SendFlowState{{Key: "a", ID: 1}}
	cur.Sender.Repairs = append(repairsFixture(3, 10, 20, at), repairsFixture(10, 12, 20, at)...)
	d := failoverStateDelta(prev, cur)
	if d.Full || d.BaseRevision != 7 || d.Revision != 8 || d.Sender.Full {
		t.Fatalf("header: %+v", d)
	}
	if len(d.Sender.Removed) != 3 || len(d.Sender.Repairs) != 2 || len(d.Sender.Flows) != 1 {
		t.Fatalf("removed %d repairs %d flows %d", len(d.Sender.Removed), len(d.Sender.Repairs), len(d.Sender.Flows))
	}
}

func TestTrimRepairsToBudgetKeepsNewest(t *testing.T) {
	r := repairsFixture(0, 100, 1000, time.Unix(1, 0))
	got := trimRepairsToBudget(r, 10*(1000+64))
	if len(got) != 10 || got[len(got)-1].Key != r[99].Key || got[0].Key != r[90].Key {
		t.Fatalf("kept %d, first %v last %v", len(got), got[0].Key, got[len(got)-1].Key)
	}
	if all := trimRepairsToBudget(r, 1<<30); len(all) != 100 {
		t.Fatalf("under budget trimmed to %d", len(all))
	}
	if none := trimRepairsToBudget(nil, 10); len(none) != 0 {
		t.Fatal("nil input")
	}
}

// BenchmarkFailoverDelta is the per-peer cost every 100 ms at a realistic cache size, fast diff against the
// general map-based one the exit used before.
func BenchmarkFailoverDelta(b *testing.B) {
	at := time.Unix(1000, 0)
	for _, n := range []int{2000, 20000, 60000} {
		prev := repairsFixture(0, n, 1100, at)
		cur := append(append([]bond.RepairEntryState(nil), prev[50:]...), repairsFixture(n, n+100, 1100, at)...)
		b.Run(fmt.Sprintf("fast/repairs=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				diffRepairs(prev, cur)
			}
		})
		b.Run(fmt.Sprintf("general/repairs=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				diffRepairsByKey(prev, cur)
			}
		})
	}
}
