package traffic

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestHistory(t testing.TB, dir string, cfg HistoryConfig, start time.Time) (*History, *clock) {
	t.Helper()
	clk := &clock{start}
	h := NewHistory(dir)
	h.now = clk.now
	cfg.Enabled = true
	if err := h.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	return h, clk
}

// pkt builds an IPv4 packet from/to a device 10.77.0.dev and remote 1.2.3.4:rport.
func pkt(fromDevice bool, dev byte, proto byte, rport uint16, size int) []byte {
	b := make([]byte, size)
	b[0], b[9] = 0x45, proto
	d, r := [4]byte{10, 77, 0, dev}, [4]byte{1, 2, 3, 4}
	if fromDevice {
		copy(b[12:], d[:])
		copy(b[16:], r[:])
		binary.BigEndian.PutUint16(b[22:], rport)
	} else {
		copy(b[12:], r[:])
		copy(b[16:], d[:])
		binary.BigEndian.PutUint16(b[20:], rport)
	}
	return b
}

func ip(dev byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 77, 0, dev}) }

func total(t *testing.T, h *History, q Query) QueryResult {
	t.Helper()
	r, err := h.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var t0 = time.Date(2026, 3, 10, 10, 0, 5, 0, time.UTC)

func TestObserveAttribution(t *testing.T) {
	h, clk := newTestHistory(t, t.TempDir(), HistoryConfig{}, t0)
	h.Observe(true, pkt(true, 2, 6, 443, 100))
	h.Observe(false, pkt(false, 2, 6, 443, 1500))
	h.Observe(true, pkt(true, 3, 17, 53, 80))
	h.Observe(true, pkt(true, 2, 17, 443, 1200))
	clk.t = t0.Add(10 * time.Second)
	r := total(t, h, Query{From: t0.Add(-time.Hour), To: t0.Add(time.Hour), Step: time.Minute})
	want := Counts{UpBytes: 1380, UpPackets: 3, DownBytes: 1500, DownPackets: 1}
	if r.Total != want || len(r.Points) != 1 {
		t.Fatalf("%+v", r)
	}
	r = total(t, h, Query{Device: ip(2), From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	labels := map[string]Counts{}
	for _, s := range r.ByLabel {
		labels[s.Label] = s.Counts
	}
	if labels["tls"] != (Counts{100, 1, 1500, 1}) || labels["quic"].UpBytes != 1200 || len(labels) != 2 || r.ByDevice != nil {
		t.Fatalf("%+v", r)
	}
	if r = total(t, h, Query{Label: "dns", From: t0.Add(-time.Hour), To: t0.Add(time.Hour)}); r.Total.UpBytes != 80 {
		t.Fatalf("%+v", r)
	}
	h.enabled.Store(false)
	h.Observe(true, pkt(true, 9, 6, 80, 100)) // disabled: ignored
	h.enabled.Store(true)
	h.Observe(true, []byte{1, 2, 3}) // garbage: ignored, no panic
}

func TestRollupCorrectness(t *testing.T) {
	dir := t.TempDir()
	h, clk := newTestHistory(t, dir, HistoryConfig{}, t0)
	// 120 minutes from 10:00:05 UTC, one 100-byte packet up and one 50-byte packet down per minute.
	var sum uint64
	for i := 0; i < 120; i++ {
		h.Observe(true, pkt(true, 2, 6, 443, 100))
		h.Observe(false, pkt(false, 2, 6, 443, 50))
		sum += 100
		h.Drain()
		clk.t = clk.t.Add(time.Minute)
		h.Flush()
	}
	// Move into the next day so the day and all its hours are complete.
	clk.t = time.Date(2026, 3, 11, 0, 30, 0, 0, time.UTC)
	h.Flush()
	if got := len(h.tiers[tierHour]); got != 2 { // 10:xx, 11:xx
		t.Fatalf("hourly buckets: %d", got)
	}
	if len(h.tiers[tierDay]) != 1 {
		t.Fatalf("daily buckets: %d", len(h.tiers[tierDay]))
	}
	from, to := time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 11, 0, 0, 0, 0, time.UTC)
	for _, step := range []time.Duration{time.Minute, time.Hour, 24 * time.Hour} {
		r := total(t, h, Query{From: from, To: to, Step: step})
		if r.Total.UpBytes != sum || r.Total.UpPackets != 120 || r.Total.DownBytes != 6000 || r.StepSeconds != int64(step/time.Second) {
			t.Fatalf("step %v: %+v", step, r)
		}
	}
	r := total(t, h, Query{From: from, To: to, Step: time.Hour})
	if len(r.Points) != 2 || r.Points[0].T != time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC).Unix() || r.Points[0].UpPackets != 60 {
		t.Fatalf("%+v", r.Points)
	}
	// the in-progress hour is derived from minutes while no rollup exists yet
	h.Observe(true, pkt(true, 2, 6, 443, 40))
	h.Drain()
	clk.t = clk.t.Add(time.Minute)
	r = total(t, h, Query{From: clk.t.Add(-time.Hour), To: clk.t.Add(time.Hour), Step: time.Hour})
	if r.Total.UpBytes != 40 {
		t.Fatalf("%+v", r)
	}
}

func TestRetention(t *testing.T) {
	dir := t.TempDir()
	cfg := HistoryConfig{MinuteHours: 2, HourlyDays: 2, DailyDays: 3}
	h, clk := newTestHistory(t, dir, cfg, time.Date(2026, 3, 1, 12, 0, 5, 0, time.UTC))
	for i := 0; i < 24*6; i++ { // 6 days, one packet per hour
		h.Observe(true, pkt(true, 2, 6, 443, 100))
		h.Drain()
		clk.t = clk.t.Add(time.Hour)
		h.Flush()
	}
	now := clk.t.Unix()
	for tier, name := range []string{"minute", "hourly", "daily"} {
		oldest := now
		for b := range h.tiers[tier] {
			if b < oldest {
				oldest = b
			}
		}
		if limit := now - h.retention(tier) - tierStep(tier); len(h.tiers[tier]) == 0 || oldest < limit {
			t.Fatalf("%s: oldest %d older than limit %d (n=%d)", name, oldest, limit, len(h.tiers[tier]))
		}
	}
	if n := len(h.tiers[tierMinute]); n > 3 {
		t.Fatalf("minute buckets kept: %d", n)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "m-*.seg"))
	if len(files) > 3 {
		t.Fatalf("minute segments on disk: %d", len(files))
	}
	if len(h.tiers[tierDay]) < 2 {
		t.Fatalf("daily kept %d", len(h.tiers[tierDay]))
	}
	if (HistoryConfig{MinuteHours: -1, HourlyDays: 1, DailyDays: 1, MaxMegabytes: 1}).Validate() == nil {
		t.Fatal("negative retention must be refused")
	}
}

func TestRestartRecovery(t *testing.T) {
	dir := t.TempDir()
	h, clk := newTestHistory(t, dir, HistoryConfig{}, t0)
	for i := 0; i < 90; i++ {
		h.Observe(true, pkt(true, 2, 6, 443, 100))
		h.Observe(false, pkt(false, 5, 17, 53, 60))
		h.Drain()
		clk.t = clk.t.Add(time.Minute)
		h.Flush()
	}
	rng := func(c *clock, step time.Duration) Query {
		return Query{From: t0.Add(-time.Hour), To: c.t.Add(time.Hour), Step: step}
	}
	before := total(t, h, rng(clk, time.Minute))
	beforeH := total(t, h, rng(clk, time.Hour))

	// Crash: a half-written frame at the end of the newest minute segment, then restart.
	files, _ := filepath.Glob(filepath.Join(dir, "m-*.seg"))
	last := files[0]
	for _, f := range files {
		if f > last {
			last = f
		}
	}
	fh, _ := os.OpenFile(last, os.O_APPEND|os.O_WRONLY, 0)
	fh.Write([]byte{0x40, 0, 0, 0, 1, 2, 3, 4, 9, 9, 9})
	fh.Close()

	h2, clk2 := newTestHistory(t, dir, HistoryConfig{}, clk.t)
	after := total(t, h2, rng(clk2, time.Minute))
	afterH := total(t, h2, rng(clk2, time.Hour))
	if after.Total != before.Total || len(after.Points) != len(before.Points) || afterH.Total != beforeH.Total {
		t.Fatalf("recovery differs:\n%+v\n%+v", before.Total, after.Total)
	}
	// appending after recovery must produce a readable file (the torn tail was cut)
	h2.Observe(true, pkt(true, 2, 6, 443, 41))
	h2.Drain()
	clk2.t = clk2.t.Add(time.Minute)
	h2.Flush()
	h3, clk3 := newTestHistory(t, dir, HistoryConfig{}, clk2.t)
	r := total(t, h3, rng(clk3, time.Minute))
	if r.Total.UpBytes != before.Total.UpBytes+41 {
		t.Fatalf("%d != %d", r.Total.UpBytes, before.Total.UpBytes+41)
	}
	// a damaged frame loses the damaged tail, never panics or poisons the store
	b, _ := os.ReadFile(last)
	b[12] ^= 0xff
	os.WriteFile(last, b, 0o600)
	h4, _ := newTestHistory(t, dir, HistoryConfig{}, clk2.t)
	if _, err := h4.Query(Query{From: t0.Add(-time.Hour), To: clk2.t.Add(time.Hour), Step: time.Minute}); err != nil {
		t.Fatal(err)
	}
}

func TestSizeCap(t *testing.T) {
	dir := t.TempDir()
	h, clk := newTestHistory(t, dir, HistoryConfig{MinuteHours: 336, MaxMegabytes: 1}, time.Date(2026, 3, 1, 0, 0, 5, 0, time.UTC))
	// 200 devices x 3 labels each minute makes each minute batch big
	for i := 0; i < 6*60; i++ {
		for d := 0; d < 200; d++ {
			for _, p := range []struct {
				proto byte
				port  uint16
			}{{6, 443}, {17, 53}, {6, 80}} {
				h.Observe(true, pkt(true, byte(d), p.proto, p.port, 1000+i))
			}
		}
		clk.t = clk.t.Add(time.Minute)
		h.Flush()
		if st := h.Status(); st.DiskBytes > 1<<20 {
			t.Fatalf("cap exceeded at minute %d: %d", i, st.DiskBytes)
		}
	}
	st := h.Status()
	if st.CapEvicted == 0 || st.DiskBytes == 0 {
		t.Fatalf("expected evictions: %+v", st)
	}
	var onDisk int64
	files, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	for _, f := range files {
		fi, _ := os.Stat(f)
		onDisk += fi.Size()
	}
	if onDisk > 1<<20 || onDisk != st.DiskBytes {
		t.Fatalf("on disk %d, tracked %d", onDisk, st.DiskBytes)
	}
	if len(h.tiers[tierHour]) == 0 {
		t.Fatal("hourly rollups were lost before minute detail")
	}
}

func TestKeyCapOverflow(t *testing.T) {
	h, clk := newTestHistory(t, t.TempDir(), HistoryConfig{}, t0)
	for d := 0; d < maxLiveCells+500; d++ {
		b := pkt(true, 1, 6, 443, 100)
		binary.BigEndian.PutUint32(b[12:], uint32(0x0a000000+d))
		h.Observe(true, b)
	}
	if n := len(*h.cells.Load()); n > maxLiveCells {
		t.Fatalf("live cells %d", n)
	}
	clk.t = clk.t.Add(time.Second)
	r := total(t, h, Query{From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	if r.Total.UpPackets != uint64(maxLiveCells+500) {
		t.Fatalf("packets lost: %d", r.Total.UpPackets)
	}
}

func TestIdleCellsRemoved(t *testing.T) {
	h, _ := newTestHistory(t, t.TempDir(), HistoryConfig{}, t0)
	h.Observe(true, pkt(true, 2, 6, 443, 100))
	for i := 0; i < idleDrains+2; i++ {
		h.Drain()
	}
	if n := len(*h.cells.Load()); n != 1 {
		t.Fatalf("idle cell kept: %d", n)
	}
}

func TestQueryValidation(t *testing.T) {
	h, _ := newTestHistory(t, t.TempDir(), HistoryConfig{}, t0)
	for _, q := range []Query{
		{From: t0, To: t0.Add(-time.Hour)},
		{From: t0.Add(-365 * 24 * time.Hour), To: t0, Step: time.Minute},
		{Label: "bogus", From: t0.Add(-time.Hour), To: t0},
		{Step: 5 * time.Minute, From: t0.Add(-time.Hour), To: t0},
		{Device: netip.MustParseAddr("::1"), From: t0.Add(-time.Hour), To: t0},
	} {
		if _, err := h.Query(q); err == nil {
			t.Fatalf("accepted %+v", q)
		}
	}
	if _, err := ParseStep("7"); err == nil {
		t.Fatal("bad step")
	}
}

func TestConfigParse(t *testing.T) {
	c, err := Parse([]byte(`{"enabled":true,"history":{"enabled":true,"minute_hours":24}}`))
	if err != nil || c.History.MinuteHours != 24 || c.History.HourlyDays != 30 || c.History.DailyDays != 396 || c.History.MaxMegabytes != 64 {
		t.Fatalf("%+v %v", c.History, err)
	}
	if _, err := Parse([]byte(`{"history":{"hourly_days":9999}}`)); err == nil {
		t.Fatal("out of range accepted")
	}
	if _, err := Parse([]byte(`{"history":{"bogus":1}}`)); err == nil {
		t.Fatal("unknown key accepted")
	}
}

func BenchmarkHistoryObserve(b *testing.B) {
	h, _ := newTestHistory(b, b.TempDir(), HistoryConfig{}, t0)
	pkts := make([][]byte, 64)
	for i := range pkts {
		pkts[i] = pkt(i%2 == 0, byte(2+i%30), 6, []uint16{443, 80, 53, 22}[i%4], 1200)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h.Observe(i&63%2 == 0, pkts[i&63])
	}
}

func BenchmarkHistoryObserveParallel(b *testing.B) {
	h, _ := newTestHistory(b, b.TempDir(), HistoryConfig{}, t0)
	p := pkt(true, 2, 6, 443, 1200)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			h.Observe(true, p)
		}
	})
}

func BenchmarkClassifierWithHistory(b *testing.B) {
	for _, on := range []bool{false, true} {
		name := "off"
		if on {
			name = "on"
		}
		b.Run(name, func(b *testing.B) {
			c := NewClassifier()
			c.SetEnabled(true)
			if on {
				h, _ := newTestHistory(b, b.TempDir(), HistoryConfig{}, t0)
				c.SetHistory(h)
			}
			p := pkt(true, 2, 6, 443, 1200)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				c.ObservePacket(true, p)
			}
		})
	}
}
