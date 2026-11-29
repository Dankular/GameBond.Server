package traffic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Long-term traffic history: compact per-device, per-service-label byte and packet counters, kept in one-minute
// buckets and rolled up to hourly and daily buckets. Only counters are stored: no payloads, no flows, no remote
// addresses, no domain names. See docs/traffic-history.md.

// ErrBadQuery marks a history query the caller got wrong (maps to HTTP 400).
var ErrBadQuery = errors.New("traffic history: bad query")

const (
	tierMinute = 0
	tierHour   = 1
	tierDay    = 2

	maxLiveCells   = 4096 // distinct (device, label) pairs counted at once; the rest share one overflow cell
	maxBucketKeys  = 8192 // entries in one persisted batch
	maxFrame       = 4 << 20
	idleDrains     = 12 // drains (5 s each) an unused cell survives
	maxDirtyMinute = 180
	maxQueryPoints = 10000
	overflowKey    = uint64(0) // device 0.0.0.0, label "other"
)

var historyLabels = [...]string{"other", "dns", "http", "tls", "quic", "ssh", "mail", "tcp", "udp", "icmp"}

const (
	lblOther = iota
	lblDNS
	lblHTTP
	lblTLS
	lblQUIC
	lblSSH
	lblMail
	lblTCP
	lblUDP
	lblICMP
)

// HistoryConfig is the "history" block of the traffic section. It is off unless enabled: it records who talked how
// much, which is personal data about household members.
type HistoryConfig struct {
	Enabled      bool `json:"enabled"`
	MinuteHours  int  `json:"minute_hours"`  // retention of 1-minute buckets (default 48)
	HourlyDays   int  `json:"hourly_days"`   // retention of hourly buckets (default 30)
	DailyDays    int  `json:"daily_days"`    // retention of daily buckets (default 396, about 13 months)
	MaxMegabytes int  `json:"max_megabytes"` // hard cap on the on-disk size (default 64)
}

func (c *HistoryConfig) Normalize() {
	if c.MinuteHours == 0 {
		c.MinuteHours = 48
	}
	if c.HourlyDays == 0 {
		c.HourlyDays = 30
	}
	if c.DailyDays == 0 {
		c.DailyDays = 396
	}
	if c.MaxMegabytes == 0 {
		c.MaxMegabytes = 64
	}
}

func (c HistoryConfig) Validate() error {
	if c.MinuteHours < 1 || c.MinuteHours > 24*14 {
		return errors.New("traffic history: minute_hours must be between 1 and 336")
	}
	if c.HourlyDays < 1 || c.HourlyDays > 400 {
		return errors.New("traffic history: hourly_days must be between 1 and 400")
	}
	if c.DailyDays < 1 || c.DailyDays > 3660 {
		return errors.New("traffic history: daily_days must be between 1 and 3660")
	}
	if c.MaxMegabytes < 1 || c.MaxMegabytes > 4096 {
		return errors.New("traffic history: max_megabytes must be between 1 and 4096")
	}
	return nil
}

// Counts are the four counters kept per bucket and key. "Up" is device to internet.
type Counts struct {
	UpBytes     uint64 `json:"up_bytes"`
	UpPackets   uint64 `json:"up_packets"`
	DownBytes   uint64 `json:"down_bytes"`
	DownPackets uint64 `json:"down_packets"`
}

func (c *Counts) add(o Counts) {
	c.UpBytes += o.UpBytes
	c.UpPackets += o.UpPackets
	c.DownBytes += o.DownBytes
	c.DownPackets += o.DownPackets
}

func (c Counts) zero() bool { return c == Counts{} }

type hkey struct {
	dev   uint32
	label string
}

type cell struct {
	upB, upP, downB, downP atomic.Uint64
	idle                   int // guarded by History.mu
}

type segFile struct {
	tier  int
	start int64
	size  int64
}

// History is the bounded on-disk time series. Observe is lock-free for existing keys; everything else runs off the
// packet path in Run.
type History struct {
	dir string
	now func() time.Time

	enabled atomic.Bool
	cells   atomic.Pointer[map[uint64]*cell]
	cellMu  sync.Mutex // only to add or remove a cell

	mu        sync.Mutex
	loaded    bool
	cfg       HistoryConfig
	tiers     [3]map[int64]map[hkey]Counts
	dirty     map[int64]map[hkey]Counts // minute deltas not yet on disk
	files     map[string]*segFile
	lastErr   string
	lastFlush time.Time
	capDrops  uint64
	diskFails uint64
}

// NewHistory creates a disabled store rooted at dir. Nothing touches the disk until Configure enables it.
func NewHistory(dir string) *History {
	h := &History{dir: dir, now: time.Now, dirty: map[int64]map[hkey]Counts{}, files: map[string]*segFile{}}
	for i := range h.tiers {
		h.tiers[i] = map[int64]map[hkey]Counts{}
	}
	m := map[uint64]*cell{overflowKey: {}}
	h.cells.Store(&m)
	return h
}

// Configure applies a (normalised) configuration live. Enabling loads what is on disk once.
func (h *History) Configure(cfg HistoryConfig) error {
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}
	h.mu.Lock()
	h.cfg = cfg
	var err error
	if cfg.Enabled && !h.loaded {
		err = h.loadLocked()
	}
	h.mu.Unlock()
	h.enabled.Store(cfg.Enabled && err == nil)
	return err
}

func labelID(proto uint8, rport uint16) int {
	switch proto {
	case 6:
		switch rport {
		case 80, 8080:
			return lblHTTP
		case 443, 8443:
			return lblTLS
		case 22:
			return lblSSH
		case 25, 465, 587:
			return lblMail
		case 53:
			return lblDNS
		}
		return lblTCP
	case 17:
		switch rport {
		case 53:
			return lblDNS
		case 443:
			return lblQUIC
		}
		return lblUDP
	case 1:
		return lblICMP
	}
	return lblOther
}

// Observe counts one IPv4 packet against its device and port-derived service label. It reads only the header,
// allocates nothing and takes no lock once the (device, label) cell exists.
func (h *History) Observe(fromDevice bool, packet []byte) {
	if !h.enabled.Load() || len(packet) < 20 || packet[0]>>4 != 4 {
		return
	}
	var dev uint32
	if fromDevice {
		dev = binary.BigEndian.Uint32(packet[12:16])
	} else {
		dev = binary.BigEndian.Uint32(packet[16:20])
	}
	proto := packet[9]
	var rport uint16
	if hlen := int(packet[0]&0x0f) * 4; (proto == 6 || proto == 17) && hlen >= 20 && len(packet) >= hlen+4 && binary.BigEndian.Uint16(packet[6:])&0x1fff == 0 {
		if fromDevice {
			rport = binary.BigEndian.Uint16(packet[hlen+2:])
		} else {
			rport = binary.BigEndian.Uint16(packet[hlen:])
		}
	}
	key := uint64(dev)<<8 | uint64(labelID(proto, rport))
	c := (*h.cells.Load())[key]
	if c == nil {
		c = h.newCell(key)
	}
	n := uint64(len(packet))
	if fromDevice {
		c.upB.Add(n)
		c.upP.Add(1)
	} else {
		c.downB.Add(n)
		c.downP.Add(1)
	}
}

func (h *History) newCell(key uint64) *cell {
	h.cellMu.Lock()
	defer h.cellMu.Unlock()
	cur := *h.cells.Load()
	if c := cur[key]; c != nil {
		return c
	}
	if len(cur) >= maxLiveCells {
		return cur[overflowKey]
	}
	next := make(map[uint64]*cell, len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	c := &cell{}
	next[key] = c
	h.cells.Store(&next)
	return c
}

func keyOf(k uint64) hkey { return hkey{uint32(k >> 8), historyLabels[k&0xff]} }

func bucketOf(t time.Time, step int64) int64 {
	u := t.Unix()
	return u - ((u%step)+step)%step
}

// Drain moves the live counters into the current minute bucket. Run calls it every few seconds; tests call it directly.
func (h *History) Drain() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.drainLocked(h.now())
}

func (h *History) drainLocked(now time.Time) {
	minute := bucketOf(now, 60)
	var idle []uint64
	for k, c := range *h.cells.Load() {
		d := Counts{c.upB.Swap(0), c.upP.Swap(0), c.downB.Swap(0), c.downP.Swap(0)}
		if d.zero() {
			c.idle++
			if c.idle >= idleDrains && k != overflowKey {
				idle = append(idle, k)
			}
			continue
		}
		c.idle = 0
		if !h.loaded {
			continue
		}
		hk := keyOf(k)
		h.addMinute(h.tiers[tierMinute], minute, hk, d)
		h.addMinute(h.dirty, minute, hk, d)
	}
	if len(idle) > 0 {
		h.cellMu.Lock()
		cur := *h.cells.Load()
		next := make(map[uint64]*cell, len(cur))
		for k, v := range cur {
			next[k] = v
		}
		for _, k := range idle {
			delete(next, k) // a packet counted between the swap and here is lost: at most a few packets per minute of idle
		}
		h.cells.Store(&next)
		h.cellMu.Unlock()
	}
}

func (h *History) addMinute(dst map[int64]map[hkey]Counts, bucket int64, k hkey, d Counts) {
	m := dst[bucket]
	if m == nil {
		m = map[hkey]Counts{}
		dst[bucket] = m
	}
	c := m[k]
	c.add(d)
	m[k] = c
}

// Run drains every 5 s and flushes (persist, roll up, prune, enforce the cap) every minute until ctx ends, then once more.
func (h *History) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			h.Flush()
			return
		case <-t.C:
			h.Drain()
			if n++; n%12 == 0 {
				h.Flush()
			}
		}
	}
}

// Flush drains, writes pending buckets, rolls completed hours and days up, applies retention and the size cap.
func (h *History) Flush() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.drainLocked(now)
	if !h.loaded {
		return
	}
	var errs []string
	note := func(err error) {
		if err != nil {
			h.diskFails++
			errs = append(errs, err.Error())
		}
	}
	// persist minute deltas, oldest first
	buckets := make([]int64, 0, len(h.dirty))
	for b := range h.dirty {
		buckets = append(buckets, b)
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i] < buckets[j] })
	for _, b := range buckets {
		if err := h.appendBatch(tierMinute, b, h.dirty[b]); err != nil {
			note(err)
			break
		}
		delete(h.dirty, b)
	}
	if len(h.dirty) > maxDirtyMinute { // disk is failing: keep memory bounded
		for _, b := range buckets {
			if len(h.dirty) <= maxDirtyMinute {
				break
			}
			delete(h.dirty, b)
		}
	}
	note(h.rollupLocked(now))
	h.pruneLocked(now)
	h.enforceCapLocked()
	h.lastFlush = now
	h.lastErr = strings.Join(errs, "; ")
}

func (h *History) rollupLocked(now time.Time) error {
	cur := now.Unix()
	var firstErr error
	for tier := tierHour; tier <= tierDay; tier++ {
		step := tierStep(tier)
		src := h.tiers[tier-1]
		var due []int64
		seen := map[int64]bool{}
		for b := range src {
			p := b - b%step
			if p+step <= cur && !seen[p] && h.tiers[tier][p] == nil && h.retained(tier, p, now) {
				seen[p] = true
				due = append(due, p)
			}
		}
		sort.Slice(due, func(i, j int) bool { return due[i] < due[j] })
		for _, p := range due {
			agg := map[hkey]Counts{}
			for b, m := range src {
				if b >= p && b < p+step {
					for k, c := range m {
						a := agg[k]
						a.add(c)
						agg[k] = a
					}
				}
			}
			if len(agg) == 0 {
				continue
			}
			if err := h.appendBatch(tier, p, agg); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				break
			}
			h.tiers[tier][p] = agg
		}
	}
	return firstErr
}

func (h *History) retained(tier int, bucket int64, now time.Time) bool {
	return bucket+tierStep(tier) > now.Unix()-h.retention(tier)
}

func (h *History) retention(tier int) int64 {
	switch tier {
	case tierMinute:
		return int64(h.cfg.MinuteHours) * 3600
	case tierHour:
		return int64(h.cfg.HourlyDays) * 86400
	}
	return int64(h.cfg.DailyDays) * 86400
}

func tierStep(tier int) int64 { return [...]int64{60, 3600, 86400}[tier] }

func (h *History) pruneLocked(now time.Time) {
	for tier := range h.tiers {
		cutoff := now.Unix() - h.retention(tier)
		for b := range h.tiers[tier] {
			if b+tierStep(tier) <= cutoff {
				delete(h.tiers[tier], b)
			}
		}
		for path, f := range h.files {
			if f.tier == tier && segEnd(f.tier, f.start) <= cutoff {
				h.removeFileLocked(path)
			}
		}
	}
}

func (h *History) enforceCapLocked() {
	limit := int64(h.cfg.MaxMegabytes) << 20
	for {
		var total int64
		for _, f := range h.files {
			total += f.size
		}
		if total <= limit {
			return
		}
		// Oldest first within the finest tier: detail is cheaper to lose than the long view.
		var victim string
		var vf *segFile
		for p, f := range h.files {
			if vf == nil || f.tier < vf.tier || f.tier == vf.tier && f.start < vf.start {
				victim, vf = p, f
			}
		}
		if vf == nil {
			return
		}
		h.removeFileLocked(victim)
		h.capDrops++
	}
}

func (h *History) removeFileLocked(path string) {
	f := h.files[path]
	if f == nil {
		return
	}
	end := segEnd(f.tier, f.start)
	for b := range h.tiers[f.tier] {
		if b >= f.start && b < end {
			delete(h.tiers[f.tier], b)
		}
	}
	_ = os.Remove(path)
	delete(h.files, path)
}

func segStart(tier int, bucket int64) int64 {
	switch tier {
	case tierMinute:
		return bucket - bucket%3600
	case tierHour:
		return bucket - bucket%86400
	}
	t := time.Unix(bucket, 0).UTC()
	return time.Date(t.Year(), 1, 1, 0, 0, 0, 0, time.UTC).Unix()
}

func segEnd(tier int, start int64) int64 {
	switch tier {
	case tierMinute:
		return start + 3600
	case tierHour:
		return start + 86400
	}
	return time.Unix(start, 0).UTC().AddDate(1, 0, 0).Unix()
}

func (h *History) segPath(tier int, start int64) string {
	return filepath.Join(h.dir, string("mhd"[tier])+"-"+strconv.FormatInt(start, 10)+".seg")
}

// ---- on-disk format: a sequence of frames [len u32][crc32c u32][payload]. A payload is one batch for one bucket:
// tier u8, bucket varint, n uvarint, then n x (device u32, label len uvarint + bytes, four uvarint counters).
// A frame is written with one write and fsync'd; a torn frame fails its CRC and is cut off at the next start.
// Minute batches are deltas (summed on load); hourly and daily batches replace the bucket.

var crcTable = crc32.MakeTable(crc32.Castagnoli)

func encodeBatch(tier int, bucket int64, m map[hkey]Counts) []byte {
	p := make([]byte, 0, 16+len(m)*20)
	p = append(p, byte(tier))
	p = binary.AppendVarint(p, bucket)
	p = binary.AppendUvarint(p, uint64(len(m)))
	keys := make([]hkey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].dev != keys[j].dev {
			return keys[i].dev < keys[j].dev
		}
		return keys[i].label < keys[j].label
	})
	for _, k := range keys {
		c := m[k]
		p = binary.BigEndian.AppendUint32(p, k.dev)
		p = binary.AppendUvarint(p, uint64(len(k.label)))
		p = append(p, k.label...)
		p = binary.AppendUvarint(p, c.UpBytes)
		p = binary.AppendUvarint(p, c.UpPackets)
		p = binary.AppendUvarint(p, c.DownBytes)
		p = binary.AppendUvarint(p, c.DownPackets)
	}
	frame := make([]byte, 8, 8+len(p))
	binary.LittleEndian.PutUint32(frame, uint32(len(p)))
	binary.LittleEndian.PutUint32(frame[4:], crc32.Checksum(p, crcTable))
	return append(frame, p...)
}

func decodeBatch(p []byte) (tier int, bucket int64, m map[hkey]Counts, err error) {
	bad := errors.New("malformed batch")
	if len(p) < 3 || p[0] > tierDay {
		return 0, 0, nil, bad
	}
	tier = int(p[0])
	p = p[1:]
	bucket, n := binary.Varint(p)
	if n <= 0 {
		return 0, 0, nil, bad
	}
	p = p[n:]
	count, n := binary.Uvarint(p)
	if n <= 0 || count > maxBucketKeys*4 {
		return 0, 0, nil, bad
	}
	p = p[n:]
	m = make(map[hkey]Counts, count)
	for i := uint64(0); i < count; i++ {
		if len(p) < 5 {
			return 0, 0, nil, bad
		}
		dev := binary.BigEndian.Uint32(p)
		p = p[4:]
		l, n := binary.Uvarint(p)
		if n <= 0 || l > 32 || uint64(len(p)-n) < l {
			return 0, 0, nil, bad
		}
		label := string(p[n : n+int(l)])
		p = p[n+int(l):]
		var c [4]uint64
		for j := range c {
			v, n := binary.Uvarint(p)
			if n <= 0 {
				return 0, 0, nil, bad
			}
			c[j], p = v, p[n:]
		}
		m[hkey{dev, label}] = Counts{c[0], c[1], c[2], c[3]}
	}
	return tier, bucket, m, nil
}

func (h *History) appendBatch(tier int, bucket int64, m map[hkey]Counts) error {
	start := segStart(tier, bucket)
	path := h.segPath(tier, start)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	frame := encodeBatch(tier, bucket, m)
	if _, err = f.Write(frame); err == nil {
		err = f.Sync()
	}
	if err != nil {
		_ = f.Truncate(fi.Size())
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	sf := h.files[path]
	if sf == nil {
		sf = &segFile{tier: tier, start: start}
		h.files[path] = sf
	}
	sf.size = fi.Size() + int64(len(frame))
	return nil
}

func (h *History) loadLocked() error {
	if err := os.MkdirAll(h.dir, 0o700); err != nil {
		h.lastErr = err.Error()
		return err
	}
	entries, err := os.ReadDir(h.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(name, ".tmp") {
			_ = os.Remove(filepath.Join(h.dir, name))
			continue
		}
		if len(name) < 7 || name[1] != '-' || !strings.HasSuffix(name, ".seg") || !strings.Contains("mhd", name[:1]) {
			continue
		}
		start, perr := strconv.ParseInt(strings.TrimSuffix(name[2:], ".seg"), 10, 64)
		if perr != nil {
			continue
		}
		tier := strings.Index("mhd", name[:1])
		path := filepath.Join(h.dir, name)
		good, lerr := h.loadFile(path, tier)
		if lerr != nil {
			h.lastErr = lerr.Error()
			continue
		}
		h.files[path] = &segFile{tier: tier, start: start, size: good}
	}
	h.loaded = true
	now := h.now()
	h.pruneLocked(now)
	h.enforceCapLocked()
	return nil
}

// loadFile applies every intact frame and truncates a torn tail. It returns the size of the intact prefix.
func (h *History) loadFile(path string, tier int) (int64, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var off int64
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(f, hdr); err != nil {
			break
		}
		n := binary.LittleEndian.Uint32(hdr)
		if n == 0 || n > maxFrame {
			break
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(f, p); err != nil || crc32.Checksum(p, crcTable) != binary.LittleEndian.Uint32(hdr[4:]) {
			break
		}
		t, bucket, m, derr := decodeBatch(p)
		if derr != nil || t != tier {
			break
		}
		if tier == tierMinute {
			for k, c := range m {
				h.addMinute(h.tiers[tierMinute], bucket, k, c)
			}
		} else {
			h.tiers[tier][bucket] = m
		}
		off += 8 + int64(n)
	}
	if fi, err := f.Stat(); err == nil && fi.Size() != off {
		if err := f.Truncate(off); err != nil {
			return 0, err
		}
	}
	return off, nil
}

// ---- queries

// Query selects a time range. Device is the zero Addr for all devices; Label "" for all labels. Step is 0 for auto,
// or 1m, 1h, 1d.
type Query struct {
	Device   netip.Addr
	Label    string
	From, To time.Time
	Step     time.Duration
}

type Point struct {
	T int64 `json:"t"`
	Counts
}

type Series struct {
	Device string `json:"device,omitempty"`
	Label  string `json:"label,omitempty"`
	Counts
}

// QueryResult is sparse: buckets with no traffic are absent.
type QueryResult struct {
	From        int64    `json:"from"`
	To          int64    `json:"to"`
	StepSeconds int64    `json:"step_seconds"`
	Points      []Point  `json:"points"`
	ByLabel     []Series `json:"by_label"`
	ByDevice    []Series `json:"by_device,omitempty"`
	Total       Counts   `json:"total"`
}

// ParseStep accepts "", "auto", "1m", "1h", "1d" (also minute/hour/day or 60/3600/86400 seconds).
func ParseStep(s string) (time.Duration, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return 0, nil
	case "1m", "minute", "60":
		return time.Minute, nil
	case "1h", "hour", "3600":
		return time.Hour, nil
	case "1d", "day", "86400":
		return 24 * time.Hour, nil
	}
	return 0, fmt.Errorf("%w: step must be 1m, 1h, 1d or auto", ErrBadQuery)
}

func (h *History) Query(q Query) (QueryResult, error) {
	var res QueryResult
	if q.To.IsZero() {
		q.To = h.now()
	}
	if q.From.IsZero() {
		q.From = q.To.Add(-24 * time.Hour)
	}
	if !q.To.After(q.From) {
		return res, fmt.Errorf("%w: to must be after from", ErrBadQuery)
	}
	from, to := q.From.Unix(), q.To.Unix()
	tier := tierMinute
	switch q.Step {
	case 0:
		switch span := to - from; {
		case span > 30*86400:
			tier = tierDay
		case span > 6*3600:
			tier = tierHour
		}
	case time.Minute:
	case time.Hour:
		tier = tierHour
	case 24 * time.Hour:
		tier = tierDay
	default:
		return res, fmt.Errorf("%w: step must be 1m, 1h, 1d or auto", ErrBadQuery)
	}
	step := tierStep(tier)
	if (to-from)/step > maxQueryPoints {
		return res, fmt.Errorf("%w: range needs more than %d points at this step; use a coarser step or a shorter range", ErrBadQuery, maxQueryPoints)
	}
	if q.Label != "" {
		ok := false
		for _, l := range historyLabels {
			ok = ok || l == q.Label
		}
		if !ok {
			return res, fmt.Errorf("%w: unknown label %q", ErrBadQuery, q.Label)
		}
	}
	var dev uint32
	if q.Device.IsValid() {
		if !q.Device.Is4() {
			return res, fmt.Errorf("%w: device must be an IPv4 address", ErrBadQuery)
		}
		a := q.Device.As4()
		dev = binary.BigEndian.Uint32(a[:])
	}
	h.mu.Lock()
	h.drainLocked(h.now())
	data := h.collectLocked(tier, from, to)
	h.mu.Unlock()

	res = QueryResult{From: from, To: to, StepSeconds: step, Points: []Point{}, ByLabel: []Series{}}
	byLabel, byDev := map[string]Counts{}, map[uint32]Counts{}
	buckets := make([]int64, 0, len(data))
	for b := range data {
		buckets = append(buckets, b)
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i] < buckets[j] })
	for _, b := range buckets {
		var sum Counts
		for k, c := range data[b] {
			if q.Device.IsValid() && k.dev != dev || q.Label != "" && k.label != q.Label {
				continue
			}
			sum.add(c)
			l := byLabel[k.label]
			l.add(c)
			byLabel[k.label] = l
			d := byDev[k.dev]
			d.add(c)
			byDev[k.dev] = d
		}
		if !sum.zero() {
			res.Points = append(res.Points, Point{b, sum})
			res.Total.add(sum)
		}
	}
	for l, c := range byLabel {
		res.ByLabel = append(res.ByLabel, Series{Label: l, Counts: c})
	}
	sort.Slice(res.ByLabel, func(i, j int) bool { return res.ByLabel[i].total() > res.ByLabel[j].total() })
	if !q.Device.IsValid() {
		for d, c := range byDev {
			var a [4]byte
			binary.BigEndian.PutUint32(a[:], d)
			res.ByDevice = append(res.ByDevice, Series{Device: netip.AddrFrom4(a).String(), Counts: c})
		}
		sort.Slice(res.ByDevice, func(i, j int) bool { return res.ByDevice[i].total() > res.ByDevice[j].total() })
		if len(res.ByDevice) > 100 {
			res.ByDevice = res.ByDevice[:100]
		}
	}
	return res, nil
}

func (s Series) total() uint64 { return s.UpBytes + s.DownBytes }

// collectLocked returns the buckets of a tier that start in [from, to), using persisted rollups where they exist
// and deriving the rest (the current hour or day) from the finer tier.
func (h *History) collectLocked(tier int, from, to int64) map[int64]map[hkey]Counts {
	step := tierStep(tier)
	from -= from % step
	out := map[int64]map[hkey]Counts{}
	for b, m := range h.tiers[tier] {
		if b >= from && b < to {
			out[b] = m
		}
	}
	if tier == tierMinute {
		return out
	}
	derived := map[int64]map[hkey]Counts{}
	for lb, m := range h.collectLocked(tier-1, from, to) {
		b := lb - lb%step
		if _, have := h.tiers[tier][b]; have {
			continue
		}
		d := derived[b]
		if d == nil {
			d = map[hkey]Counts{}
			derived[b] = d
		}
		for k, c := range m {
			v := d[k]
			v.add(c)
			d[k] = v
		}
	}
	for b, m := range derived {
		out[b] = m
	}
	return out
}

// HistoryStatus is for the portal.
type HistoryStatus struct {
	Enabled    bool          `json:"enabled"`
	Config     HistoryConfig `json:"config"`
	LiveKeys   int           `json:"live_keys"`
	Minute     int           `json:"minute_buckets"`
	Hourly     int           `json:"hourly_buckets"`
	Daily      int           `json:"daily_buckets"`
	DiskBytes  int64         `json:"disk_bytes"`
	Files      int           `json:"files"`
	CapEvicted uint64        `json:"cap_evictions"`
	DiskErrors uint64        `json:"disk_errors"`
	LastFlush  time.Time     `json:"last_flush"`
	LastError  string        `json:"last_error,omitempty"`
}

func (h *History) Status() HistoryStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := HistoryStatus{Enabled: h.enabled.Load(), Config: h.cfg, LiveKeys: len(*h.cells.Load()), Minute: len(h.tiers[0]),
		Hourly: len(h.tiers[1]), Daily: len(h.tiers[2]), Files: len(h.files), CapEvicted: h.capDrops, DiskErrors: h.diskFails,
		LastFlush: h.lastFlush, LastError: h.lastErr}
	for _, f := range h.files {
		s.DiskBytes += f.size
	}
	return s
}
