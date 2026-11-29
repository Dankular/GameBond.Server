package ids

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Dankular/GameBond.Server/dnsfilter"
)

// Threat feeds: IPv4 and CIDR reputation lists (Spamhaus DROP, FireHOL netsets, abuse.ch Feodo, ...) fetched over https
// or read from a local file. Nothing is fetched unless the feed is enabled and the IDS is not off.

const (
	maxFeedBytes      = 32 << 20 // bytes read from one source
	defaultFeedLimit  = 200_000  // entries across all sources unless max_entries says otherwise
	maxFeedLimit      = 2_000_000
	maxFeedSources    = 8
	minFeedPrefix     = 8 // a broader prefix is skipped: it would match a large part of the internet
	feedSuppress      = 30
	feedCheckInterval = time.Minute
)

// FeedSource is one reputation list: an https URL or a local file, never both.
type FeedSource struct {
	ID   string `json:"id"`
	URL  string `json:"url,omitempty"`
	File string `json:"file,omitempty"` // absolute path
}

// FeedConfig is the "threat_feed" part of the ids settings. Off by default.
type FeedConfig struct {
	Enabled      bool         `json:"enabled"`
	Sources      []FeedSource `json:"sources"`
	RefreshHours int          `json:"refresh_hours"` // 1 to 168, default 12
	MaxEntries   int          `json:"max_entries"`   // across all sources; a source that would exceed it is not loaded
}

func (c FeedConfig) normalised() FeedConfig {
	if c.RefreshHours == 0 {
		c.RefreshHours = 12
	}
	if c.MaxEntries == 0 {
		c.MaxEntries = defaultFeedLimit
	}
	return c
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

func (c FeedConfig) validate() error {
	if c.RefreshHours < 1 || c.RefreshHours > 168 {
		return errors.New("ids: threat_feed: refresh_hours must be between 1 and 168")
	}
	if c.MaxEntries < 1 || c.MaxEntries > maxFeedLimit {
		return fmt.Errorf("ids: threat_feed: max_entries must be between 1 and %d", maxFeedLimit)
	}
	if len(c.Sources) > maxFeedSources {
		return fmt.Errorf("ids: threat_feed: at most %d sources", maxFeedSources)
	}
	if c.Enabled && len(c.Sources) == 0 {
		return errors.New("ids: threat_feed: enabled without any source")
	}
	seen := map[string]bool{}
	for _, s := range c.Sources {
		if !idPattern.MatchString(s.ID) {
			return fmt.Errorf("ids: threat_feed: source id %q must be 1-48 characters of a-z, 0-9, _ or -", s.ID)
		}
		if seen[s.ID] {
			return fmt.Errorf("ids: threat_feed: duplicate source id %q", s.ID)
		}
		seen[s.ID] = true
		if (s.URL == "") == (s.File == "") {
			return fmt.Errorf("ids: threat_feed: source %q needs exactly one of url or file", s.ID)
		}
		if s.URL != "" {
			if err := dnsfilter.ValidateListURL(s.URL); err != nil {
				return fmt.Errorf("ids: threat_feed: source %q: %w", s.ID, err)
			}
		} else if err := validLocalPath(s.File); err != nil {
			return fmt.Errorf("ids: threat_feed: source %q: %w", s.ID, err)
		}
	}
	return nil
}

func validLocalPath(p string) error {
	if len(p) > 300 || strings.ContainsRune(p, 0) {
		return errors.New("file path is too long or invalid")
	}
	if !filepath.IsAbs(p) && !strings.HasPrefix(p, "/") {
		return errors.New("file must be an absolute path")
	}
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return errors.New("file path may not contain ..")
		}
	}
	return nil
}

// ---- parsing

// FeedStats says what a feed contained.
type FeedStats struct {
	Lines   int `json:"lines"`
	Entries int `json:"entries"` // after removing duplicates
	Skipped int `json:"skipped"` // IPv6, private or reserved ranges, too-broad prefixes, unreadable lines
}

var errTooManyEntries = errors.New("the list has more entries than max_entries allows")

// parseFeed reads one address or CIDR per line. The first field of a line is used, so "1.2.3.0/24 ; SBL123"
// (Spamhaus) and "1.2.3.4 # note" both work; blank lines and lines starting with # ; or ! are ignored. IPv6, private
// and reserved ranges, and prefixes broader than /8 are skipped. Entries are packed as address<<8|prefix length, sorted
// and unique. More than limit entries refuses the list.
func parseFeed(r io.Reader, limit int) ([]uint64, FeedStats, error) {
	var st FeedStats
	var out []uint64
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		st.Lines++
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		e, ok := parseFeedEntry(f[0])
		if !ok {
			st.Skipped++
			continue
		}
		if out = append(out, e); len(out) > limit {
			return nil, st, errTooManyEntries
		}
	}
	if err := sc.Err(); err != nil {
		return nil, st, errors.New("could not read the list (a line is too long or the file is not text)")
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	n := 0
	for i, v := range out {
		if i == 0 || v != out[i-1] {
			out[n] = v
			n++
		}
	}
	out = out[:n]
	st.Entries = n
	return out, st, nil
}

func parseFeedEntry(s string) (uint64, bool) {
	var p netip.Prefix
	if strings.IndexByte(s, '/') >= 0 {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return 0, false
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return 0, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	a := p.Addr()
	if !a.Is4() || p.Bits() < minFeedPrefix {
		return 0, false
	}
	p = p.Masked()
	// A range is kept only if its first and last address are public: a broad range that overlaps private space is a mistake.
	last := lastAddr(p)
	if !dnsfilter.PublicAddr(p.Addr()) || !dnsfilter.PublicAddr(last) {
		return 0, false
	}
	b := p.Addr().As4()
	return uint64(b[0])<<32 | uint64(b[1])<<24 | uint64(b[2])<<16 | uint64(b[3])<<8 | uint64(p.Bits()), true
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	if p.Bits() < 32 {
		v |= uint32(1)<<(32-p.Bits()) - 1
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// ---- lookup structure

// feedSet answers "is this address listed" without allocating. Exact addresses and each prefix length live in their
// own sorted slice; a 64K-bit table of /16 blocks answers the common "not listed at all" case in one memory read.
type feedSet struct {
	host   []uint32
	nets   [33][]uint32
	lens   []uint8 // prefix lengths in use, longest first
	blocks [1024]uint64
	n      int
}

func buildFeedSet(entries ...[]uint64) *feedSet {
	s := &feedSet{}
	var perLen [33][]uint32
	for _, list := range entries {
		for _, e := range list {
			ip, l := uint32(e>>8), uint8(e&0xff)
			if l == 32 {
				s.host = append(s.host, ip)
			} else {
				perLen[l] = append(perLen[l], ip)
			}
			s.mark(ip, l)
		}
	}
	s.host = sortUnique(s.host)
	s.n = len(s.host)
	for l := 31; l >= minFeedPrefix; l-- {
		if len(perLen[l]) > 0 {
			s.nets[l] = sortUnique(perLen[l])
			s.lens = append(s.lens, uint8(l))
			s.n += len(s.nets[l])
		}
	}
	return s
}

func (s *feedSet) mark(ip uint32, l uint8) {
	first := ip >> 16
	count := uint32(1)
	if l < 16 {
		count = 1 << (16 - l)
	}
	for b := first; b < first+count; b++ {
		s.blocks[b>>6] |= 1 << (b & 63)
	}
}

func sortUnique(v []uint32) []uint32 {
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	n := 0
	for i, x := range v {
		if i == 0 || x != v[i-1] {
			v[n] = x
			n++
		}
	}
	return v[:n]
}

func has32(v []uint32, x uint32) bool {
	lo, hi := 0, len(v)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if v[m] < x {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo < len(v) && v[lo] == x
}

// has reports whether ip is listed, directly or inside a listed range.
func (s *feedSet) has(ip uint32) bool {
	b := ip >> 16
	if s.blocks[b>>6]>>(b&63)&1 == 0 {
		return false
	}
	if has32(s.host, ip) {
		return true
	}
	for _, l := range s.lens {
		if has32(s.nets[l], ip&^(uint32(1)<<(32-l)-1)) {
			return true
		}
	}
	return false
}

// feedIndex is what the packet path reads: every source merged for the fast test, and each source on its own so a
// match can be credited to the list that has it.
type feedIndex struct {
	all *feedSet
	ids []string
	per []*feedSet
}

func (x *feedIndex) which(ip uint32) string {
	for i, s := range x.per {
		if s.has(ip) {
			return x.ids[i]
		}
	}
	return ""
}

// ---- fetching

type feedState struct {
	src        FeedSource
	entries    []uint64
	stats      FeedStats
	etag, lmod string
	size       int64
	mtime      time.Time
	checked    time.Time
	updated    time.Time
	err        string
}

// FeedStatus is one source as the GUI shows it.
type FeedStatus struct {
	ID        string `json:"id"`
	Entries   int    `json:"entries"`
	Skipped   int    `json:"skipped"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
	CheckedAt int64  `json:"checked_at,omitempty"`
	Error     string `json:"error,omitempty"`
}

// RunFeeds loads the threat feeds when they are enabled and keeps them current until ctx ends. It does nothing, and
// makes no network request, while the feature or the IDS is off.
func (e *Engine) RunFeeds(ctx context.Context) {
	t := time.NewTicker(feedCheckInterval)
	defer t.Stop()
	for {
		force := false
		select {
		case <-ctx.Done():
			return
		case <-e.feedKick:
			force = true
		case <-t.C:
		}
		e.RefreshFeeds(ctx, force)
		e.reloadRulesIfChanged()
	}
}

// RefreshFeeds fetches the sources that are due (all of them when force is set). A source that fails keeps its
// previous data. It reports whether the active index changed.
func (e *Engine) RefreshFeeds(ctx context.Context, force bool) bool {
	e.feedMu.Lock()
	defer e.feedMu.Unlock()
	e.mu.Lock()
	cfg := e.cfg
	client, now := e.HTTP, e.now()
	e.mu.Unlock()
	fc := cfg.ThreatFeed
	if !fc.Enabled || !cfg.resolve(ThreatFeed).enabled {
		e.feedStates = map[string]*feedState{} // free the lists
		return false
	}
	if cfg.Mode == ModeOff || cfg.Mode == "" {
		return false
	}
	interval := time.Duration(fc.RefreshHours) * time.Hour
	changed := false
	for _, src := range fc.Sources {
		st := e.feedStates[src.ID]
		if st == nil || st.src != src {
			st = &feedState{src: src}
			e.feedStates[src.ID] = st
			changed = true
		}
		if !force && !st.checked.IsZero() && now.Sub(st.checked) < interval {
			continue
		}
		if src.URL != "" {
			if client == nil {
				client = dnsfilter.SafeHTTPClient()
				e.mu.Lock()
				e.HTTP = client
				e.mu.Unlock()
			}
			changed = e.fetchURL(ctx, client, st, fc.MaxEntries, now) || changed
		} else {
			changed = e.readFile(st, fc.MaxEntries, now) || changed
		}
	}
	for id := range e.feedStates { // forget removed sources
		found := false
		for _, s := range fc.Sources {
			found = found || s.ID == id
		}
		if !found {
			delete(e.feedStates, id)
			changed = true
		}
	}
	if changed {
		e.installFeeds(fc)
	}
	return changed
}

func (e *Engine) otherEntries(skip *feedState) int {
	n := 0
	for _, o := range e.feedStates {
		if o != skip {
			n += len(o.entries)
		}
	}
	return n
}

func (e *Engine) fetchURL(ctx context.Context, client *http.Client, st *feedState, limit int, now time.Time) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, st.src.URL, nil)
	if err != nil {
		st.err, st.checked = "bad URL", now
		return false
	}
	req.Header.Set("User-Agent", "GameBond-ids")
	if st.etag != "" {
		req.Header.Set("If-None-Match", st.etag)
	}
	if st.lmod != "" {
		req.Header.Set("If-Modified-Since", st.lmod)
	}
	resp, err := client.Do(req)
	if err != nil {
		st.err, st.checked = "could not download: "+shorten(err.Error()), now
		return false
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		st.err, st.checked = "", now
		return false
	case resp.StatusCode != http.StatusOK:
		st.err, st.checked = fmt.Sprintf("the provider answered HTTP %d", resp.StatusCode), now
		return false
	}
	return e.accept(st, io.LimitReader(resp.Body, maxFeedBytes+1), resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), limit, now)
}

func (e *Engine) readFile(st *feedState, limit int, now time.Time) bool {
	fi, err := os.Stat(st.src.File)
	if err != nil || !fi.Mode().IsRegular() {
		st.err, st.checked = "the file cannot be read or is not a regular file", now
		return false
	}
	if !st.mtime.IsZero() && fi.ModTime().Equal(st.mtime) && fi.Size() == st.size {
		st.checked, st.err = now, ""
		return false
	}
	if fi.Size() > maxFeedBytes {
		st.err, st.checked = "the file is too large", now
		return false
	}
	f, err := os.Open(st.src.File)
	if err != nil {
		st.err, st.checked = "the file cannot be read", now
		return false
	}
	defer f.Close()
	ok := e.accept(st, io.LimitReader(f, maxFeedBytes+1), "", "", limit, now)
	if ok {
		st.mtime, st.size = fi.ModTime(), fi.Size()
	}
	return ok
}

type feedCounter struct {
	r io.Reader
	n int64
}

func (c *feedCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (e *Engine) accept(st *feedState, r io.Reader, etag, lmod string, limit int, now time.Time) bool {
	body := &feedCounter{r: r}
	entries, stats, err := parseFeed(body, limit)
	switch {
	case body.n > maxFeedBytes:
		st.err, st.checked = "the list is too large", now
	case err != nil:
		st.err, st.checked = err.Error(), now
	case len(entries) == 0:
		st.err, st.checked = "the list contained no usable addresses", now
	case e.otherEntries(st)+len(entries) > limit:
		st.err, st.checked = fmt.Sprintf("not loaded: together the sources would exceed max_entries (%d)", limit), now
	default:
		st.entries, st.stats, st.etag, st.lmod = entries, stats, etag, lmod
		st.updated, st.checked, st.err = now, now, ""
		return true
	}
	return false
}

// installFeeds publishes the merged index (nil when nothing is loaded).
func (e *Engine) installFeeds(fc FeedConfig) {
	var idx *feedIndex
	var all [][]uint64
	x := &feedIndex{}
	for _, src := range fc.Sources {
		if st := e.feedStates[src.ID]; st != nil && len(st.entries) > 0 {
			all = append(all, st.entries)
			x.ids = append(x.ids, src.ID)
			x.per = append(x.per, buildFeedSet(st.entries))
		}
	}
	if len(all) > 0 {
		x.all = buildFeedSet(all...)
		idx = x
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg.ThreatFeed.Enabled && e.cfg.resolve(ThreatFeed).enabled {
		e.feed = idx
	}
}

func (e *Engine) feedStatuses() []FeedStatus {
	e.feedMu.Lock()
	defer e.feedMu.Unlock()
	out := []FeedStatus{}
	for _, src := range e.feedCfgSources() {
		fs := FeedStatus{ID: src.ID}
		if st := e.feedStates[src.ID]; st != nil {
			fs.Entries, fs.Skipped, fs.Error = len(st.entries), st.stats.Skipped, st.err
			if !st.updated.IsZero() {
				fs.UpdatedAt = st.updated.Unix()
			}
			if !st.checked.IsZero() {
				fs.CheckedAt = st.checked.Unix()
			}
		}
		out = append(out, fs)
	}
	return out
}

func (e *Engine) feedCfgSources() []FeedSource {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.cfg.ThreatFeed.Enabled {
		return nil
	}
	return append([]FeedSource(nil), e.cfg.ThreatFeed.Sources...)
}

func shorten(s string) string {
	if len(s) > 160 {
		return s[:160]
	}
	return s
}
