package ids

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- packet builders

func tcpData(src, dst string, sport, dport uint16, payload []byte) []byte {
	b := packet(src, dst, 6, sport, dport, 0x18, 40+len(payload))
	b[32] = 0x50 // data offset: 20 bytes
	copy(b[40:], payload)
	return b
}

func clientHello(sni string) []byte {
	name := append([]byte{0}, binary.BigEndian.AppendUint16(nil, uint16(len(sni)))...)
	name = append(name, sni...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(name)))
	list = append(list, name...)
	ext := binary.BigEndian.AppendUint16(nil, 0) // server_name
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(list)))
	ext = append(ext, list...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                // session id
	body = append(body, 0, 2, 0x13, 0x01) // ciphers
	body = append(body, 1, 0)             // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{0x16, 3, 1}, binary.BigEndian.AppendUint16(nil, uint16(len(hs)))...)
	return append(rec, hs...)
}

func httpReq(target, host string) []byte {
	return []byte("GET " + target + " HTTP/1.1\r\nUser-Agent: x\r\nHost: " + host + "\r\nAccept: */*\r\n\r\n")
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func jsonString(s string) string { b, _ := json.Marshal(s); return string(b) }

// ---- feed parsing and lookup

func TestParseFeedFormats(t *testing.T) {
	in := "# comment\n; spamhaus style\n\n1.2.3.4\n5.6.7.0/24 ; SBL123\n5.6.7.0/24\n8.8.8.8 # note\n" +
		"10.0.0.1\n192.168.0.0/16\n2001:db8::1\n9.0.0.0/4\nnot-an-ip\n11.0.0.0/8\n100.64.0.5\n127.0.0.1\n172.16.0.0/11\n"
	got, st, err := parseFeed(strings.NewReader(in), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || st.Entries != 4 {
		t.Fatalf("%v %+v", got, st)
	}
	if st.Skipped != 8 {
		t.Fatalf("skipped %d: private, v6, too broad, invalid", st.Skipped)
	}
	if _, _, err := parseFeed(strings.NewReader("1.1.1.1\n2.2.2.2\n3.3.3.3\n"), 2); !errors.Is(err, errTooManyEntries) {
		t.Fatalf("limit not enforced: %v", err)
	}
}

func TestFeedSetLookup(t *testing.T) {
	var all []uint64
	for _, l := range []string{"1.2.3.4", "5.6.7.0/24", "12.0.0.0/8", "20.30.0.0/15", "40.50.60.70/31"} {
		e, ok := parseFeedEntry(l)
		if !ok {
			t.Fatal(l)
		}
		all = append(all, e)
	}
	s := buildFeedSet(all)
	ip := func(a, b, c, d byte) uint32 { return uint32(a)<<24 | uint32(b)<<16 | uint32(c)<<8 | uint32(d) }
	for _, tc := range []struct {
		ip   uint32
		want bool
	}{
		{ip(1, 2, 3, 4), true}, {ip(1, 2, 3, 5), false}, {ip(5, 6, 7, 99), true}, {ip(5, 6, 8, 1), false}, {ip(12, 200, 1, 1), true}, {ip(13, 0, 0, 1), false},
		{ip(20, 30, 200, 1), true}, {ip(20, 31, 255, 255), true}, {ip(20, 32, 0, 1), false}, {ip(40, 50, 60, 70), true}, {ip(40, 50, 60, 71), true}, {ip(40, 50, 60, 72), false}, {ip(200, 1, 1, 1), false},
	} {
		if got := s.has(tc.ip); got != tc.want {
			t.Errorf("%08x: got %v", tc.ip, got)
		}
	}
	if s.n != 5 {
		t.Fatalf("n=%d", s.n)
	}
}

// ---- configuration

func TestFeedAndSignatureConfigValidation(t *testing.T) {
	abs := jsonString(filepath.Join(t.TempDir(), "f.txt"))
	for in, want := range map[string]string{
		`{"threat_feed":{"enabled":true}}`:                                                                         "without any source",
		`{"threat_feed":{"typo":1}}`:                                                                               "unknown field",
		`{"threat_feed":{"refresh_hours":999}}`:                                                                    "refresh_hours",
		`{"threat_feed":{"max_entries":99999999}}`:                                                                 "max_entries",
		`{"threat_feed":{"enabled":true,"sources":[{"id":"A B","file":` + abs + `}]}}`:                             "source id",
		`{"threat_feed":{"enabled":true,"sources":[{"id":"a"}]}}`:                                                  "exactly one",
		`{"threat_feed":{"enabled":true,"sources":[{"id":"a","url":"https://x.example/l","file":` + abs + `}]}}`:   "exactly one",
		`{"threat_feed":{"enabled":true,"sources":[{"id":"a","url":"http://x.example/l"}]}}`:                       "https",
		`{"threat_feed":{"enabled":true,"sources":[{"id":"a","url":"https://127.0.0.1/l"}]}}`:                      "private",
		`{"threat_feed":{"enabled":true,"sources":[{"id":"a","file":"relative/path.txt"}]}}`:                       "absolute",
		`{"threat_feed":{"enabled":true,"sources":[{"id":"a","file":"/etc/../shadow"}]}}`:                          "..",
		`{"threat_feed":{"enabled":true,"sources":[{"id":"a","file":` + abs + `},{"id":"a","file":` + abs + `}]}}`: "duplicate",
		`{"detectors":{"threat_feed":{"threshold":5}}}`:                                                            "no threshold",
		`{"signatures":{"enabled":true}}`:                                                                          "without rules",
		`{"signatures":{"rules":[{"id":"x","proto":"dns","pattern":"a.example","bogus":1}]}}`:                      "unknown field",
		`{"signatures":{"rules_file":"relative.json"}}`:                                                            "absolute",
	} {
		_, err := Parse(json.RawMessage(in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: expected %q, got %v", in, want, err)
		}
	}
	good := `{"mode":"detect","threat_feed":{"enabled":true,"sources":[{"id":"drop","file":` + abs + `},{"id":"feodo","url":"https://feeds.example.net/ips.txt"}]}}`
	c, err := Parse(json.RawMessage(good))
	if err != nil || c.ThreatFeed.RefreshHours != 12 || c.ThreatFeed.MaxEntries != defaultFeedLimit {
		t.Fatalf("%+v %v", c.ThreatFeed, err)
	}
	if c.resolve(ThreatFeed).action != "alert" || c.resolve(Signature).action != "alert" {
		t.Fatal("feed and signature findings must default to alert")
	}
}

func TestRulesStrict(t *testing.T) {
	rule := func(extra string) string {
		return `{"version":1,"rules":[{"id":"r1","proto":"http","pattern":"/etc/passwd"` + extra + `}]}`
	}
	cases := map[string]string{
		rule(``): "",
		rule(`,"action":"block","severity":"high","ports":[80,8000]`): "",
		rule(`,"match":"prefix"`):                                     "",
		rule(`,"field":"host","match":"domain"`):                      "valid domain",
		`{"version":2,"rules":[]}`:                                    "version",
		`{"rules":[]}`:                                                "version",
		`{"version":1,"rules":[]} {}`:                                 "after the end",
		`{"version":1,"rules":[],"x":1}`:                              "unknown field",
		rule(`,"action":"drop"`):                                      "action",
		rule(`,"severity":"critical"`):                                "severity",
		rule(`,"ports":[0]`):                                          "ports",
		rule(`,"ports":[80,80]`):                                      "duplicate port",
		rule(`,"match":"domain"`):                                     "domain applies",
		rule(`,"match":"regex"`):                                      "match must",
		rule(`,"field":"body"`):                                       "field must",
		`{"version":1,"rules":[{"id":"r1","proto":"http","pattern":"/a"}]}`:                                                       "at least 4",
		`{"version":1,"rules":[{"id":"r1","proto":"http","match":"prefix","pattern":"/"}]}`:                                       "longer",
		`{"version":1,"rules":[{"id":"r1","proto":"ftp","pattern":"abcdef"}]}`:                                                    "proto",
		`{"version":1,"rules":[{"id":"R 1","proto":"dns","pattern":"a.example"}]}`:                                                "id",
		`{"version":1,"rules":[{"id":"r1","proto":"dns","pattern":"a.example","action":"block"}]}`:                                "can only alert",
		`{"version":1,"rules":[{"id":"r1","proto":"dns","pattern":"a.example","ports":[53]}]}`:                                    "ports do not apply",
		`{"version":1,"rules":[{"id":"r1","proto":"dns","pattern":"com"}]}`:                                                       "valid domain",
		`{"version":1,"rules":[{"id":"r1","proto":"tls","pattern":"bad\u0001.example"}]}`:                                         "printable",
		`{"version":1,"rules":[{"id":"r1","proto":"tls","pattern":"a.example"},{"id":"r1","proto":"tls","pattern":"b.example"}]}`: "duplicate rule id",
		`{"version":1,"rules":[{"id":"r1","proto":"tls","pattern":"a.example"},{"id":"r2","proto":"tls","pattern":"A.example"}]}`: "duplicates rule",
		`{"version":1,"rules":[{"id":"r1","proto":"http","match":"exact","pattern":"noslash"}]}`:                                  "start with /",
		`{"version":1,"rules":[{"id":"r1","proto":"tls","pattern":"` + strings.Repeat("a", 70) + `.example"}]}`:                   "1 to 64",
	}
	for in, want := range cases {
		_, err := ParseRules(strings.NewReader(in))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: expected %q, got %v", in, want, err)
		}
	}
	var many []string
	for i := 0; i <= maxRules; i++ {
		many = append(many, fmt.Sprintf(`{"id":"r%d","proto":"tls","pattern":"h%d.example"}`, i, i))
	}
	if _, err := ParseRules(strings.NewReader(`{"version":1,"rules":[` + strings.Join(many, ",") + `]}`)); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("rule count limit: %v", err)
	}
}

// ---- threat feed behaviour

const devA, devB = "10.77.0.5", "10.77.0.6"

func feedRig(t *testing.T, mode, action string, feed string, extra string) *rig {
	t.Helper()
	p := writeFile(t, "feed.txt", feed)
	cfg := fmt.Sprintf(`{"mode":%q,"detectors":{"threat_feed":{"action":%q}},%s"threat_feed":{"enabled":true,"sources":[{"id":"drop","file":%s}]}}`, mode, action, extra, jsonString(p))
	r := newRig(t, cfg)
	if !r.e.RefreshFeeds(context.Background(), true) {
		t.Fatal("feed did not load")
	}
	return r
}

func TestThreatFeedAlertsByDefaultAndNeverBlocks(t *testing.T) {
	r := feedRig(t, "prevent", "alert", "198.51.100.0/24\n203.0.113.9\n", "")
	r.e.Observe(true, syn(devA, "198.51.100.7", 443))
	r.e.Observe(true, syn(devA, "192.0.2.1", 443)) // not listed
	r.run(2)
	evs := r.events()
	if len(evs) != 1 || evs[0].Kind != ThreatFeed || evs[0].Action != "alert" || evs[0].Offender != "198.51.100.7" || evs[0].Peer != devA || evs[0].Rule != "drop" {
		t.Fatalf("%+v", evs)
	}
	if len(r.b.blocks) != 0 {
		t.Fatal("alert action must not block, even in prevent mode")
	}
}

func TestThreatFeedBlocksOnlyWhenAskedAndInPreventMode(t *testing.T) {
	for _, tc := range []struct{ mode, action string }{{"detect", "would_block"}, {"prevent", "blocked"}} {
		r := feedRig(t, tc.mode, "block", "203.0.113.0/24\n", "")
		r.e.Observe(true, syn(devA, "203.0.113.50", 80))
		r.run(2)
		evs := r.events()
		if len(evs) != 1 || evs[0].Action != tc.action {
			t.Fatalf("%s: %+v", tc.mode, evs)
		}
		if tc.mode == "prevent" && (len(r.b.blocks) != 1 || r.b.blocks[0] != "203.0.113.50") {
			t.Fatalf("expected the remote address to be blocked, got %v", r.b.blocks)
		}
		if tc.mode == "detect" && len(r.b.blocks) != 0 {
			t.Fatal("detect mode blocked")
		}
	}
}

func TestThreatFeedHonoursNeverBlockAndInbound(t *testing.T) {
	r := feedRig(t, "prevent", "block", "203.0.113.0/24\n", `"never_block":["203.0.113.77"],`)
	r.e.Observe(false, packet("203.0.113.77", devA, 6, 4444, 50000, 0x10, 60)) // inbound leg from a never-block address
	r.e.Observe(false, packet("203.0.113.78", devA, 6, 4444, 50000, 0x10, 60))
	r.run(2)
	var protected, blocked bool
	for _, e := range r.events() {
		if e.Offender == "203.0.113.77" && e.Action == "would_block" && e.Error != "" {
			protected = true
		}
		if e.Offender == "203.0.113.78" && e.Action == "blocked" {
			blocked = true
		}
	}
	if !protected || !blocked || len(r.b.blocks) != 1 || r.b.blocks[0] != "203.0.113.78" {
		t.Fatalf("%+v %v", r.events(), r.b.blocks)
	}
}

func TestThreatFeedIgnoresTunnelAndServerTraffic(t *testing.T) {
	r := feedRig(t, "prevent", "block", "203.0.113.0/24\n", "")
	r.e.Observe(true, syn(devA, devB, 80))
	r.e.Observe(true, syn(devA, "10.77.0.1", 53))
	r.e.Observe(true, syn("198.51.100.1", "203.0.113.1", 80)) // not from a device
	r.run(2)
	if len(r.events()) != 0 {
		t.Fatalf("%+v", r.events())
	}
}

func TestThreatFeedMergesRepeats(t *testing.T) {
	r := feedRig(t, "detect", "alert", "203.0.113.0/24\n", "")
	for i := 0; i < 5; i++ {
		r.e.Observe(true, syn(devA, "203.0.113.5", 80))
		r.run(31) // past the suppression window each time
	}
	evs := r.events()
	if len(evs) != 1 || evs[0].Count != 5 {
		t.Fatalf("%+v", evs)
	}
}

func TestThreatFeedSuppressesPacketFlood(t *testing.T) {
	r := feedRig(t, "detect", "alert", "203.0.0.0/16\n", "")
	for i := 0; i < 100000; i++ {
		r.e.Observe(true, syn(devA, "203.0.113.5", 80))
	}
	if len(r.e.hits) != 1 || r.e.hitsDropped != 0 {
		t.Fatalf("queued %d dropped %d", len(r.e.hits), r.e.hitsDropped)
	}
	for i := 0; i < 5000; i++ { // many distinct remotes fill the queue, never beyond its bound
		r.e.Observe(true, syn(devA, fmt.Sprintf("203.0.%d.%d", 100+i/250, i%250+1), 80))
	}
	if len(r.e.hits) > maxHits || r.e.hitsDropped == 0 {
		t.Fatalf("queued %d dropped %d", len(r.e.hits), r.e.hitsDropped)
	}
}

func TestThreatFeedOffByDefaultNeverFetches(t *testing.T) {
	var calls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++ }))
	defer srv.Close()
	e := New(nil)
	e.HTTP = srv.Client()
	cfg := Config{Mode: ModeDetect, ThreatFeed: FeedConfig{Enabled: false, Sources: []FeedSource{{ID: "x", URL: srv.URL}}}}
	e.Apply(cfg)
	if e.RefreshFeeds(context.Background(), true) || calls != 0 {
		t.Fatal("disabled feed fetched")
	}
	cfg.ThreatFeed.Enabled = true
	cfg.Mode = ModeOff
	e.Apply(cfg)
	if e.RefreshFeeds(context.Background(), true) || calls != 0 {
		t.Fatal("feed fetched while the IDS is off")
	}
}

func TestThreatFeedFetchConditionalStaleAndLimits(t *testing.T) {
	var calls, status int
	body := "203.0.113.0/24\n"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	e := New(nil)
	e.HTTP = srv.Client()
	e.Apply(Config{Mode: ModeDetect, ThreatFeed: FeedConfig{Enabled: true, Sources: []FeedSource{{ID: "x", URL: srv.URL}}, RefreshHours: 1, MaxEntries: 10}})
	ctx := context.Background()
	if !e.RefreshFeeds(ctx, true) || e.feed == nil || !e.feed.all.has(0xcb007105) {
		t.Fatal("first fetch")
	}
	if e.RefreshFeeds(ctx, true) || calls != 2 {
		t.Fatalf("a 304 must not change anything (%d calls)", calls)
	}
	e.RefreshFeeds(ctx, false)
	if calls != 2 {
		t.Fatal("refreshed before the interval")
	}
	status = http.StatusInternalServerError
	e.RefreshFeeds(ctx, true)
	if e.feed == nil || !e.feed.all.has(0xcb007105) {
		t.Fatal("stale data must be kept when a refresh fails")
	}
	if st := e.Status(); len(st.Feeds) != 1 || st.Feeds[0].Error == "" || st.Feeds[0].Entries != 1 {
		t.Fatalf("%+v", st.Feeds)
	}
	// Too many entries: refused, previous data kept.
	status = 0
	var sb strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&sb, "198.51.100.%d\n", i+1)
	}
	body = sb.String()
	e.feedStates["x"].etag = ""
	e.RefreshFeeds(ctx, true)
	if !e.feed.all.has(0xcb007105) || e.feed.all.has(0xc6336401) {
		t.Fatal("an oversized list must be refused")
	}
}

func TestThreatFeedReloadsChangedFile(t *testing.T) {
	r := feedRig(t, "detect", "alert", "203.0.113.5\n", "")
	if st := r.e.Status(); st.FeedEntries != 1 || len(st.Feeds) != 1 {
		t.Fatalf("%+v", st)
	}
	path := r.e.cfg.ThreatFeed.Sources[0].File
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(path, []byte("203.0.113.5\n203.0.113.6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !r.e.RefreshFeeds(context.Background(), true) || r.e.Status().FeedEntries != 2 {
		t.Fatal("changed file not reloaded")
	}
}

// ---- signatures

func sigRig(t *testing.T, mode, rules string) *rig {
	t.Helper()
	return newRig(t, fmt.Sprintf(`{"mode":%q,"signatures":{"enabled":true,"rules":%s}}`, mode, rules))
}

const demoRules = `[
 {"id":"c2-dns","proto":"dns","pattern":"evil-c2.example","severity":"high"},
 {"id":"c2-sni","proto":"tls","pattern":"bad.example","severity":"high","action":"block"},
 {"id":"traversal","proto":"http","pattern":"/../../etc/passwd","action":"block"},
 {"id":"jndi","proto":"http","match":"contains","pattern":"${jndi:"},
 {"id":"admin","proto":"http","match":"prefix","pattern":"/admin/setup","ports":[8081]},
 {"id":"badhost","proto":"http","field":"host","match":"exact","pattern":"drop.example"}
]`

func TestSignatureTLSSNI(t *testing.T) {
	r := sigRig(t, "prevent", demoRules)
	r.e.Observe(true, tcpData(devA, "198.51.100.20", 40000, 443, clientHello("Cdn.Bad.Example")))
	r.e.Observe(true, tcpData(devA, "198.51.100.21", 40000, 443, clientHello("notbad.example"))) // not a subdomain
	r.e.Observe(true, tcpData(devA, "198.51.100.22", 40000, 8443, clientHello("bad.example")))   // port not in the rule
	r.run(2)
	evs := r.events()
	if len(evs) != 1 || evs[0].Kind != Signature || evs[0].Rule != "c2-sni" || evs[0].Action != "blocked" || evs[0].Offender != "198.51.100.20" || evs[0].Peer != devA || evs[0].Severity != "high" {
		t.Fatalf("%+v", evs)
	}
	if len(r.b.blocks) != 1 || r.b.blocks[0] != "198.51.100.20" {
		t.Fatal(r.b.blocks)
	}
}

func TestSignatureDefaultsToAlertAndDetectDoesNotBlock(t *testing.T) {
	r := sigRig(t, "detect", demoRules)
	r.e.Observe(true, tcpData(devA, "198.51.100.20", 40000, 443, clientHello("bad.example")))
	r.e.Observe(true, tcpData(devA, "198.51.100.30", 40000, 80, httpReq("/x/${JNDI:ldap://a}", "ok.example")))
	r.run(2)
	got := map[string]string{}
	for _, e := range r.events() {
		got[e.Rule] = e.Action
	}
	if got["c2-sni"] != "would_block" || got["jndi"] != "alert" || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	if len(r.b.blocks) != 0 {
		t.Fatal("blocked in detect mode")
	}
}

func TestSignatureHTTP(t *testing.T) {
	r := sigRig(t, "prevent", demoRules)
	r.e.Observe(true, tcpData(devA, "198.51.100.40", 40000, 80, httpReq("/a/../../ETC/passwd", "x.example")))
	r.e.Observe(true, tcpData(devA, "198.51.100.41", 40000, 8080, httpReq("/admin/setup", "x.example"))) // admin rule only on 8081
	r.e.Observe(true, tcpData(devA, "198.51.100.42", 40000, 8081, httpReq("/Admin/Setup?x=1", "x.example")))
	r.e.Observe(true, tcpData(devA, "198.51.100.43", 40000, 80, httpReq("/index", "Drop.Example:80")))
	r.e.Observe(true, tcpData(devA, "198.51.100.44", 40000, 80, httpReq("/index", "sub.drop.example"))) // exact, not suffix
	r.e.Observe(true, tcpData(devA, "198.51.100.45", 40000, 80, []byte("POST /upload HTTP/1.1\r\nHost: a.example\r\n\r\n")))
	r.e.Observe(true, tcpData(devA, "198.51.100.46", 40000, 80, []byte("\x00\x01binary /../../etc/passwd")))
	r.run(2)
	got := map[string]string{}
	for _, e := range r.events() {
		got[e.Rule] = e.Offender + ":" + e.Action
	}
	want := map[string]string{"traversal": "198.51.100.40:blocked", "admin": "198.51.100.42:alert", "badhost": "198.51.100.43:alert"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSignatureInboundExploitBlocksTheAttacker(t *testing.T) {
	r := sigRig(t, "prevent", demoRules)
	r.e.Observe(false, tcpData("203.0.113.9", devA, 50000, 80, httpReq("/../../etc/passwd", "x")))
	r.run(2)
	evs := r.events()
	if len(evs) != 1 || evs[0].Offender != "203.0.113.9" || evs[0].Action != "blocked" || !strings.Contains(evs[0].Detail, "received traffic from") {
		t.Fatalf("%+v", evs)
	}
}

func TestSignatureNeverBlocksPrivateOrListedAddresses(t *testing.T) {
	r := newRig(t, `{"mode":"prevent","never_block":["198.51.100.20"],"signatures":{"enabled":true,"rules":`+demoRules+`}}`)
	r.e.Observe(true, tcpData(devA, "198.51.100.20", 40000, 443, clientHello("bad.example")))
	r.e.Observe(true, tcpData(devA, "192.168.1.5", 40000, 443, clientHello("bad.example")))
	r.run(2)
	if len(r.b.blocks) != 0 {
		t.Fatalf("blocked %v", r.b.blocks)
	}
	if len(r.events()) != 2 {
		t.Fatalf("%+v", r.events())
	}
	for _, e := range r.events() {
		if e.Action != "would_block" || e.Error == "" {
			t.Fatalf("%+v", e)
		}
	}
}

func TestSignatureDNS(t *testing.T) {
	r := sigRig(t, "prevent", demoRules)
	r.e.ObserveDNS(DNSQuery{Client: mustAddr(devA), Name: "Sub.Evil-C2.Example."})
	r.e.ObserveDNS(DNSQuery{Client: mustAddr(devA), Name: "evil-c2.example.org"})
	r.e.ObserveDNS(DNSQuery{Client: mustAddr("10.77.0.1"), Name: "evil-c2.example"}) // the server itself is not a device
	r.run(2)
	evs := r.events()
	if len(evs) != 1 || evs[0].Rule != "c2-dns" || evs[0].Offender != devA || evs[0].Action != "alert" || evs[0].Peer != "sub.evil-c2.example" {
		t.Fatalf("%+v", evs)
	}
	if len(r.b.blocks) != 0 {
		t.Fatal("a dns rule must never block")
	}
}

func TestSignatureRulesFileLoadAndReload(t *testing.T) {
	p := writeFile(t, "rules.json", `{"version":1,"rules":[{"id":"a","proto":"tls","pattern":"one.example"}]}`)
	r := newRig(t, `{"mode":"detect","signatures":{"enabled":true,"rules_file":`+jsonString(p)+`}}`)
	if r.e.Status().Rules != 1 {
		t.Fatal("rules not loaded")
	}
	time.Sleep(20 * time.Millisecond)
	os.WriteFile(p, []byte(`{"version":1,"rules":[{"id":"a","proto":"tls","pattern":"one.example"},{"id":"b","proto":"tls","pattern":"two.example"}]}`), 0o600)
	r.e.reloadRulesIfChanged()
	if r.e.Status().Rules != 2 {
		t.Fatal("rules not reloaded")
	}
	time.Sleep(20 * time.Millisecond)
	os.WriteFile(p, []byte(`{"version":1,"rules":[{"id":"a","proto":"tls","pattern":"x"}]}`), 0o600)
	r.e.reloadRulesIfChanged()
	if st := r.e.Status(); st.Rules != 2 || st.RulesError == "" {
		t.Fatalf("an invalid file must leave the old rules in force: %+v", st)
	}
	// A file that does not validate refuses the configuration outright.
	if _, err := Parse(json.RawMessage(`{"signatures":{"enabled":true,"rules_file":` + jsonString(p) + `}}`)); err == nil {
		t.Fatal("bad rules file accepted")
	}
	if _, err := Parse(json.RawMessage(`{"signatures":{"enabled":true,"rules_file":` + jsonString(p+".missing") + `}}`)); err == nil {
		t.Fatal("missing rules file accepted")
	}
}

func TestSignatureDisabledRuleAndOffSwitch(t *testing.T) {
	r := sigRig(t, "detect", `[{"id":"c2-sni","enabled":false,"proto":"tls","pattern":"bad.example"},{"id":"other","proto":"tls","pattern":"other.example"}]`)
	r.e.Observe(true, tcpData(devA, "198.51.100.20", 40000, 443, clientHello("bad.example")))
	r.run(2)
	if len(r.events()) != 0 || r.e.Status().Rules != 1 {
		t.Fatalf("%+v", r.events())
	}
	// The detector can also be switched off.
	r2 := newRig(t, `{"mode":"detect","detectors":{"signature":{"enabled":false}},"signatures":{"enabled":true,"rules":`+demoRules+`}}`)
	r2.e.Observe(true, tcpData(devA, "198.51.100.20", 40000, 443, clientHello("bad.example")))
	r2.run(2)
	if len(r2.events()) != 0 {
		t.Fatalf("%+v", r2.events())
	}
}

// ---- hot path

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestPacketPathDoesNotAllocate(t *testing.T) {
	r := feedRig(t, "detect", "alert", "203.0.113.0/24\n198.51.100.0/24\n", `"signatures":{"enabled":true,"rules":`+demoRules+`},`)
	pkts := map[string][]byte{
		"plain syn":       syn(devA, "192.0.2.1", 443),
		"feed hit (supp)": syn(devA, "203.0.113.5", 80),
		"tls no match":    tcpData(devA, "192.0.2.1", 40000, 443, clientHello("good.example")),
		"tls match":       tcpData(devA, "192.0.2.2", 40000, 443, clientHello("x.bad.example")),
		"http no match":   tcpData(devA, "192.0.2.1", 40000, 80, httpReq("/index.html", "good.example")),
		"http match":      tcpData(devA, "192.0.2.3", 40000, 80, httpReq("/a/../../etc/passwd", "good.example")),
		"inbound reply":   packet("192.0.2.1", devA, 6, 443, 40000, 0x10, 60),
		"large payload":   tcpData(devA, "192.0.2.1", 40000, 80, append(httpReq("/x", "good.example"), make([]byte, 1200)...)),
	}
	for name, p := range pkts {
		r.e.Observe(true, p) // prime: the first match is queued (and allocates the table slot)
		if n := testing.AllocsPerRun(200, func() { r.e.Observe(true, p) }); n != 0 {
			t.Errorf("%s: %v allocations per packet", name, n)
		}
	}
}

func benchEngine(b *testing.B, feedEntries int, rules string) *Engine {
	b.Helper()
	e := New(nil)
	cfg := Config{Mode: ModeDetect}
	var x *feedIndex
	if feedEntries > 0 {
		cfg.ThreatFeed = FeedConfig{Enabled: true, RefreshHours: 12, MaxEntries: maxFeedLimit, Sources: []FeedSource{{ID: "bench", File: "/x"}}}
		var all []uint64
		for i := 0; i < feedEntries; i++ {
			ip := uint32(i)*2654435761 | 0x01000000
			if i%10 == 0 {
				all = append(all, uint64(ip&^0xff)<<8|24)
			} else {
				all = append(all, uint64(ip)<<8|32)
			}
		}
		x = &feedIndex{ids: []string{"bench"}}
		x.all = buildFeedSet(all)
		x.per = []*feedSet{x.all}
	}
	if rules != "" {
		rs, err := ParseRules(strings.NewReader(`{"version":1,"rules":` + rules + `}`))
		if err != nil {
			b.Fatal(err)
		}
		cfg.Signatures = SignatureConfig{Enabled: true, Rules: rs}
	}
	e.Apply(cfg)
	e.mu.Lock()
	e.feed = x
	e.mu.Unlock()
	return e
}

func BenchmarkObserve(b *testing.B) {
	web := tcpData(devA, "192.0.2.1", 40000, 80, httpReq("/index.html?q=search&lang=en", "www.example.com"))
	tls := tcpData(devA, "192.0.2.1", 40000, 443, clientHello("www.example.com"))
	data := tcpData(devA, "192.0.2.1", 40000, 443, make([]byte, 1300))
	for _, bc := range []struct {
		name    string
		feed    int
		rules   string
		pkt     []byte
		fromDev bool
	}{
		{"baseline/data", 0, "", data, true},
		{"feed100k/miss", 100_000, "", data, true},
		{"feed1M/miss", 1_000_000, "", data, true},
		{"signatures/data-no-payload-match", 0, demoRules, data, true},
		{"signatures/http-request", 0, demoRules, web, true},
		{"signatures/tls-hello", 0, demoRules, tls, true},
		{"both(100k+rules)/http-request", 100_000, demoRules, web, true},
	} {
		b.Run(bc.name, func(b *testing.B) {
			e := benchEngine(b, bc.feed, bc.rules)
			b.ReportAllocs()
			b.SetBytes(int64(len(bc.pkt)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				e.Observe(bc.fromDev, bc.pkt)
			}
		})
	}
}

func BenchmarkFeedSetHas(b *testing.B) {
	var all []uint64
	for i := 0; i < 100_000; i++ {
		ip := uint32(i)*2654435761 | 0x01000000
		all = append(all, uint64(ip&^0xff)<<8|24)
	}
	s := buildFeedSet(all)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.has(uint32(i) * 40503)
	}
}

func TestConcurrentUseDoesNotDeadlock(t *testing.T) {
	r := feedRig(t, "prevent", "alert", "203.0.113.0/24\n", `"signatures":{"enabled":true,"rules":`+demoRules+`},`)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	cfg := r.e.Config()
	done := make(chan struct{})
	run := func(f func()) {
		go func() {
			for ctx.Err() == nil {
				f()
			}
			done <- struct{}{}
		}()
	}
	p := tcpData(devA, "203.0.113.5", 40000, 443, clientHello("bad.example"))
	run(func() { r.e.Observe(true, p) })
	run(func() { r.e.Tick() })
	run(func() { r.e.Status() })
	run(func() { r.e.Apply(cfg) })
	run(func() { r.e.RefreshFeeds(context.Background(), true) })
	run(func() { r.e.reloadRulesIfChanged() })
	for i := 0; i < 6; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("deadlock")
		}
	}
}
