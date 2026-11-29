package ddns

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const secretToken = "s3cr3t-T0KEN_value"

type fakeIP struct {
	mu   sync.Mutex
	ip   string
	code int
	hits int
}

func (f *fakeIP) set(ip string) { f.mu.Lock(); f.ip = ip; f.mu.Unlock() }
func (f *fakeIP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits++
	if f.code != 0 {
		w.WriteHeader(f.code)
		return
	}
	w.Write([]byte(f.ip + "\n"))
}

func newUpdater(t *testing.T, cfg Config) (*Updater, *MemorySecret, *[]string) {
	t.Helper()
	sec := &MemorySecret{Token: secretToken}
	u := New(sec)
	u.AllowInsecure = true
	var logs []string
	var mu sync.Mutex
	u.Logf = func(f string, a ...any) {
		mu.Lock()
		logs = append(logs, strings.TrimSpace(fmt.Sprintf(f, a...)))
		mu.Unlock()
	}
	u.Apply(cfg)
	return u, sec, &logs
}

func TestParseValidation(t *testing.T) {
	bad := func(text, want string) {
		t.Helper()
		if _, err := Parse(json.RawMessage(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q for %s, got %v", want, text, err)
		}
	}
	if c, err := Parse(nil); err != nil || c.Enabled || c.IntervalSeconds != 300 {
		t.Fatalf("%+v %v", c, err)
	}
	good := `{"enabled":true,"provider":"generic","generic":{"url":"https://dyn.example.com/update?host=h&ip={ip}"}}`
	if _, err := Parse(json.RawMessage(good)); err != nil {
		t.Fatal(err)
	}
	bad(`{"typo":1}`, "unknown field")
	bad(`{"provider":"route53"}`, "provider")
	bad(`{"interval_seconds":5}`, "interval_seconds")
	bad(`{"ip_source_url":"http://x.example.com"}`, "https")
	bad(`{"ip_source_url":"https://u:p@x.example.com"}`, "user name")
	bad(`{"enabled":true,"generic":{"url":"http://dyn.example.com/{ip}"}}`, "https")
	bad(`{"enabled":true,"generic":{"url":""}}`, "https")
	bad(`{"enabled":true,"generic":{"url":"https://dyn.example.com/u?t={token}"}}`, "{token}")
	bad(`{"enabled":true,"generic":{"url":"https://dyn.example.com/u","token_mode":"url"}}`, "{token}")
	bad(`{"enabled":true,"generic":{"url":"https://dyn.example.com/u","token_mode":"basic"}}`, "username")
	bad(`{"enabled":true,"generic":{"url":"https://dyn.example.com/u","token_mode":"cookie"}}`, "token_mode")
	bad(`{"enabled":true,"generic":{"url":"https://dyn.example.com/u","method":"DELETE"}}`, "method")
	bad(`{"enabled":true,"provider":"cloudflare","cloudflare":{"zone_id":"nope","record_name":"home.example.com"}}`, "zone_id")
	bad(`{"enabled":true,"provider":"cloudflare","cloudflare":{"zone_id":"`+strings.Repeat("a", 32)+`","record_name":"not a host"}}`, "record_name")
	bad(`{"provider":"cloudflare","cloudflare":{"ttl":5}}`, "ttl")
	if _, err := Parse(json.RawMessage(`{"enabled":true,"provider":"cloudflare","cloudflare":{"zone_id":"` + strings.Repeat("a", 32) + `","record_name":"home.example.com"}}`)); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{"", "has space", "new\nline", "ünicode", strings.Repeat("a", 513)} {
		if ValidToken(tok) == nil {
			t.Errorf("token %q must be refused", tok)
		}
	}
}

func TestGenericUpdatesOnlyWhenTheAddressChanges(t *testing.T) {
	ip := &fakeIP{ip: "203.0.113.10"}
	ipSrv := httptest.NewServer(ip)
	defer ipSrv.Close()
	var mu sync.Mutex
	var calls []string
	var auth []string
	prov := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.URL.RequestURI())
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Write([]byte("good"))
	}))
	defer prov.Close()
	u, _, logs := newUpdater(t, Config{Enabled: true, IPSourceURL: ipSrv.URL, Generic: GenericConfig{URL: prov.URL + "/update?host=h&ip={ip}", SuccessContains: "good"}})
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		u.Check(ctx)
	}
	mu.Lock()
	if len(calls) != 1 || calls[0] != "/update?host=h&ip=203.0.113.10" || auth[0] != "Bearer "+secretToken {
		t.Fatalf("the provider must be called exactly once for an unchanged address: %v %v", calls, auth)
	}
	mu.Unlock()
	if st := u.Status(); st.PublishedIP != "203.0.113.10" || st.Updates != 1 || !st.TokenSet || st.LastError != "" {
		t.Fatalf("%+v", st)
	}
	ip.set("203.0.113.11")
	u.Check(ctx)
	mu.Lock()
	if len(calls) != 2 || !strings.HasSuffix(calls[1], "ip=203.0.113.11") {
		t.Fatalf("a changed address must be published: %v", calls)
	}
	mu.Unlock()
	// A changed configuration publishes again even with the same address.
	cfg := u.cfg
	cfg.Generic.URL = prov.URL + "/other?ip={ip}"
	u.Apply(cfg)
	u.Check(ctx)
	mu.Lock()
	if len(calls) != 3 {
		t.Fatalf("a new configuration must publish: %v", calls)
	}
	mu.Unlock()
	assertNoSecret(t, u, *logs)
}

func TestGenericTokenModesAndSuccessText(t *testing.T) {
	ipSrv := httptest.NewServer(&fakeIP{ip: "198.51.100.77"})
	defer ipSrv.Close()
	var gotURL, gotAuth string
	var gotUser, gotPass string
	reply := "badauth"
	prov := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL, gotAuth = r.URL.RequestURI(), r.Header.Get("Authorization")
		gotUser, gotPass, _ = r.BasicAuth()
		w.Write([]byte(reply))
	}))
	defer prov.Close()

	u, _, logs := newUpdater(t, Config{Enabled: true, IPSourceURL: ipSrv.URL, Generic: GenericConfig{URL: prov.URL + "/u?t={token}&ip={ip}", TokenMode: "url", SuccessContains: "good"}})
	wait := u.Check(context.Background())
	st := u.Status()
	if st.LastError == "" || st.Failures != 1 || wait != 30*time.Second || st.PublishedIP != "" {
		t.Fatalf("an unconfirmed update must fail and back off: %+v wait=%s", st, wait)
	}
	if !strings.Contains(gotURL, "t="+secretToken) {
		t.Fatalf("url mode must put the token in the URL: %s", gotURL)
	}
	reply = "good"
	u.Check(context.Background())
	if u.Status().PublishedIP != "198.51.100.77" || u.Status().Failures != 0 {
		t.Fatalf("%+v", u.Status())
	}
	assertNoSecret(t, u, *logs)

	u, _, _ = newUpdater(t, Config{Enabled: true, IPSourceURL: ipSrv.URL, Generic: GenericConfig{URL: prov.URL + "/u", TokenMode: "basic", Username: "me", Method: "POST"}})
	u.Check(context.Background())
	if gotUser != "me" || gotPass != secretToken || gotAuth == "" {
		t.Fatalf("basic mode: %q %q", gotUser, gotPass)
	}
}

func TestBackoffAndRecovery(t *testing.T) {
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute}
	for i, w := range want {
		if got := Backoff(i + 1); got != w {
			t.Errorf("Backoff(%d)=%s want %s", i+1, got, w)
		}
	}
	if Backoff(50) != time.Hour {
		t.Fatalf("capped at an hour: %s", Backoff(50))
	}
	ip := &fakeIP{ip: "203.0.113.5", code: 500}
	ipSrv := httptest.NewServer(ip)
	defer ipSrv.Close()
	prov := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer prov.Close()
	u, _, _ := newUpdater(t, Config{Enabled: true, IPSourceURL: ipSrv.URL, Generic: GenericConfig{URL: prov.URL + "/u?ip={ip}"}})
	var waits []time.Duration
	for i := 0; i < 3; i++ {
		waits = append(waits, u.Check(context.Background()))
	}
	if waits[0] != 30*time.Second || waits[1] != time.Minute || waits[2] != 2*time.Minute || u.Status().Failures != 3 {
		t.Fatalf("failures must back off exponentially: %v", waits)
	}
	ip.mu.Lock()
	ip.code = 0
	ip.mu.Unlock()
	if w := u.Check(context.Background()); w != 300*time.Second {
		t.Fatalf("after success the normal interval returns: %s", w)
	}
	if st := u.Status(); st.Failures != 0 || st.LastError != "" || st.PublishedIP != "203.0.113.5" {
		t.Fatalf("%+v", st)
	}
}

func TestOnlyPublicIPv4IsAccepted(t *testing.T) {
	for _, bad := range []string{"10.0.0.1", "192.168.1.5", "127.0.0.1", "169.254.1.1", "0.0.0.0", "::1", "2001:db8::1", "not an ip", "<html>", ""} {
		ip := &fakeIP{ip: bad}
		ipSrv := httptest.NewServer(ip)
		var called bool
		prov := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
		u, _, _ := newUpdater(t, Config{Enabled: true, IPSourceURL: ipSrv.URL, Generic: GenericConfig{URL: prov.URL + "/u?ip={ip}"}})
		u.Check(context.Background())
		if called || u.Status().LastError == "" {
			t.Errorf("%q must not be published", bad)
		}
		ipSrv.Close()
		prov.Close()
	}
}

func TestMissingTokenFailsWithoutCallingTheProvider(t *testing.T) {
	ipSrv := httptest.NewServer(&fakeIP{ip: "203.0.113.5"})
	defer ipSrv.Close()
	called := false
	prov := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer prov.Close()
	u, sec, _ := newUpdater(t, Config{Enabled: true, IPSourceURL: ipSrv.URL, Generic: GenericConfig{URL: prov.URL + "/u"}})
	sec.Clear()
	u.Check(context.Background())
	if called || !strings.Contains(u.Status().LastError, "no token") || u.Status().TokenSet {
		t.Fatalf("%+v", u.Status())
	}
}

func TestTransportErrorsDoNotLeakTheTokenInTheURL(t *testing.T) {
	ipSrv := httptest.NewServer(&fakeIP{ip: "203.0.113.5"})
	defer ipSrv.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close() // connection refused; the Go error text would include the URL
	u, _, logs := newUpdater(t, Config{Enabled: true, IPSourceURL: ipSrv.URL, Generic: GenericConfig{URL: deadURL + "/u?t={token}&ip={ip}", TokenMode: "url"}})
	u.Check(context.Background())
	if u.Status().LastError == "" {
		t.Fatal("expected a failure")
	}
	assertNoSecret(t, u, *logs)
}

func assertNoSecret(t *testing.T, u *Updater, logs []string) {
	t.Helper()
	b, _ := json.Marshal(u.Status())
	all := string(b) + strings.Join(logs, "\n")
	if strings.Contains(all, secretToken) || strings.Contains(all, "s3cr3t") {
		t.Fatalf("the token leaked into the status or the log: %s", all)
	}
}

// fakeCloudflare implements the two calls the updater needs.
type fakeCloudflare struct {
	mu      sync.Mutex
	records []cfRecord
	log     []string
	token   string
	failAll bool
}

const zone = "0123456789abcdef0123456789abcdef"

func (f *fakeCloudflare) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token = r.Header.Get("Authorization")
	f.log = append(f.log, r.Method+" "+r.URL.RequestURI())
	reply := func(code int, ok bool, result any, msg string) {
		w.WriteHeader(code)
		env := map[string]any{"success": ok, "result": result}
		if msg != "" {
			env["errors"] = []map[string]string{{"message": msg}}
		}
		json.NewEncoder(w).Encode(env)
	}
	if f.failAll {
		reply(403, false, nil, "Authentication error for "+secretToken)
		return
	}
	base := "/zones/" + zone + "/dns_records"
	var body cfRecord
	json.NewDecoder(r.Body).Decode(&body)
	switch {
	case r.Method == "GET" && r.URL.Path == base:
		reply(200, true, f.records, "")
	case r.Method == "POST" && r.URL.Path == base:
		body.ID = "rec1"
		f.records = []cfRecord{body}
		reply(200, true, body, "")
	case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, base+"/"):
		body.ID = strings.TrimPrefix(r.URL.Path, base+"/")
		f.records = []cfRecord{body}
		reply(200, true, body, "")
	default:
		reply(404, false, nil, "no route")
	}
}

func cloudflareUpdater(t *testing.T, ip *fakeIP, f *fakeCloudflare) (*Updater, *[]string, func()) {
	ipSrv := httptest.NewServer(ip)
	cf := httptest.NewServer(f)
	u, _, logs := newUpdater(t, Config{Enabled: true, Provider: "cloudflare", IPSourceURL: ipSrv.URL,
		Cloudflare: CloudflareConfig{ZoneID: zone, RecordName: "home.example.com", TTL: 120}})
	u.CloudflareBase = cf.URL
	return u, logs, func() { ipSrv.Close(); cf.Close() }
}

func TestCloudflareCreatesUpdatesAndLeavesAlone(t *testing.T) {
	ip := &fakeIP{ip: "203.0.113.20"}
	f := &fakeCloudflare{}
	u, logs, done := cloudflareUpdater(t, ip, f)
	defer done()
	ctx := context.Background()

	u.Check(ctx) // no record: created
	if len(f.records) != 1 || f.records[0].Content != "203.0.113.20" || f.records[0].Type != "A" || f.records[0].Name != "home.example.com" || f.records[0].TTL != 120 {
		t.Fatalf("%+v", f.records)
	}
	if f.token != "Bearer "+secretToken {
		t.Fatalf("auth header %q", f.token)
	}
	n := len(f.log)
	u.Check(ctx)
	if len(f.log) != n {
		t.Fatalf("an unchanged address must not even query Cloudflare: %v", f.log)
	}
	ip.set("203.0.113.21")
	u.Check(ctx)
	if f.records[0].Content != "203.0.113.21" || !strings.HasPrefix(f.log[len(f.log)-1], "PUT ") {
		t.Fatalf("an existing record must be updated in place: %v %+v", f.log, f.records)
	}
	// After a restart (published forgotten) with the record already right: read, but no write.
	u.ForgetPublished()
	before := len(f.log)
	u.Check(ctx)
	if len(f.log) != before+1 || !strings.HasPrefix(f.log[before], "GET ") {
		t.Fatalf("a record that is already correct must not be written: %v", f.log[before:])
	}
	if st := u.Status(); st.PublishedIP != "203.0.113.21" || st.Updates != 2 {
		t.Fatalf("%+v", st)
	}
	assertNoSecret(t, u, *logs)
}

func TestCloudflareErrorsAreReportedWithoutTheToken(t *testing.T) {
	ip := &fakeIP{ip: "203.0.113.20"}
	f := &fakeCloudflare{failAll: true}
	u, logs, done := cloudflareUpdater(t, ip, f)
	defer done()
	u.Check(context.Background())
	st := u.Status()
	if !strings.Contains(st.LastError, "403") || st.Failures != 1 {
		t.Fatalf("%+v", st)
	}
	assertNoSecret(t, u, *logs)

	f.failAll = false
	f.records = []cfRecord{{ID: "a", Type: "A"}, {ID: "b", Type: "A"}}
	u.Check(context.Background())
	if !strings.Contains(u.Status().LastError, "2 A records") {
		t.Fatalf("ambiguous records must be refused: %s", u.Status().LastError)
	}
}

func TestInsecureURLsAreRefusedByDefault(t *testing.T) {
	ipSrv := httptest.NewServer(&fakeIP{ip: "203.0.113.5"})
	defer ipSrv.Close()
	u := New(&MemorySecret{Token: secretToken})
	u.Apply(Config{Enabled: true, IPSourceURL: ipSrv.URL, Generic: GenericConfig{URL: "http://127.0.0.1:1/u"}})
	u.Check(context.Background())
	if !strings.Contains(u.Status().LastError, "https") {
		t.Fatalf("%+v", u.Status())
	}
}

func TestRunLoopStopsAndWakes(t *testing.T) {
	ip := &fakeIP{ip: "203.0.113.5"}
	ipSrv := httptest.NewServer(ip)
	defer ipSrv.Close()
	var mu sync.Mutex
	n := 0
	prov := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { mu.Lock(); n++; mu.Unlock() }))
	defer prov.Close()
	u, _, _ := newUpdater(t, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { u.Run(ctx); close(done) }()
	u.Apply(Config{Enabled: true, IPSourceURL: ipSrv.URL, Generic: GenericConfig{URL: prov.URL + "/u?ip={ip}"}})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := n
		mu.Unlock()
		if got == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if n != 1 {
		t.Fatalf("the loop must publish once on Apply, got %d", n)
	}
	mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run must stop with its context")
	}
}

func TestFileSecret(t *testing.T) {
	dir := t.TempDir()
	f := FileSecret{Path: filepath.Join(dir, "sub", "token")}
	if v, err := f.Get(); v != "" || err != nil {
		t.Fatalf("%q %v", v, err)
	}
	if err := f.Set("has space"); err == nil {
		t.Fatal("invalid token accepted")
	}
	if err := f.Set(secretToken); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.Get(); v != secretToken {
		t.Fatalf("%q", v)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(f.Path)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("token file mode %v", fi.Mode())
		}
		di, _ := os.Stat(filepath.Dir(f.Path))
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("token directory mode %v", di.Mode())
		}
	}
	if err := f.Clear(); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.Get(); v != "" {
		t.Fatal("cleared token still readable")
	}
	if err := f.Clear(); err != nil {
		t.Fatal("clearing twice is fine")
	}
}
