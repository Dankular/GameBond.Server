package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"
)

// Backoff after a failed check or update: 30 seconds, doubling, up to one hour.
const (
	backoffBase = 30 * time.Second
	backoffMax  = time.Hour
)

// Backoff is the wait after n consecutive failures (n >= 1).
func Backoff(n int) time.Duration {
	d := backoffBase
	for i := 1; i < n && d < backoffMax; i++ {
		d *= 2
	}
	if d > backoffMax {
		d = backoffMax
	}
	return d
}

// Status is what the portal shows. It never contains the token.
type Status struct {
	Enabled     bool      `json:"enabled"`
	Provider    string    `json:"provider"`
	TokenSet    bool      `json:"token_set"`
	PublicIP    string    `json:"public_ip"`    // the last address seen
	PublishedIP string    `json:"published_ip"` // the last address the provider accepted
	LastCheck   time.Time `json:"last_check"`
	LastUpdate  time.Time `json:"last_update"`
	LastError   string    `json:"last_error"`
	Failures    int       `json:"failures"`
	NextCheck   time.Time `json:"next_check"`
	Updates     int       `json:"updates"` // provider calls that changed something
}

// Updater is the dynamic DNS client.
type Updater struct {
	Secret SecretStore
	HTTP   *http.Client
	// CloudflareBase is the API root; tests point it at a local server.
	CloudflareBase string
	// AllowInsecure permits http:// URLs. Only tests set it; configuration validation always requires https.
	AllowInsecure bool
	Now           func() time.Time
	Logf          func(format string, args ...any)

	mu        sync.Mutex
	cfg       Config
	published string // the address the provider last accepted for the current configuration
	st        Status
	wake      chan struct{}
}

// New returns an updater that is idle until Apply enables it.
func New(secret SecretStore) *Updater {
	return &Updater{Secret: secret, CloudflareBase: "https://api.cloudflare.com/client/v4", Now: time.Now, wake: make(chan struct{}, 1)}
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Updater) logf(format string, args ...any) {
	if u.Logf != nil {
		u.Logf(format, args...)
	}
}

// Apply installs a configuration. A changed configuration publishes again even if the address is the same.
func (u *Updater) Apply(c Config) {
	c = c.Normalised()
	u.mu.Lock()
	if !reflect.DeepEqual(c, u.cfg) {
		u.published = ""
		u.st.Failures = 0
		u.st.LastError = ""
	}
	u.cfg = c
	u.st.Enabled, u.st.Provider = c.Enabled, c.Provider
	if !c.Enabled {
		u.st.NextCheck = time.Time{}
	}
	u.mu.Unlock()
	u.Wake()
}

// Wake makes the run loop check now (a new configuration or token).
func (u *Updater) Wake() {
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

// ForgetPublished makes the next check publish even if the address has not changed.
func (u *Updater) ForgetPublished() {
	u.mu.Lock()
	u.published = ""
	u.mu.Unlock()
}

// Status returns the current state.
func (u *Updater) Status() Status {
	u.mu.Lock()
	st := u.st
	u.mu.Unlock()
	if u.Secret != nil {
		t, _ := u.Secret.Get()
		st.TokenSet = t != ""
	}
	return st
}

// Run checks on a schedule until ctx ends.
func (u *Updater) Run(ctx context.Context) {
	for {
		u.mu.Lock()
		enabled := u.cfg.Enabled
		u.mu.Unlock()
		wait := time.Hour
		if enabled {
			wait = u.Check(ctx)
			wait += time.Duration(rand.Int63n(int64(wait/10) + 1)) // spread the load on the provider
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-u.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// Check does one round: learn the public address and, only if it differs from what the provider already has, update
// it. It returns how long to wait before the next round.
func (u *Updater) Check(ctx context.Context) time.Duration {
	u.mu.Lock()
	cfg := u.cfg
	published := u.published
	u.mu.Unlock()
	interval := time.Duration(cfg.IntervalSeconds) * time.Second
	if !cfg.Enabled {
		return interval
	}
	token, _ := u.secret()
	fail := func(err error) time.Duration {
		msg := scrub(err.Error(), token)
		u.mu.Lock()
		u.st.Failures++
		u.st.LastError = msg
		wait := Backoff(u.st.Failures)
		u.st.NextCheck = u.now().Add(wait)
		n := u.st.Failures
		u.mu.Unlock()
		u.logf("ddns: %s (failure %d, next try in %s)", msg, n, wait)
		return wait
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	u.mu.Lock()
	u.st.LastCheck = u.now()
	u.mu.Unlock()
	ip, err := u.publicIP(ctx, cfg)
	if err != nil {
		return fail(err)
	}
	u.mu.Lock()
	u.st.PublicIP = ip
	u.mu.Unlock()
	if ip == published {
		u.mu.Lock()
		u.st.Failures, u.st.LastError = 0, ""
		u.st.NextCheck = u.now().Add(interval)
		u.mu.Unlock()
		return interval
	}
	if token == "" {
		return fail(errors.New("no token is set"))
	}
	changed, err := u.publish(ctx, cfg, token, ip)
	if err != nil {
		return fail(err)
	}
	u.mu.Lock()
	// A configuration change while we were talking to the provider means this result is stale.
	if reflect.DeepEqual(u.cfg, cfg) {
		u.published = ip
	}
	u.st.PublishedIP, u.st.Failures, u.st.LastError = ip, 0, ""
	if changed {
		u.st.LastUpdate = u.now()
		u.st.Updates++
	}
	u.st.NextCheck = u.now().Add(interval)
	u.mu.Unlock()
	if changed {
		u.logf("ddns: %s now points at %s", cfg.Provider, ip)
	}
	return interval
}

func (u *Updater) secret() (string, error) {
	if u.Secret == nil {
		return "", nil
	}
	return u.Secret.Get()
}

// scrub removes the token from text that may be stored or logged.
func scrub(s, token string) string {
	if token != "" {
		s = strings.ReplaceAll(s, token, "[token]")
		s = strings.ReplaceAll(s, url.QueryEscape(token), "[token]")
		s = strings.ReplaceAll(s, url.PathEscape(token), "[token]")
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func (u *Updater) client() *http.Client {
	c := u.HTTP
	if c == nil {
		c = &http.Client{Timeout: 20 * time.Second}
	}
	copied := *c
	copied.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" && !u.AllowInsecure {
			return errors.New("refusing to follow a redirect to a URL that is not https")
		}
		return nil
	}
	return &copied
}

// do sends a request. The URL is removed from transport errors, because for the generic provider it may hold the token.
func (u *Updater) do(req *http.Request) (int, []byte, error) {
	if req.URL.Scheme != "https" && !(u.AllowInsecure && req.URL.Scheme == "http") {
		return 0, nil, errors.New("only https URLs are used")
	}
	resp, err := u.client().Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, fmt.Errorf("%s request failed: %w", req.Method, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, body, nil
}

// publicIP asks the IP service and accepts only a public IPv4 address.
func (u *Updater) publicIP(ctx context.Context, cfg Config) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.IPSourceURL, nil)
	if err != nil {
		return "", errors.New("ip_source_url is not usable")
	}
	req.Header.Set("User-Agent", "gamebond-ddns")
	code, body, err := u.do(req)
	if err != nil {
		return "", fmt.Errorf("finding the public address: %w", err)
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("the address service answered %d", code)
	}
	if len(body) > 64 {
		return "", errors.New("the address service answered with something that is not an address")
	}
	a, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || !a.Is4() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
		return "", errors.New("the address service did not answer with a public IPv4 address")
	}
	return a.String(), nil
}

// publish tells the provider about ip. changed is false when the provider already had it.
func (u *Updater) publish(ctx context.Context, cfg Config, token, ip string) (changed bool, err error) {
	switch cfg.Provider {
	case "cloudflare":
		return u.publishCloudflare(ctx, cfg.Cloudflare, token, ip)
	default:
		return true, u.publishGeneric(ctx, cfg.Generic, token, ip)
	}
}

func (u *Updater) publishGeneric(ctx context.Context, g GenericConfig, token, ip string) error {
	target := strings.ReplaceAll(g.URL, "{ip}", url.QueryEscape(ip))
	if g.TokenMode == "url" {
		target = strings.ReplaceAll(target, "{token}", url.QueryEscape(token))
	}
	req, err := http.NewRequestWithContext(ctx, g.Method, target, nil)
	if err != nil {
		return errors.New("generic.url is not usable")
	}
	req.Header.Set("User-Agent", "gamebond-ddns")
	switch g.TokenMode {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+token)
	case "basic":
		req.SetBasicAuth(g.Username, token)
	}
	code, body, err := u.do(req)
	if err != nil {
		return err
	}
	if code < 200 || code > 299 {
		return fmt.Errorf("the update service answered %d", code)
	}
	if g.SuccessContains != "" && !bytes.Contains(body, []byte(g.SuccessContains)) {
		return errors.New("the update service did not confirm the update")
	}
	return nil
}

type cfRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

type cfEnvelope struct {
	Success bool                       `json:"success"`
	Errors  []struct{ Message string } `json:"errors"`
	Result  json.RawMessage            `json:"result"`
}

func (u *Updater) cf(ctx context.Context, token, method, path string, body any) (cfEnvelope, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(u.CloudflareBase, "/")+path, rd)
	if err != nil {
		return cfEnvelope{}, errors.New("the Cloudflare request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "gamebond-ddns")
	code, raw, err := u.do(req)
	if err != nil {
		return cfEnvelope{}, err
	}
	var env cfEnvelope
	_ = json.Unmarshal(raw, &env)
	if code < 200 || code > 299 || !env.Success {
		msg := ""
		if len(env.Errors) > 0 {
			msg = ": " + env.Errors[0].Message
		}
		return env, fmt.Errorf("Cloudflare answered %d%s", code, msg)
	}
	return env, nil
}

func (u *Updater) publishCloudflare(ctx context.Context, c CloudflareConfig, token, ip string) (bool, error) {
	base := "/zones/" + c.ZoneID + "/dns_records"
	env, err := u.cf(ctx, token, http.MethodGet, base+"?type=A&name="+url.QueryEscape(c.RecordName), nil)
	if err != nil {
		return false, err
	}
	var records []cfRecord
	if err := json.Unmarshal(env.Result, &records); err != nil {
		return false, errors.New("Cloudflare answered with something unexpected")
	}
	desired := cfRecord{Type: "A", Name: c.RecordName, Content: ip, TTL: c.TTL, Proxied: c.Proxied}
	switch len(records) {
	case 0:
		_, err = u.cf(ctx, token, http.MethodPost, base, desired)
		return err == nil, err
	case 1:
		r := records[0]
		if r.Content == ip && r.Proxied == c.Proxied && (r.TTL == c.TTL || c.Proxied) {
			return false, nil // already right: nothing to write
		}
		_, err = u.cf(ctx, token, http.MethodPut, base+"/"+url.PathEscape(r.ID), desired)
		return err == nil, err
	default:
		return false, fmt.Errorf("Cloudflare has %d A records named %s; leave exactly one", len(records), c.RecordName)
	}
}
