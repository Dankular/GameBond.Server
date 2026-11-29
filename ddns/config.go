// Package ddns keeps a dynamic DNS name pointed at the server's public IPv4 address. It asks an HTTPS "what is my
// IP" service for the address, and only when the address differs from the last one it published does it call the
// provider: a generic HTTP update URL (with a token), or the Cloudflare DNS API. Failures back off exponentially.
//
// The provider token is a secret. It is never part of the settings (so it is not returned by the portal, written to
// the configuration file or shown in a form); it lives in a 0600 file next to the other private state and is set
// with a separate portal action. It is never logged: every error text is scrubbed of it before it is stored.
package ddns

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Defaults and limits.
const (
	DefaultInterval = 300 // seconds between checks
	MinInterval     = 60
	MaxInterval     = 86400
	DefaultIPSource = "https://api.ipify.org"
	maxTokenLength  = 512
)

// Config is the "ddns" part of the security settings.
type Config struct {
	Enabled bool `json:"enabled"`
	// Provider is "generic" or "cloudflare".
	Provider string `json:"provider"`
	// IntervalSeconds is how often the public address is checked (default 300, 60 to 86400).
	IntervalSeconds int `json:"interval_seconds"`
	// IPSourceURL is an HTTPS URL that answers with the caller's public IPv4 address as plain text.
	IPSourceURL string           `json:"ip_source_url"`
	Generic     GenericConfig    `json:"generic"`
	Cloudflare  CloudflareConfig `json:"cloudflare"`
}

// GenericConfig is a plain HTTP update URL, as offered by most dynamic DNS services.
type GenericConfig struct {
	// URL is the HTTPS update URL. {ip} is replaced by the address; {token} by the secret when TokenMode is "url".
	// Without {ip} the service is expected to use the address the request came from.
	URL    string `json:"url"`
	Method string `json:"method"` // GET (default), POST or PUT
	// TokenMode is how the secret is sent: "bearer" (Authorization header, default), "basic" (with Username),
	// "url" (the {token} placeholder), or "none".
	TokenMode string `json:"token_mode"`
	Username  string `json:"username,omitempty"`
	// SuccessContains, when set, must appear in the response body (for services that answer 200 with "badauth").
	SuccessContains string `json:"success_contains,omitempty"`
}

// CloudflareConfig names the A record to keep current. The secret is a Cloudflare API token with
// "Zone.DNS: Edit" on that one zone.
type CloudflareConfig struct {
	ZoneID     string `json:"zone_id"`
	RecordName string `json:"record_name"` // the full host name, e.g. home.example.com
	TTL        int    `json:"ttl"`         // seconds, 60 to 86400, or 1 / 0 for automatic
	Proxied    bool   `json:"proxied"`
}

var (
	zoneIDPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hostnamePattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	usernamePattern = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,64}$`)
)

// Parse decodes and validates the section. Unknown fields are refused.
func Parse(raw json.RawMessage) (Config, error) {
	var c Config
	if t := bytes.TrimSpace(raw); len(t) == 0 || string(t) == "null" {
		return c.Normalised(), nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("ddns: %w", err)
	}
	c = c.Normalised()
	return c, c.Validate()
}

// Normalised fills in defaults.
func (c Config) Normalised() Config {
	if c.Provider == "" {
		c.Provider = "generic"
	}
	if c.IntervalSeconds == 0 {
		c.IntervalSeconds = DefaultInterval
	}
	if c.IPSourceURL == "" {
		c.IPSourceURL = DefaultIPSource
	}
	if c.Generic.Method == "" {
		c.Generic.Method = "GET"
	}
	if c.Generic.TokenMode == "" {
		c.Generic.TokenMode = "bearer"
	}
	if c.Cloudflare.TTL == 0 {
		c.Cloudflare.TTL = 1
	}
	return c
}

func httpsURL(field, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("ddns: %s must be an https:// URL", field)
	}
	if u.User != nil {
		return nil, fmt.Errorf("ddns: %s must not contain a user name or password; use the secret instead", field)
	}
	return u, nil
}

// Validate checks every field. A disabled section is still checked for syntax but not for completeness.
func (c Config) Validate() error {
	if c.Provider != "generic" && c.Provider != "cloudflare" {
		return errors.New("ddns: provider must be generic or cloudflare")
	}
	if c.IntervalSeconds < MinInterval || c.IntervalSeconds > MaxInterval {
		return fmt.Errorf("ddns: interval_seconds must be %d to %d", MinInterval, MaxInterval)
	}
	if _, err := httpsURL("ip_source_url", c.IPSourceURL); err != nil {
		return err
	}
	switch c.Generic.Method {
	case "GET", "POST", "PUT":
	default:
		return errors.New("ddns: generic.method must be GET, POST or PUT")
	}
	switch c.Generic.TokenMode {
	case "bearer", "basic", "url", "none":
	default:
		return errors.New("ddns: generic.token_mode must be bearer, basic, url or none")
	}
	if c.Generic.Username != "" && !usernamePattern.MatchString(c.Generic.Username) {
		return errors.New("ddns: generic.username has characters that are not allowed")
	}
	if len(c.Generic.SuccessContains) > 64 {
		return errors.New("ddns: generic.success_contains is at most 64 characters")
	}
	if c.Cloudflare.TTL != 1 && (c.Cloudflare.TTL < 60 || c.Cloudflare.TTL > 86400) {
		return errors.New("ddns: cloudflare.ttl must be 1 (automatic) or 60 to 86400")
	}
	if !c.Enabled {
		return nil
	}
	switch c.Provider {
	case "generic":
		if _, err := httpsURL("generic.url", c.Generic.URL); err != nil {
			return err
		}
		if c.Generic.TokenMode == "url" != strings.Contains(c.Generic.URL, "{token}") {
			return errors.New("ddns: generic.url contains {token} exactly when token_mode is \"url\"")
		}
		if c.Generic.TokenMode == "basic" && c.Generic.Username == "" {
			return errors.New("ddns: token_mode basic needs generic.username")
		}
	case "cloudflare":
		if !zoneIDPattern.MatchString(c.Cloudflare.ZoneID) {
			return errors.New("ddns: cloudflare.zone_id must be the 32-character zone id")
		}
		if len(c.Cloudflare.RecordName) > 253 || !hostnamePattern.MatchString(c.Cloudflare.RecordName) {
			return errors.New("ddns: cloudflare.record_name must be a lowercase host name such as home.example.com")
		}
	}
	return nil
}

// ValidToken reports whether a secret is acceptable: printable ASCII without spaces, so it cannot break a header or URL.
func ValidToken(t string) error {
	if t == "" || len(t) > maxTokenLength {
		return fmt.Errorf("the token must be 1 to %d characters", maxTokenLength)
	}
	for _, r := range t {
		if r <= ' ' || r > '~' {
			return errors.New("the token may only contain printable characters without spaces")
		}
	}
	return nil
}
