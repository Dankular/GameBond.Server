package dnsfilter

import (
	"net/http"
	"net/netip"
)

// SafeHTTPClient returns the HTTP client the filter uses for list downloads: https only for redirects, and it only
// connects to public addresses (checked after name resolution). Other packages that fetch admin-supplied URLs, such as
// the IDS threat feeds, reuse it so the same protection applies.
func SafeHTTPClient() *http.Client { return safeClient() }

// ValidateListURL refuses a list URL that is not https://host/path or that points at a private or local address.
func ValidateListURL(raw string) error { return allowedListURL(raw) }

// PublicAddr reports whether a is a public, routable address (not private, loopback, link-local, multicast, CGNAT).
func PublicAddr(a netip.Addr) bool { return publicAddr(a) }
