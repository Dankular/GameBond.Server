package ids

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/Dankular/GameBond.Server/dnsfilter"
)

// Payload signatures: a deliberately small matcher for content that is visible in cleartext. There is no regular
// expression engine (no backtracking, no pathological patterns): a rule is a literal, matched case-insensitively
// against one extracted field of a packet:
//
//	proto dns   the name of a DNS query the filtering resolver saw (not a packet; DoH and other resolvers are not seen)
//	proto tls   the server name (SNI) in a TLS ClientHello that fits in one packet
//	proto http  the request target (field "uri", the default) or the Host header (field "host") of an HTTP/1.x
//	            request that fits in one packet
//
// Nothing is reassembled, nothing is decoded (percent-escapes are matched as written) and no payload is stored.

// Limits that keep the packet path and memory bounded.
const (
	maxRules       = 512
	maxPatternLen  = 64
	minContainsLen = 4
	maxRulePorts   = 16
	maxRulesFile   = 1 << 20
	maxURIBytes    = 1024 // the part of a request target that is examined
	maxHostBytes   = 253
	maxHeaderScan  = 2048 // bytes of an HTTP request searched for the Host header
	rulesVersion   = 1
)

// Rule is one signature.
type Rule struct {
	ID       string `json:"id"`
	Enabled  *bool  `json:"enabled,omitempty"` // default true
	Proto    string `json:"proto"`             // dns, tls or http
	Field    string `json:"field,omitempty"`   // http only: uri (default) or host
	Ports    []int  `json:"ports,omitempty"`   // destination ports; default 443 for tls, 80 and 8080 for http; not allowed for dns
	Match    string `json:"match,omitempty"`   // domain (default for names), exact, contains (default for uri), prefix (uri only)
	Pattern  string `json:"pattern"`
	Severity string `json:"severity,omitempty"` // low, medium (default) or high
	Action   string `json:"action,omitempty"`   // alert (default) or block; block is not allowed for dns
	Comment  string `json:"comment,omitempty"`
}

// SignatureConfig is the "signatures" part of the ids settings. Off by default.
type SignatureConfig struct {
	Enabled bool `json:"enabled"`
	// RulesFile is an absolute path to a JSON file {"version":1,"rules":[...]}; it is read when the settings are
	// applied and again when its modification time changes. Rules may also be given inline; ids must be unique across both.
	RulesFile string `json:"rules_file,omitempty"`
	Rules     []Rule `json:"rules,omitempty"`
}

type rulesFile struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

func (c SignatureConfig) validate() error {
	if len(c.Rules) > maxRules {
		return fmt.Errorf("ids: signatures: at most %d rules", maxRules)
	}
	if c.RulesFile != "" {
		if err := validLocalPath(c.RulesFile); err != nil {
			return fmt.Errorf("ids: signatures: rules_file: %w", err)
		}
	}
	if c.Enabled && c.RulesFile == "" && len(c.Rules) == 0 {
		return errors.New("ids: signatures: enabled without rules or a rules_file")
	}
	_, err := buildRules(c.Rules, nil)
	return err
}

// LoadRulesFile reads and strictly validates a rules file.
func LoadRulesFile(path string) ([]Rule, error) {
	if err := validLocalPath(path); err != nil {
		return nil, fmt.Errorf("ids: signatures: rules_file: %w", err)
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("ids: signatures: rules_file cannot be read or is not a regular file")
	}
	if fi.Size() > maxRulesFile {
		return nil, errors.New("ids: signatures: rules_file is too large")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("ids: signatures: rules_file cannot be read")
	}
	defer f.Close()
	return ParseRules(io.LimitReader(f, maxRulesFile+1))
}

// ParseRules decodes the rules file format; unknown fields and trailing data are refused.
func ParseRules(r io.Reader) ([]Rule, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxRulesFile+1))
	if err != nil || len(data) > maxRulesFile {
		return nil, errors.New("ids: signatures: rules file is unreadable or too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f rulesFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("ids: signatures: rules file: %w", err)
	}
	if dec.More() {
		return nil, errors.New("ids: signatures: rules file: data after the end of the document")
	}
	if f.Version != rulesVersion {
		return nil, fmt.Errorf("ids: signatures: rules file: version must be %d", rulesVersion)
	}
	if len(f.Rules) > maxRules {
		return nil, fmt.Errorf("ids: signatures: at most %d rules", maxRules)
	}
	if _, err := buildRules(f.Rules, nil); err != nil {
		return nil, err
	}
	return f.Rules, nil
}

// ---- compiled form

const (
	fDNS = iota
	fSNI
	fHost
	fURI
	nFields
)

const (
	mDomain = iota
	mExact
	mContains
	mPrefix
)

type rule struct {
	id, comment, pattern string
	pat                  []byte
	field, match         int
	ports                []uint16 // sorted; empty means any port (dns)
	severity, action     string
	h                    uint32
}

func (r *rule) hasPort(p uint16) bool {
	if len(r.ports) == 0 {
		return true
	}
	for _, x := range r.ports {
		if x == p {
			return true
		}
	}
	return false
}

// fieldMatcher holds the rules for one extracted field: names by hash (a domain rule also matches subdomains), and
// contains/prefix/exact rules as a short list.
type fieldMatcher struct {
	dom, exact map[uint64]*rule
	lin        []*rule
}

type ruleSet struct {
	rules    []*rule
	fields   [nFields]fieldMatcher
	tlsPorts [1024]uint64
	web      [1024]uint64 // ports of http rules
	needHost bool
}

func setBit(m *[1024]uint64, p uint16)      { m[p>>6] |= 1 << (p & 63) }
func hasBit(m *[1024]uint64, p uint16) bool { return m[p>>6]>>(p&63)&1 != 0 }

// compileRules loads the rules file, if any, adds the inline rules and compiles everything.
func compileRules(c SignatureConfig) (*ruleSet, error) {
	rules := c.Rules
	if c.RulesFile != "" {
		fr, err := LoadRulesFile(c.RulesFile)
		if err != nil {
			return nil, err
		}
		rules = append(append([]Rule(nil), fr...), rules...)
	}
	return buildRules(rules, nil)
}

func foldByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}

// revHash is FNV-1a over s from its last byte to its first, so the hash of every dotted suffix of a name comes out of
// one pass.
func revHash(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := len(s) - 1; i >= 0; i-- {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

func buildRules(in []Rule, _ any) (*ruleSet, error) {
	rs := &ruleSet{}
	seen := map[string]bool{}
	for i := range in {
		r := in[i]
		if !idPattern.MatchString(r.ID) {
			return nil, fmt.Errorf("ids: signatures: rule %d: id %q must be 1-48 characters of a-z, 0-9, _ or -", i+1, r.ID)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("ids: signatures: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		c, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("ids: signatures: rule %q: %w", r.ID, err)
		}
		if r.Enabled != nil && !*r.Enabled {
			continue
		}
		if err := rs.add(c); err != nil {
			return nil, fmt.Errorf("ids: signatures: rule %q: %w", r.ID, err)
		}
	}
	sort.Slice(rs.rules, func(i, j int) bool { return rs.rules[i].id < rs.rules[j].id })
	return rs, nil
}

func compileRule(r Rule) (*rule, error) {
	c := &rule{id: r.ID, comment: r.Comment, severity: r.Severity, action: r.Action}
	if len(r.Comment) > 200 {
		return nil, errors.New("comment is too long")
	}
	switch r.Severity {
	case "":
		c.severity = "medium"
	case "low", "medium", "high":
	default:
		return nil, errors.New("severity must be low, medium or high")
	}
	switch r.Action {
	case "", "alert", "block":
	default:
		return nil, errors.New("action must be alert or block")
	}
	nameField := true
	switch r.Proto {
	case "dns":
		c.field = fDNS
		if r.Field != "" {
			return nil, errors.New("field applies to http rules only")
		}
		if len(r.Ports) > 0 {
			return nil, errors.New("ports do not apply to dns rules")
		}
		if r.Action == "block" {
			return nil, errors.New("a dns rule can only alert: a DNS name has no remote address to block, and blocking the device would cut it off")
		}
	case "tls":
		c.field = fSNI
		if r.Field != "" {
			return nil, errors.New("field applies to http rules only")
		}
	case "http":
		switch r.Field {
		case "", "uri":
			c.field, nameField = fURI, false
		case "host":
			c.field = fHost
		default:
			return nil, errors.New("field must be uri or host")
		}
	default:
		return nil, errors.New("proto must be dns, tls or http")
	}
	switch r.Match {
	case "":
		if nameField {
			c.match = mDomain
		} else {
			c.match = mContains
		}
	case "domain":
		c.match = mDomain
	case "exact":
		c.match = mExact
	case "contains":
		c.match = mContains
	case "prefix":
		c.match = mPrefix
	default:
		return nil, errors.New("match must be domain, exact, contains or prefix")
	}
	if nameField && c.match == mPrefix {
		return nil, errors.New("prefix applies to http uri rules only")
	}
	if !nameField && c.match == mDomain {
		return nil, errors.New("domain applies to names, not to a uri")
	}
	for i := 0; i < len(r.Pattern); i++ {
		if r.Pattern[i] < 0x20 || r.Pattern[i] > 0x7e {
			return nil, errors.New("pattern must be printable ASCII")
		}
	}
	p := strings.ToLower(r.Pattern)
	if len(p) > maxPatternLen || p == "" {
		return nil, fmt.Errorf("pattern must be 1 to %d characters", maxPatternLen)
	}
	if strings.TrimSpace(p) == "" {
		return nil, errors.New("pattern cannot be only spaces")
	}
	switch c.match {
	case mDomain, mExact:
		if nameField {
			d, ok := dnsfilter.NormalizeDomain(p)
			if !ok || d != strings.TrimSuffix(p, ".") {
				return nil, errors.New("pattern is not a valid domain name with at least two labels")
			}
			p = d
		} else if p[0] != '/' { // exact on a uri
			return nil, errors.New("a uri pattern must start with /")
		}
	case mPrefix:
		if p[0] != '/' || len(p) < 2 {
			return nil, errors.New("a uri prefix must start with / and be longer than that")
		}
	case mContains:
		if len(p) < minContainsLen {
			return nil, fmt.Errorf("a contains pattern needs at least %d characters", minContainsLen)
		}
	}
	c.pattern, c.pat = p, []byte(p)
	c.h = uint32(revHash(r.ID))
	// Ports.
	if r.Proto != "dns" {
		if len(r.Ports) == 0 {
			if r.Proto == "tls" {
				c.ports = []uint16{443}
			} else {
				c.ports = []uint16{80, 8080}
			}
		}
		if len(r.Ports) > maxRulePorts {
			return nil, fmt.Errorf("at most %d ports", maxRulePorts)
		}
		for _, x := range r.Ports {
			if x < 1 || x > 65535 {
				return nil, errors.New("ports must be between 1 and 65535")
			}
			c.ports = append(c.ports, uint16(x))
		}
		sort.Slice(c.ports, func(i, j int) bool { return c.ports[i] < c.ports[j] })
		for i := 1; i < len(c.ports); i++ {
			if c.ports[i] == c.ports[i-1] {
				return nil, errors.New("duplicate port")
			}
		}
	}
	return c, nil
}

func (rs *ruleSet) add(c *rule) error {
	m := &rs.fields[c.field]
	switch {
	case c.field == fURI || c.match == mContains:
		m.lin = append(m.lin, c)
	default:
		tbl := &m.dom
		if c.match == mExact {
			tbl = &m.exact
		}
		if *tbl == nil {
			*tbl = map[uint64]*rule{}
		}
		k := revHash(c.pattern)
		if o, dup := (*tbl)[k]; dup {
			return fmt.Errorf("pattern duplicates rule %q (one rule per name and match type)", o.id)
		}
		(*tbl)[k] = c
	}
	for _, p := range c.ports {
		if c.field == fSNI {
			setBit(&rs.tlsPorts, p)
		} else {
			setBit(&rs.web, p)
		}
	}
	if c.field == fHost {
		rs.needHost = true
	}
	rs.rules = append(rs.rules, c)
	return nil
}

// match returns the first rule of the field that fits val (lower case, no trailing dot) on the given port.
func (m *fieldMatcher) match(field int, val []byte, port uint16) *rule {
	if field != fURI && (len(m.dom) > 0 || len(m.exact) > 0) {
		h := uint64(14695981039346656037)
		for i := len(val) - 1; i >= 0; i-- {
			h ^= uint64(val[i])
			h *= 1099511628211
			if i > 0 && val[i-1] != '.' {
				continue
			}
			if r := m.dom[h]; r != nil && string(val[i:]) == r.pattern && r.hasPort(port) {
				return r
			}
			if i == 0 {
				if r := m.exact[h]; r != nil && string(val) == r.pattern && r.hasPort(port) {
					return r
				}
			}
		}
	}
	for _, r := range m.lin {
		var ok bool
		switch r.match {
		case mContains:
			ok = bytes.Contains(val, r.pat)
		case mPrefix:
			ok = bytes.HasPrefix(val, r.pat)
		case mExact:
			ok = bytes.Equal(val, r.pat)
		case mDomain:
			ok = false
		}
		if ok && r.hasPort(port) {
			return r
		}
	}
	return nil
}

// ---- extraction (no allocation: results are copies into the caller's scratch buffers)

var httpMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "), []byte("OPTIONS "), []byte("PATCH ")}

// lowerInto copies src into dst, lower-cased, up to len(dst).
func lowerInto(dst, src []byte) []byte {
	n := copy(dst, src)
	for i := 0; i < n; i++ {
		dst[i] = foldByte(dst[i])
	}
	return dst[:n]
}

// httpFields finds the request target of an HTTP/1.x request and the header lines that follow its request line.
func httpFields(payload []byte) (target, headers []byte, ok bool) {
	var m []byte
	for _, x := range httpMethods {
		if bytes.HasPrefix(payload, x) {
			m = x
			break
		}
	}
	if m == nil {
		return nil, nil, false
	}
	rest := payload[len(m):]
	end := bytes.IndexByte(rest, ' ')
	if end < 0 || end > maxURIBytes {
		end = min(len(rest), maxURIBytes)
	}
	target = rest[:end]
	if nl := bytes.IndexByte(rest[end:], '\n'); nl >= 0 {
		headers = rest[end+nl+1:]
		if len(headers) > maxHeaderScan {
			headers = headers[:maxHeaderScan]
		}
	}
	return target, headers, len(target) > 0
}

// hostHeader returns the value of the Host header in the headers that follow the request line, without port.
func hostHeader(headers []byte) []byte {
	for len(headers) > 0 {
		nl := bytes.IndexByte(headers, '\n')
		var line []byte
		if nl < 0 {
			line, headers = headers, nil
		} else {
			line, headers = headers[:nl], headers[nl+1:]
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			continue
		}
		if len(line) > 5 && foldByte(line[0]) == 'h' && foldByte(line[1]) == 'o' && foldByte(line[2]) == 's' && foldByte(line[3]) == 't' && line[4] == ':' {
			v := bytes.TrimSpace(line[5:])
			if i := bytes.LastIndexByte(v, ':'); i > 0 && bytes.IndexByte(v, ']') < 0 {
				v = v[:i]
			}
			return bytes.TrimSuffix(v, []byte("."))
		}
	}
	return nil
}

// sniName returns the server name in a TLS ClientHello that is wholly in payload, or nil. The result aliases payload.
func sniName(rec []byte) []byte {
	if len(rec) < 43 || rec[0] != 0x16 || rec[1] != 0x03 || rec[5] != 0x01 {
		return nil
	}
	rl := int(binary.BigEndian.Uint16(rec[3:5]))
	if rl+5 > len(rec) {
		return nil
	}
	b := rec[5 : 5+rl]
	if len(b) < 42 || b[0] != 0x01 {
		return nil
	}
	i := 4 + 2 + 32
	i += 1 + int(b[i])
	if i+2 > len(b) {
		return nil
	}
	i += 2 + int(binary.BigEndian.Uint16(b[i:]))
	if i >= len(b) {
		return nil
	}
	i += 1 + int(b[i])
	if i+2 > len(b) {
		return nil
	}
	end := i + 2 + int(binary.BigEndian.Uint16(b[i:]))
	i += 2
	if end > len(b) {
		return nil
	}
	for i+4 <= end {
		typ, n := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		i += 4
		if i+n > end {
			return nil
		}
		if typ == 0 && n >= 5 {
			ll := int(binary.BigEndian.Uint16(b[i:]))
			j, le := i+2, i+2+ll
			if le > i+n {
				return nil
			}
			for j+3 <= le {
				nt, nl := b[j], int(binary.BigEndian.Uint16(b[j+1:]))
				j += 3
				if j+nl > le {
					return nil
				}
				if nt == 0 && nl > 0 && nl <= maxHostBytes {
					return b[j : j+nl]
				}
				j += nl
			}
		}
		i += n
	}
	return nil
}
