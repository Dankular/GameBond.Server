package ids

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"time"
)

// The packet path for threat feeds and signatures. Observe calls inspect with the engine lock held. It allocates
// nothing: lookups read immutable structures, extracted names are copied into fixed buffers, and a match is stored in
// a preallocated queue that Tick turns into events. At most one match per (rule or feed, device, remote address) is
// queued every feedSuppress seconds, and the queue and the suppression table are bounded.

const maxHits = 256

// hit is one queued match.
type hit struct {
	feed    string // threat feed source, when the match is a feed match
	r       *rule  // signature rule, when it is a signature match
	remote  netip.Addr
	dev     netip.Addr
	val     [48]byte // the matched name or request target, truncated
	vn      uint8
	inbound bool // seen on the leg delivered to the device
}

func isDev4(b []byte) bool    { return b[0] == 10 && b[1] == 77 && b[2] == 0 && b[3] != 1 }
func inTunnel4(b []byte) bool { return b[0] == 10 && b[1] == 77 && b[2] == 0 }

func addr4(b []byte) netip.Addr { return netip.AddrFrom4([4]byte(b)) }

// inspect checks one IPv4 packet against the threat feed and the signature rules.
func (e *Engine) inspect(fromDevice bool, p *pkt, b []byte, now time.Time) {
	var devB, remB []byte
	if fromDevice {
		devB, remB = b[12:16], b[16:20]
	} else {
		devB, remB = b[16:20], b[12:16]
	}
	if !isDev4(devB) || inTunnel4(remB) { // only traffic between a tunnel device and something outside the tunnel
		return
	}
	if e.feed != nil {
		ip := binary.BigEndian.Uint32(remB)
		if e.feed.all.has(ip) {
			e.queue(hit{feed: e.feed.which(ip), remote: addr4(remB), dev: addr4(devB), inbound: !fromDevice}, uint64(ip)<<32|uint64(binary.BigEndian.Uint32(devB))^0x9e3779b9, now)
		}
	}
	if e.rules != nil && p.proto == 6 && p.pl != 0 {
		e.inspectPayload(fromDevice, p, b, devB, remB, now)
	}
}

func (e *Engine) inspectPayload(fromDevice bool, p *pkt, b, devB, remB []byte, now time.Time) {
	rs := e.rules
	end := len(b)
	if p.size < end {
		end = p.size
	}
	if p.pl >= end {
		return
	}
	payload := b[p.pl:end]
	var r *rule
	var val []byte
	switch {
	case payload[0] == 0x16 && hasBit(&rs.tlsPorts, p.dport):
		if name := sniName(payload); name != nil {
			val = lowerInto(e.nameBuf[:], name)
			r = rs.fields[fSNI].match(fSNI, val, p.dport)
		}
	case hasBit(&rs.web, p.dport):
		target, headers, ok := httpFields(payload)
		if !ok {
			return
		}
		if len(rs.fields[fURI].lin) > 0 {
			val = lowerInto(e.scratch[:], target)
			r = rs.fields[fURI].match(fURI, val, p.dport)
		}
		if r == nil && rs.needHost {
			if h := hostHeader(headers); len(h) > 0 {
				val = lowerInto(e.nameBuf[:], h)
				r = rs.fields[fHost].match(fHost, val, p.dport)
			}
		}
	}
	if r == nil {
		return
	}
	h := hit{r: r, remote: addr4(remB), dev: addr4(devB), inbound: !fromDevice}
	h.vn = uint8(copy(h.val[:], val))
	e.queue(h, uint64(binary.BigEndian.Uint32(remB))<<32|uint64(r.h^binary.BigEndian.Uint32(devB)), now)
}

// inspectDNS checks a name the filtering resolver was asked for.
func (e *Engine) inspectDNS(q DNSQuery, now time.Time) {
	n := copy(e.nameBuf[:], q.Name)
	if n == len(e.nameBuf) {
		return
	}
	val := e.nameBuf[:n]
	for i := range val {
		val[i] = foldByte(val[i])
	}
	for len(val) > 0 && val[len(val)-1] == '.' {
		val = val[:len(val)-1]
	}
	r := e.rules.fields[fDNS].match(fDNS, val, 0)
	if r == nil {
		return
	}
	h := hit{r: r, dev: q.Client}
	h.vn = uint8(copy(h.val[:], val))
	d := q.Client.As4()
	e.queue(h, uint64(r.h^binary.BigEndian.Uint32(d[:])), now)
}

func (e *Engine) queue(h hit, key uint64, now time.Time) {
	t := now.Unix()
	last, seen := e.hitSeen[key]
	if seen && t-last < feedSuppress {
		return
	}
	if len(e.hits) >= maxHits || (!seen && len(e.hitSeen) >= maxSet) {
		e.hitsDropped++
		return
	}
	e.hitSeen[key] = t
	e.hits = append(e.hits, h)
}

// drainHits turns the queued matches into findings. Tick calls it with the lock held.
func (e *Engine) drainHits(now time.Time) []hitFinding {
	var out []hitFinding
	for i := range e.hits {
		h := &e.hits[i]
		dir := "sent traffic to"
		if h.inbound {
			dir = "received traffic from"
		}
		switch {
		case h.r == nil:
			out = append(out, hitFinding{finding{ThreatFeed, h.remote, h.dev.String(),
				fmt.Sprintf("%s %s %s, which is on the threat feed %q", h.dev, dir, h.remote, h.feed)}, extra{rule: h.feed}})
		case !h.remote.IsValid(): // a dns rule: the offender is the device
			out = append(out, hitFinding{finding{Signature, h.dev, string(h.val[:h.vn]),
				fmt.Sprintf("%s asked for %q, which matches rule %q (%s %s)", h.dev, h.val[:h.vn], h.r.id, matchName(h.r.match), h.r.pattern)}, extra{h.r.id, h.r.severity, h.r.action}})
		default:
			out = append(out, hitFinding{finding{Signature, h.remote, h.dev.String(),
				fmt.Sprintf("%s %s %s: %q matches rule %q (%s %s)", h.dev, dir, h.remote, h.val[:h.vn], h.r.id, matchName(h.r.match), h.r.pattern)}, extra{h.r.id, h.r.severity, h.r.action}})
		}
	}
	e.hits = e.hits[:0]
	if len(e.hitSeen) > 0 && now.Unix()%5 == 0 {
		for k, t := range e.hitSeen {
			if now.Unix()-t >= 2*feedSuppress {
				delete(e.hitSeen, k)
			}
		}
	}
	return out
}

func matchName(m int) string {
	switch m {
	case mExact:
		return "exact"
	case mContains:
		return "contains"
	case mPrefix:
		return "prefix"
	}
	return "domain"
}

func fileStamp(path string) (time.Time, int64) {
	if path == "" {
		return time.Time{}, 0
	}
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, 0
	}
	return fi.ModTime(), fi.Size()
}

// reloadRulesIfChanged re-reads the rules file when its modification time or size changed. A file that no longer
// validates leaves the previous rules in force and is reported in the status.
func (e *Engine) reloadRulesIfChanged() {
	e.mu.Lock()
	sc, path, mt, sz := e.cfg.Signatures, e.rulesFile, e.rulesMtime, e.rulesSize
	on := e.cfg.resolve(Signature).enabled
	e.mu.Unlock()
	if !sc.Enabled || !on || path == "" {
		return
	}
	nm, ns := fileStamp(path)
	if nm.Equal(mt) && ns == sz {
		return
	}
	rs, err := compileRules(sc)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rulesFile != path || !e.cfg.Signatures.Enabled {
		return
	}
	e.rulesMtime, e.rulesSize = nm, ns
	if err != nil {
		e.rulesErr = err.Error()
		return
	}
	e.rules, e.rulesErr = rs, ""
}
