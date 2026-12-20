//go:build linux

package edge

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dankular/GameBond.Core/bond"
	"github.com/Dankular/GameBond.Server/backbone"
)

const (
	failoverSyncPort   = 51823
	failoverSyncMax    = 16 << 20
	failoverFullResync = 2 * time.Second
)

var failoverSyncMagic = [8]byte{'G', 'B', 'F', 'S', 'Y', 'N', 'C', 1}

type failoverStateSync struct {
	ctx       context.Context
	cancel    context.CancelFunc
	listener  net.Listener
	key       []byte
	session   [16]byte
	epoch     [16]byte
	peers     map[netip.Addr]chan bond.SessionFailoverState
	active    map[netip.Addr]bool
	lastState map[netip.Addr]peerStateRevision
	incoming  chan bond.SessionFailoverState
	// rejectReasons counts refused snapshots by cause (guarded by mu).
	rejectReasons map[string]uint64
	mu            sync.Mutex
	closed        bool
	sent          atomic.Uint64
	sentBytes     atomic.Uint64
	received      atomic.Uint64
	applied       atomic.Uint64
	rejected      atomic.Uint64
	coalesced     atomic.Uint64
	// live counts peer loops that currently hold an outbound connection; with none there is nobody to send to.
	live atomic.Int32
	// verdict is the latest outcome of applying a received snapshot (verdictApplied or verdictRejected); the
	// receiver echoes it to the sender so the sender can stop encoding for a peer that cannot use the data.
	verdict atomic.Int32
	// skipped counts snapshots not encoded because the peer was rejecting them.
	skipped atomic.Uint64
	// ready counts live peers that are applying what they receive; lastWanted rate-limits probes when none are.
	ready      atomic.Int32
	lastWanted atomic.Int64
}

const (
	verdictApplied  = 1
	verdictRejected = 2
	// A peer that rejects this many snapshots in a row gets one full probe per failoverProbeEvery instead.
	failoverRejectLimit = 3
	failoverProbeEvery  = 5 * time.Second
)

type peerStateRevision struct {
	epoch    [16]byte
	revision uint64
}

func startFailoverStateSync(parent context.Context, cfg *backbone.Config, key, session []byte) (*failoverStateSync, error) {
	if cfg == nil || len(session) != 16 || len(key) != 32 {
		return nil, errors.New("invalid failover state sync identity")
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(failoverSyncPort)))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	s := &failoverStateSync{
		ctx: ctx, cancel: cancel, listener: listener, key: append([]byte(nil), key...),
		peers: make(map[netip.Addr]chan bond.SessionFailoverState, len(cfg.Peers)), active: make(map[netip.Addr]bool, len(cfg.Peers)),
		lastState: make(map[netip.Addr]peerStateRevision, len(cfg.Peers)), incoming: make(chan bond.SessionFailoverState, 8),
	}
	copy(s.session[:], session)
	if _, err := rand.Read(s.epoch[:]); err != nil {
		listener.Close()
		cancel()
		return nil, fmt.Errorf("create failover state epoch: %w", err)
	}
	for _, peer := range cfg.Peers {
		addr, parseErr := netip.ParseAddr(peer.PeerAddress)
		if parseErr != nil || !addr.Is4() {
			listener.Close()
			cancel()
			return nil, errors.New("invalid failover sync peer address")
		}
		out := make(chan bond.SessionFailoverState, 1)
		s.peers[addr] = out
		go s.peerLoop(addr, out)
	}
	go s.acceptLoop()
	return s, nil
}

func (s *failoverStateSync) Incoming() <-chan bond.SessionFailoverState { return s.incoming }

func (s *failoverStateSync) Publish(state bond.SessionFailoverState) error {
	return s.PublishWithRepairBudget(state, failoverRepairBudget)
}

// PublishWithRepairBudget is Publish with an explicit cap on the repair payload bytes carried.
func (s *failoverStateSync) PublishWithRepairBudget(state bond.SessionFailoverState, budget int) error {
	if !state.Full || state.BaseRevision != 0 {
		s.rejected.Add(1)
		return bond.ErrRecoveryState
	}
	state.Epoch = s.epoch
	state.Sender.Repairs = trimRepairsToBudget(state.Sender.Repairs, budget)
	for _, out := range s.peers {
		select {
		case out <- state:
		default:
			s.coalesced.Add(1)
			select {
			case <-out:
			default:
			}
			select {
			case out <- state:
			default:
			}
		}
	}
	s.sent.Add(1)
	return nil
}

// HasLivePeer reports whether any peer connection is up. Taking a snapshot copies the session's recovery state on
// the packet loop, so the caller skips it when this is false.
func (s *failoverStateSync) HasLivePeer() bool { return s.live.Load() > 0 }

// WantsSnapshot reports whether taking a snapshot now is worth it: some live peer is applying them, or every live peer
// is rejecting and a probe is due (one per failoverProbeEvery, so a peer that gets fixed is noticed).
func (s *failoverStateSync) WantsSnapshot() bool {
	if s.live.Load() == 0 {
		return false
	}
	if s.ready.Load() > 0 {
		return true
	}
	now := time.Now().UnixNano()
	last := s.lastWanted.Load()
	return now-last >= int64(failoverProbeEvery) && s.lastWanted.CompareAndSwap(last, now)
}

func (s *failoverStateSync) Applied() { s.applied.Add(1); s.verdict.Store(verdictApplied) }

func (s *failoverStateSync) Rejected() { s.rejected.Add(1); s.verdict.Store(verdictRejected) }

// RejectedFor counts a refused snapshot under the reason it was refused, so the stats say why a standby is cold.
func (s *failoverStateSync) RejectedFor(reason string) {
	s.rejected.Add(1)
	s.verdict.Store(verdictRejected)
	s.mu.Lock()
	if s.rejectReasons == nil {
		s.rejectReasons = map[string]uint64{}
	}
	if len(s.rejectReasons) < 32 {
		s.rejectReasons[reason]++
	}
	s.mu.Unlock()
}

func (s *failoverStateSync) Stats() map[string]any {
	s.mu.Lock()
	connected := len(s.active)
	reasons := make(map[string]uint64, len(s.rejectReasons))
	for reason, n := range s.rejectReasons {
		reasons[reason] = n
	}
	s.mu.Unlock()
	return map[string]any{
		"state": "running", "peer_count": len(s.peers), "connected_peers": connected,
		"snapshots_sent": s.sent.Load(), "payload_bytes_sent": s.sentBytes.Load(),
		"snapshots_received": s.received.Load(), "snapshots_applied": s.applied.Load(),
		"snapshots_rejected": s.rejected.Load(), "snapshots_skipped_peer_rejecting": s.skipped.Load(), "queued_snapshots_coalesced": s.coalesced.Load(), "reject_reasons": reasons,
	}
}

func (s *failoverStateSync) peerLoop(addr netip.Addr, updates <-chan bond.SessionFailoverState) {
	target := net.JoinHostPort(addr.String(), strconv.Itoa(failoverSyncPort))
	for {
		if s.ctx.Err() != nil {
			return
		}
		dialer := net.Dialer{Timeout: time.Second}
		conn, err := dialer.DialContext(s.ctx, "tcp4", target)
		if err != nil {
			if !waitContext(s.ctx, time.Second) {
				return
			}
			continue
		}
		s.live.Add(1)
		var baseline *bond.SessionFailoverState
		var lastFull, lastProbe time.Time
		// ready is false once the peer has rejected failoverRejectLimit snapshots in a row. A peer that never
		// answers (an older build) stays ready.
		var ready, counted atomic.Bool
		mark := func(v bool) {
			if counted.Swap(v) != v {
				if v {
					s.ready.Add(1)
				} else {
					s.ready.Add(-1)
				}
			}
		}
		ready.Store(true)
		mark(true)
		go func(c net.Conn) {
			var b [1]byte
			rejects := 0
			for {
				if _, err := io.ReadFull(c, b[:]); err != nil {
					return
				}
				if b[0] == verdictApplied {
					rejects = 0
					ready.Store(true)
					mark(true)
				} else if rejects++; rejects >= failoverRejectLimit {
					ready.Store(false)
					mark(false)
				}
			}
		}(conn)
		for {
			select {
			case <-s.ctx.Done():
				s.live.Add(-1)
				mark(false)
				conn.Close()
				return
			case current := <-updates:
				if !ready.Load() {
					// a second under the publish interval, so a due probe is never skipped by timing jitter
					if time.Since(lastProbe) < failoverProbeEvery-time.Second {
						s.skipped.Add(1)
						continue
					}
					lastProbe = time.Now()
					baseline = nil // a peer that cannot apply needs a full snapshot, not a delta
				}
				state := current
				full := baseline == nil || time.Since(lastFull) >= failoverFullResync
				if !full {
					state = failoverStateDelta(*baseline, current)
				}
				frame, err := s.encodeState(state)
				if err != nil {
					s.rejected.Add(1)
					if !full {
						state = current
						frame, err = s.encodeState(state)
					}
					if err != nil {
						continue
					}
					full = true
				}
				_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
				if err := writeAll(conn, frame); err != nil {
					s.live.Add(-1)
					mark(false)
					conn.Close()
					goto reconnect
				}
				copyOfCurrent := current
				baseline = &copyOfCurrent
				if full {
					lastFull = time.Now()
				}
				s.sentBytes.Add(uint64(len(frame) - 44))
			}
		}
	reconnect:
		if !waitContext(s.ctx, 100*time.Millisecond) {
			return
		}
	}
}

func (s *failoverStateSync) encodeState(state bond.SessionFailoverState) ([]byte, error) {
	payload, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("encode failover state: %w", err)
	}
	if len(payload) == 0 || len(payload) > failoverSyncMax {
		return nil, bond.ErrRecoveryState
	}
	frame := make([]byte, 8+4+sha256.Size+len(payload))
	copy(frame[:8], failoverSyncMagic[:])
	binary.BigEndian.PutUint32(frame[8:12], uint32(len(payload)))
	copy(frame[44:], payload)
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(s.session[:])
	_, _ = mac.Write(frame[:12])
	_, _ = mac.Write(payload)
	copy(frame[12:44], mac.Sum(nil))
	return frame, nil
}

func (s *failoverStateSync) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		remote, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			conn.Close()
			continue
		}
		addr, ok := netip.AddrFromSlice(remote.IP)
		if !ok {
			conn.Close()
			continue
		}
		addr = addr.Unmap()
		if _, trusted := s.peers[addr]; !trusted {
			conn.Close()
			continue
		}
		s.mu.Lock()
		if s.active[addr] || s.closed {
			s.mu.Unlock()
			conn.Close()
			continue
		}
		s.active[addr] = true
		s.mu.Unlock()
		go s.receiveLoop(conn, addr)
	}
}

func (s *failoverStateSync) receiveLoop(conn net.Conn, addr netip.Addr) {
	defer conn.Close()
	defer func() {
		s.mu.Lock()
		delete(s.active, addr)
		s.mu.Unlock()
	}()
	var streamEpoch [16]byte
	header := make([]byte, 44)
	for s.ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		if !hmac.Equal(header[:8], failoverSyncMagic[:]) {
			return
		}
		n := binary.BigEndian.Uint32(header[8:12])
		if n == 0 || n > failoverSyncMax {
			return
		}
		payload := make([]byte, int(n))
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		mac := hmac.New(sha256.New, s.key)
		_, _ = mac.Write(s.session[:])
		_, _ = mac.Write(header[:12])
		_, _ = mac.Write(payload)
		if !hmac.Equal(header[12:], mac.Sum(nil)) {
			return
		}
		var state bond.SessionFailoverState
		if err := json.Unmarshal(payload, &state); err != nil || state.Session != s.session {
			s.rejected.Add(1)
			return
		}
		if state.Epoch == ([16]byte{}) || state.Revision == 0 {
			s.rejected.Add(1)
			return
		}
		if streamEpoch == ([16]byte{}) {
			streamEpoch = state.Epoch
		} else if streamEpoch != state.Epoch {
			// A process epoch cannot change on an established TCP stream. A new
			// process must reconnect before its reset revision is accepted.
			s.rejected.Add(1)
			return
		}
		s.mu.Lock()
		previous, seen := s.lastState[addr]
		if seen && previous.epoch == state.Epoch && state.Revision <= previous.revision {
			s.mu.Unlock()
			s.rejected.Add(1)
			continue
		}
		s.lastState[addr] = peerStateRevision{epoch: state.Epoch, revision: state.Revision}
		s.mu.Unlock()
		s.received.Add(1)
		select {
		case s.incoming <- state:
		case <-s.ctx.Done():
			return
		}
		// Echo the outcome of the previous snapshot (applying happens on the packet loop, after this returns).
		if v := s.verdict.Load(); v != 0 {
			_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = conn.Write([]byte{byte(v)})
		}
	}
}

func (s *failoverStateSync) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	return s.listener.Close()
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func waitContext(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
