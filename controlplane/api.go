package controlplane

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sync"
	"time"
)

// Applier pushes one exit's rendered config to its host and reloads it. It is the only side-effecting step.
type Applier interface {
	Apply(exitID string, config []byte) error
	Health(exitID string) (map[string]any, error)
}

// TopologyPublisher is implemented by appliers that can copy the topology file to the exits' hosts.
type TopologyPublisher interface {
	PublishTopology(exitID string, data []byte) error
}

// Server is the control-plane HTTP API. Every mutating call renders and validates a full plan first; nothing is
// applied unless the request sets apply=true and an applier is configured.
type Server struct {
	mu       sync.Mutex
	topology Topology
	path     string
	token    []byte
	applier  Applier
	history  []Event
	// stale holds exits whose rendered config could not be applied after a promotion (host down); the
	// watchdog retries them so a returning old primary cannot come back believing it is still primary.
	stale map[string]bool
	// pausedUntil suspends the watchdog's automatic promotion (planned maintenance of the primary).
	pausedUntil   time.Time
	lastReconcile time.Time
	// segments holds the latest client-declared segment-state per segment id; segMod tracks file mtimes.
	segments  map[string]segmentState
	segMod    map[string]time.Time
	started   time.Time
	loadedMod time.Time
	healers   []Healer
	// overSince is when the primary first stayed over the overload line (zero while it is under it).
	overSince time.Time
}

// Event records one plan or apply for the audit trail.
type Event struct {
	At       time.Time `json:"at"`
	Action   string    `json:"action"`
	Primary  string    `json:"primary"`
	Revision int64     `json:"revision"`
	Applied  bool      `json:"applied"`
	Error    string    `json:"error,omitempty"`
}

// NewServer loads the topology file. token must be at least 24 bytes; applier may be nil for a plan-only server.
func NewServer(topologyPath string, token []byte, applier Applier) (*Server, error) {
	if len(token) < 24 {
		return nil, errors.New("api token must be at least 24 bytes")
	}
	s := &Server{path: topologyPath, token: token, applier: applier, started: time.Now()}
	data, err := os.ReadFile(topologyPath)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.topology); err != nil {
		return nil, err
	}
	if _, err := Render(s.topology); err != nil {
		return nil, err
	}
	s.adoptSegmentFiles()
	return s, nil
}

// Handler returns the API routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/topology", s.auth(s.getTopology))
	mux.HandleFunc("GET /v1/plan", s.auth(s.getPlan))
	mux.HandleFunc("POST /v1/primary", s.auth(s.setPrimary))
	mux.HandleFunc("GET /v1/exits/{id}/health", s.auth(s.health))
	mux.HandleFunc("GET /v1/exits/{id}/config", s.auth(s.renderedConfig))
	mux.HandleFunc("GET /v1/history", s.auth(s.getHistory))
	mux.HandleFunc("PUT /v1/segments/{id}/state", s.auth(s.putSegmentState))
	mux.HandleFunc("GET /v1/segments/{id}/state", s.auth(s.getSegmentState))
	mux.HandleFunc("POST /v1/watchdog/pause", s.auth(s.pauseWatchdog))
	return mux
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get("Authorization"))
		if subtle.ConstantTimeCompare(got, append([]byte("Bearer "), s.token...)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// redacted strips the exit base configs, which carry key paths and peers, from API output.
func (s *Server) redacted() Topology {
	t := s.topology
	t.Exits = append([]Exit(nil), t.Exits...)
	for i := range t.Exits {
		t.Exits[i].Base = nil
	}
	return t
}

func (s *Server) getTopology(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reply(w, 200, s.redacted())
}

func (s *Server) getPlan(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	plan, err := Render(s.topology)
	if err != nil {
		reply(w, 422, map[string]string{"error": err.Error()})
		return
	}
	reply(w, 200, map[string]any{"primary": plan.Primary, "revision": plan.Revision, "changes": plan.Changes})
}

type primaryRequest struct {
	Primary string `json:"primary"`
	Apply   bool   `json:"apply"`
	// PrimaryFirst brings the new primary (and its broker) up before the others are switched to attach to it. Use it
	// when the new primary is not the current one's broker host: passthroughs that attach to a broker that is not up
	// yet exit instead of waiting.
	PrimaryFirst bool `json:"primary_first,omitempty"`
}

func (s *Server) setPrimary(w http.ResponseWriter, r *http.Request) {
	var req primaryRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	code, body := s.promote(req.Primary, req.Apply, "set-primary", req.PrimaryFirst)
	reply(w, code, body)
}

// promote renders and (when apply is set) pushes a topology with the given primary. The caller holds s.mu.
// primaryFirst applies the new primary before the others: used when the old primary is dead, so the takeover
// does not wait on a host that cannot answer; a failure on the others is then not fatal and is retried later.
func (s *Server) promote(primary string, apply bool, action string, primaryFirst bool) (int, map[string]any) {
	next := s.topology
	next.Primary = primary
	next.Revision = max(s.topology.Revision+1, time.Now().UnixMilli())
	plan, err := Render(next)
	event := Event{At: time.Now().UTC(), Action: action, Primary: primary, Revision: next.Revision}
	if err != nil {
		event.Error = err.Error()
		s.history = append(s.history, event)
		return 422, map[string]any{"error": err.Error()}
	}
	if !apply {
		s.history = append(s.history, event)
		return 200, map[string]any{"applied": false, "primary": plan.Primary, "revision": plan.Revision, "changes": plan.Changes}
	}
	if s.applier == nil {
		return 409, map[string]any{"error": "this control plane has no applier configured"}
	}
	// Normally passthrough exits go first so they are attached to the new primary's broker before it takes
	// over, and the new primary last. Stop on the first failure and leave the stored topology unchanged.
	order := make([]string, 0, len(next.Exits))
	for _, exit := range next.Exits {
		if exit.ID != next.Primary {
			order = append(order, exit.ID)
		}
	}
	if primaryFirst {
		order = append([]string{next.Primary}, order...)
	} else {
		order = append(order, next.Primary)
	}
	for _, id := range order {
		if err := s.applier.Apply(id, plan.Configs[id]); err != nil {
			if primaryFirst && id != next.Primary {
				if s.stale == nil {
					s.stale = map[string]bool{}
				}
				s.stale[id] = true
				continue
			}
			event.Error = id + ": " + err.Error()
			s.history = append(s.history, event)
			return 502, map[string]any{"error": event.Error, "note": "topology not updated; exits applied before the failure keep the new config"}
		}
	}
	s.topology = next
	if data, err := json.MarshalIndent(next, "", "  "); err == nil {
		_ = os.WriteFile(s.path, data, 0o600)
		if fi, err := os.Stat(s.path); err == nil {
			s.loadedMod = fi.ModTime()
		}
		// Tell the control plane on every other host who is primary now; a host that cannot be reached is
		// retried by reconcile, together with its config.
		if pub, ok := s.applier.(TopologyPublisher); ok {
			for _, exit := range next.Exits {
				if err := pub.PublishTopology(exit.ID, data); err != nil {
					if s.stale == nil {
						s.stale = map[string]bool{}
					}
					s.stale[exit.ID] = true
				}
			}
		}
	}
	event.Applied = true
	s.history = append(s.history, event)
	return 200, map[string]any{"applied": true, "primary": plan.Primary, "revision": plan.Revision, "order": order}
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if s.applier == nil {
		reply(w, 409, map[string]string{"error": "no applier configured"})
		return
	}
	stats, err := s.applier.Health(r.PathValue("id"))
	if err != nil {
		reply(w, 502, map[string]string{"error": err.Error()})
		return
	}
	reply(w, 200, stats)
}

type pauseRequest struct {
	Seconds int `json:"seconds"`
}

// pauseWatchdog suspends automatic promotion for up to 30 minutes (0 resumes it).
func (s *Server) pauseWatchdog(w http.ResponseWriter, r *http.Request) {
	var req pauseRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || req.Seconds < 0 || req.Seconds > 1800 {
		reply(w, 400, map[string]string{"error": "seconds must be 0..1800"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pausedUntil = time.Now().Add(time.Duration(req.Seconds) * time.Second)
	reply(w, 200, map[string]any{"paused_until": s.pausedUntil})
}

func (s *Server) getHistory(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reply(w, 200, s.history)
}

// renderedConfig returns the config an exit would run if ?primary=<id> were the primary, for operators who
// push configs themselves instead of through an applier. It never changes state.
func (s *Server) renderedConfig(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.topology
	if p := r.URL.Query().Get("primary"); p != "" {
		next.Primary = p
		next.Revision = max(s.topology.Revision+1, time.Now().UnixMilli())
	}
	plan, err := Render(next)
	if err != nil {
		reply(w, 422, map[string]string{"error": err.Error()})
		return
	}
	config, ok := plan.Configs[r.PathValue("id")]
	if !ok {
		reply(w, 404, map[string]string{"error": "unknown exit"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(config)
}

// reload adopts a newer topology file written by a peer control plane (see PublishTopology). Only a higher
// revision is adopted, so a stale file can never move the primary backwards. The caller must not hold s.mu.
func (s *Server) reload() {
	s.mu.Lock()
	s.adoptSegmentFiles()
	s.mu.Unlock()
	fi, err := os.Stat(s.path)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !fi.ModTime().After(s.loadedMod) {
		return
	}
	s.loadedMod = fi.ModTime()
	data, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var t Topology
	if json.Unmarshal(data, &t) != nil || t.Revision <= s.topology.Revision {
		return
	}
	if _, err := Render(t); err != nil {
		return
	}
	s.topology = t
	s.history = append(s.history, Event{At: time.Now().UTC(), Action: "adopt-peer-topology", Primary: t.Primary, Revision: t.Revision, Applied: true})
}
