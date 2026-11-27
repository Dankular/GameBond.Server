package controlplane

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// maxSegmentStateBytes caps one segment-state document.
const maxSegmentStateBytes = 1 << 20

var segmentIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// SegmentStatePublisher is implemented by appliers that can copy the client-declared segment state to the
// exits' hosts. The state is read-only input for exits.
type SegmentStatePublisher interface {
	PublishSegmentState(exitID string, data []byte) error
}

// segmentState is the latest accepted client declaration for one segment. data is the body exactly as received.
type segmentState struct {
	revision int64
	data     []byte
}

// segmentStateHeader holds the only checked fields; the rest of the document is opaque.
type segmentStateHeader struct {
	Version   int    `json:"version"`
	SegmentID string `json:"segment_id"`
	Revision  int64  `json:"revision"`
}

func (s *Server) segmentStatePath(id string) string {
	return filepath.Join(filepath.Dir(s.path), "segment-state-"+id+".json")
}

func parseSegmentState(id string, data []byte) (segmentStateHeader, error) {
	var h segmentStateHeader
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return h, errors.New("body must be a JSON object: " + err.Error())
	}
	if err := json.Unmarshal(data, &h); err != nil {
		return h, errors.New("invalid field type: " + err.Error())
	}
	if h.Version != 1 {
		return h, errors.New("version must be 1")
	}
	if h.SegmentID != id {
		return h, errors.New("segment_id must match the path")
	}
	if h.Revision <= 0 {
		return h, errors.New("revision must be a positive int64")
	}
	return h, nil
}

func sameDocument(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	var x, y bytes.Buffer
	if json.Compact(&x, a) != nil || json.Compact(&y, b) != nil {
		return false
	}
	return bytes.Equal(x.Bytes(), y.Bytes())
}

// writeSegmentState persists atomically: write tmp, chmod 600, rename.
func writeSegmentState(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *Server) putSegmentState(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !segmentIDPattern.MatchString(id) {
		reply(w, 400, map[string]string{"error": "invalid segment id"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSegmentStateBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			reply(w, 413, map[string]string{"error": "body exceeds 1 MiB"})
			return
		}
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}
	h, err := parseSegmentState(id, body)
	if err != nil {
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.segments[id]; ok {
		if h.Revision < cur.revision {
			reply(w, 409, map[string]any{"error": "stale revision", "current_revision": cur.revision})
			return
		}
		if h.Revision == cur.revision {
			if sameDocument(cur.data, body) {
				reply(w, 200, map[string]any{"accepted": true, "idempotent": true, "revision": cur.revision})
				return
			}
			reply(w, 409, map[string]any{"error": "same revision with a different body", "current_revision": cur.revision})
			return
		}
	}
	path := s.segmentStatePath(id)
	if err := writeSegmentState(path, body); err != nil {
		reply(w, 500, map[string]string{"error": "persist: " + err.Error()})
		return
	}
	if s.segments == nil {
		s.segments = map[string]segmentState{}
	}
	if s.segMod == nil {
		s.segMod = map[string]time.Time{}
	}
	s.segments[id] = segmentState{revision: h.Revision, data: body}
	if fi, err := os.Stat(path); err == nil {
		s.segMod[id] = fi.ModTime()
	}
	var failed []string
	if pub, ok := s.applier.(SegmentStatePublisher); ok {
		for _, exit := range s.topology.Exits {
			if err := pub.PublishSegmentState(exit.ID, body); err != nil {
				if s.stale == nil {
					s.stale = map[string]bool{}
				}
				s.stale[exit.ID] = true
				failed = append(failed, exit.ID)
			}
		}
	}
	s.history = append(s.history, Event{At: time.Now().UTC(), Action: "segment-state:" + id, Revision: h.Revision, Applied: len(failed) == 0})
	reply(w, 200, map[string]any{"accepted": true, "revision": h.Revision, "publish_failed": failed})
}

func (s *Server) getSegmentState(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	cur, ok := s.segments[r.PathValue("id")]
	s.mu.Unlock()
	if !ok {
		reply(w, 404, map[string]string{"error": "no state for this segment"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(cur.data)
}

// loadSegmentFile reads and validates one segment-state-<id>.json; ok is false when it is unusable.
func loadSegmentFile(path string) (id string, st segmentState, ok bool) {
	name := filepath.Base(path)
	id = strings.TrimSuffix(strings.TrimPrefix(name, "segment-state-"), ".json")
	if !segmentIDPattern.MatchString(id) {
		return "", st, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", st, false
	}
	h, err := parseSegmentState(id, data)
	if err != nil {
		return "", st, false
	}
	return id, segmentState{revision: h.Revision, data: data}, true
}

// adoptSegmentFiles loads segment state files next to topology.json, keeping only higher revisions.
// The caller must hold s.mu (or be the constructor).
func (s *Server) adoptSegmentFiles() {
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(s.path), "segment-state-*.json"))
	sort.Strings(files)
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			continue
		}
		id, st, ok := loadSegmentFile(f)
		if !ok {
			continue
		}
		if s.segMod == nil {
			s.segMod = map[string]time.Time{}
		}
		if !fi.ModTime().After(s.segMod[id]) {
			continue
		}
		s.segMod[id] = fi.ModTime()
		if cur, have := s.segments[id]; have && st.revision <= cur.revision {
			continue
		}
		if s.segments == nil {
			s.segments = map[string]segmentState{}
		}
		s.segments[id] = st
	}
}

// republishSegmentStates sends every stored state to one exit; used by reconcile. Caller must not hold s.mu.
func (s *Server) republishSegmentStates(exitID string) error {
	pub, ok := s.applier.(SegmentStatePublisher)
	if !ok {
		return nil
	}
	s.mu.Lock()
	docs := make([][]byte, 0, len(s.segments))
	for _, st := range s.segments {
		docs = append(docs, st.data)
	}
	s.mu.Unlock()
	for _, d := range docs {
		if err := pub.PublishSegmentState(exitID, d); err != nil {
			return err
		}
	}
	return nil
}
