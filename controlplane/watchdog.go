package controlplane

import (
	"fmt"
	"strings"
	"time"
)

// WatchdogConfig tunes automatic primary promotion.
type WatchdogConfig struct {
	Interval time.Duration
	// Failures is how many consecutive failed checks of the primary are required before acting, so one slow
	// docker call or a restart does not trigger a role swap.
	Failures int
	// Cooldown blocks another automatic promotion for this long after one, preventing flapping.
	Cooldown time.Duration
	// Enforce makes the watchdog apply promotions; false only records what it would have done.
	Enforce bool
	// Self, when set, restricts promotion to this exit: a node that runs the watchdog next to its own exit only
	// ever promotes itself. It lets the standby host act without the primary host (which may be the one that died)
	// and keeps two watchdogs from each promoting the other.
	Self string
	// Grace suppresses promotion for this long after the control plane starts: after a host reboot the control
	// plane is up before the exits are, and "primary not healthy yet" must not read as "primary dead".
	Grace time.Duration
	// Overload promotes a quieter exit when the primary stays overloaded (healthy, but saturated). Zero PSI and
	// LoadPerCore disable it. Pressure is the worse of cpu stall percent / PSI and load per core / LoadPerCore, so
	// 1.0 is the overload line. Hold is how long the primary must stay at or over it; a standby must be under
	// Headroom and at most HeadroomRatio of the primary's pressure.
	Overload OverloadConfig
}

// OverloadConfig tunes load-based promotion (see WatchdogConfig.Overload).
type OverloadConfig struct {
	PSI, LoadPerCore, Headroom, HeadroomRatio float64
	Hold                                      time.Duration
}

func (o OverloadConfig) enabled() bool { return o.PSI > 0 || o.LoadPerCore > 0 }

// hostPressure turns a probe's load report into one number where 1.0 is the overload line; ok is false when the
// probe carried no load.
func (o OverloadConfig) hostPressure(stats map[string]any) (float64, bool) {
	load, _ := stats["load"].(map[string]any)
	cores, _ := load["cores"].(float64)
	if load == nil || cores <= 0 {
		return 0, false
	}
	p := 0.0
	if psi, ok := load["psi"].(float64); ok && o.PSI > 0 {
		p = max(p, psi/o.PSI)
	}
	if l1, ok := load["load1"].(float64); ok && o.LoadPerCore > 0 {
		p = max(p, l1/cores/o.LoadPerCore)
	}
	return p, true
}

// checkOverload runs while the primary is healthy. It returns "" when nothing needs saying.
func (s *Server) checkOverload(cfg WatchdogConfig, primary string, primaryStats map[string]any, exits []Exit, lastPromotion *time.Time, now time.Time) string {
	if !cfg.Overload.enabled() {
		return ""
	}
	pressure, ok := cfg.Overload.hostPressure(primaryStats)
	s.mu.Lock()
	if !ok || pressure < 1 {
		s.overSince = time.Time{}
		s.mu.Unlock()
		return ""
	}
	if s.overSince.IsZero() {
		s.overSince = now
	}
	over := now.Sub(s.overSince)
	paused := now.Before(s.pausedUntil)
	s.mu.Unlock()
	if over < cfg.Overload.Hold || paused || (!lastPromotion.IsZero() && now.Sub(*lastPromotion) < cfg.Cooldown) {
		return ""
	}
	if cfg.Grace > 0 && now.Sub(s.started) < cfg.Grace {
		return ""
	}
	best, bestPressure := "", 0.0
	for _, exit := range exits {
		if exit.ID == primary || (cfg.Self != "" && exit.ID != cfg.Self) {
			continue
		}
		stats, err := s.applier.Health(exit.ID)
		if !healthy(stats, err) {
			continue
		}
		p, ok := cfg.Overload.hostPressure(stats)
		if !ok || p > cfg.Overload.Headroom || p > pressure*cfg.Overload.HeadroomRatio {
			continue
		}
		if best == "" || p < bestPressure {
			best, bestPressure = exit.ID, p
		}
	}
	if best == "" {
		return "primary overloaded, no standby with headroom"
	}
	why := fmt.Sprintf("primary %s overloaded for %s (pressure %.2f); %s has headroom (%.2f)", primary, over.Round(time.Second), pressure, best, bestPressure)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.overSince = time.Time{}
	*lastPromotion = now
	if !cfg.Enforce {
		s.history = append(s.history, Event{At: now.UTC(), Action: "watchdog-would-promote-overload", Primary: best, Revision: s.topology.Revision})
		return "would promote " + best + ": " + why
	}
	if code, _ := s.promote(best, true, "watchdog-promote-overload", true); code != 200 {
		return "overload promotion of " + best + " failed: " + why
	}
	return "promoted " + best + ": " + why
}

// healthy reports whether an exit's container is running and healthy.
func healthy(stats map[string]any, err error) bool {
	if err != nil {
		return false
	}
	state, _ := stats["container"].(string)
	return strings.HasPrefix(state, "running healthy")
}

// Check runs one watchdog pass and returns what it decided. It is exported for tests; Run calls it on a ticker.
func (s *Server) Check(cfg WatchdogConfig, fails *int, lastPromotion *time.Time, now time.Time) string {
	s.reload()
	s.mu.Lock()
	primary := s.topology.Primary
	exits := append([]Exit(nil), s.topology.Exits...)
	s.mu.Unlock()
	if s.applier == nil {
		return "no applier"
	}
	s.reconcile(now)
	stats, err := s.applier.Health(primary)
	if healthy(stats, err) {
		*fails = 0
		if msg := s.checkOverload(cfg, primary, stats, exits, lastPromotion, now); msg != "" {
			return msg
		}
		return "primary healthy"
	}
	if cfg.Grace > 0 && now.Sub(s.started) < cfg.Grace {
		*fails = 0
		return "starting up"
	}
	s.mu.Lock()
	paused := now.Before(s.pausedUntil)
	s.mu.Unlock()
	if paused {
		*fails = 0
		return "paused"
	}
	*fails++
	if *fails < cfg.Failures {
		return "primary unhealthy, waiting"
	}
	if !lastPromotion.IsZero() && now.Sub(*lastPromotion) < cfg.Cooldown {
		return "primary unhealthy, in cooldown"
	}
	for _, exit := range exits {
		if exit.ID == primary || (cfg.Self != "" && exit.ID != cfg.Self) {
			continue
		}
		if !healthy(s.applier.Health(exit.ID)) {
			continue
		}
		if !cfg.Enforce {
			s.mu.Lock()
			s.history = append(s.history, Event{At: now.UTC(), Action: "watchdog-would-promote", Primary: exit.ID, Revision: s.topology.Revision})
			s.mu.Unlock()
			*fails = 0
			return "would promote " + exit.ID
		}
		s.mu.Lock()
		code, _ := s.promote(exit.ID, true, "watchdog-promote", true)
		s.mu.Unlock()
		*lastPromotion = now
		*fails = 0
		if code != 200 {
			return "promotion of " + exit.ID + " failed"
		}
		return "promoted " + exit.ID
	}
	return "primary unhealthy, no healthy standby"
}

// Run checks the primary until stop is closed.
func (s *Server) Run(cfg WatchdogConfig, stop <-chan struct{}, logf func(string, ...any)) {
	var fails int
	var last time.Time
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			if msg := s.Check(cfg, &fails, &last, now); msg != "primary healthy" {
				logf("watchdog: %s", msg)
			}
		}
	}
}

// Healer is a self-repair step the control plane drives on a timer. Tick does one throttled pass and returns a
// one-line message when it repaired (or failed to repair) something, and "" when there was nothing to do.
type Healer interface {
	Tick(now time.Time) string
}

// AddHealer registers a healer for RunHealers. Call it before RunHealers starts.
func (s *Server) AddHealer(h Healer) {
	s.mu.Lock()
	s.healers = append(s.healers, h)
	s.mu.Unlock()
}

// RunHealers drives every registered healer until stop is closed. It runs apart from the primary watchdog: repair
// of the host around an exit must work on a standby host, with no applier, and while the watchdog is paused.
func (s *Server) RunHealers(interval time.Duration, stop <-chan struct{}, logf func(string, ...any)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			hs := append([]Healer(nil), s.healers...)
			s.mu.Unlock()
			for _, h := range hs {
				if msg := h.Tick(now); msg != "" {
					logf("heal: %s", msg)
				}
			}
		}
	}
}

// reconcile retries the apply for exits that missed a promotion (their host was down), at most every 10 s.
func (s *Server) reconcile(now time.Time) {
	s.mu.Lock()
	if len(s.stale) == 0 || now.Sub(s.lastReconcile) < 10*time.Second {
		s.mu.Unlock()
		return
	}
	s.lastReconcile = now
	plan, err := Render(s.topology)
	ids := make([]string, 0, len(s.stale))
	for id := range s.stale {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	if err != nil {
		return
	}
	for _, id := range ids {
		if s.applier.Apply(id, plan.Configs[id]) == nil && s.republishSegmentStates(id) == nil {
			s.mu.Lock()
			delete(s.stale, id)
			s.history = append(s.history, Event{At: now.UTC(), Action: "reconcile", Primary: plan.Primary, Revision: plan.Revision, Applied: true})
			s.mu.Unlock()
		}
	}
}
