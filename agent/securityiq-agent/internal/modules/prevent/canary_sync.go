package prevent

import (
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
)

const (
	// correlationWindow pairs canary trips with mass-modification alerts.
	correlationWindow = 5 * time.Minute
	// rearmAfter: canaries are re-created this long after the last trip, so
	// a running encryptor does not keep tripping fresh decoys.
	rearmAfter = 15 * time.Minute
)

// syncCanaries makes the canary folders match policy p: creates the
// agent-owned folders and their canaries, retires canaries in folders no
// longer wanted, and removes everything when canaries (or the module) are
// switched off. It writes only inside agent-owned canary folders.
func (m *Module) syncCanaries(p *Policy) error {
	m.mu.Lock()
	c := m.canaries
	m.mu.Unlock()
	if c == nil {
		return nil
	}
	if !p.IsEnabled() || !p.Canaries.on() {
		return m.removeCanaries()
	}
	var ok, errs []string
	for _, d := range canaryFolders(p) {
		if err := ensureCanaryFolder(d); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		ok = append(ok, d)
	}
	stale := map[string]bool{}
	for _, d := range c.Dirs() {
		if !containsDir(ok, d) {
			stale[d] = true
		}
	}
	m.mu.Lock()
	for _, d := range m.canaryDirs {
		if !containsDir(ok, d) {
			stale[d] = true
		}
	}
	m.mu.Unlock()
	if _, err := c.Deploy(ok); err != nil {
		errs = append(errs, err.Error())
	}
	if err := c.Retire(ok); err != nil {
		errs = append(errs, err.Error())
	}
	for d := range stale {
		if err := removeCanaryFolder(d); err != nil {
			errs = append(errs, err.Error())
		}
	}
	m.mu.Lock()
	m.canaryDirs = ok
	m.mu.Unlock()
	setActiveCanaryFolders(ok)
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// removeCanaries deletes every intact canary the agent placed and then the
// agent-owned folders that are left empty.
func (m *Module) removeCanaries() error {
	m.mu.Lock()
	c := m.canaries
	dirs := append([]string(nil), m.canaryDirs...)
	m.canaryDirs = nil
	m.mu.Unlock()
	setActiveCanaryFolders(nil)
	if c == nil {
		return nil
	}
	for _, d := range c.Dirs() {
		if !containsDir(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	var errs []string
	if err := c.Retire(nil); err != nil {
		errs = append(errs, err.Error())
	}
	for _, d := range dirs {
		if err := removeCanaryFolder(d); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// refreshCanaries re-creates missing folders and canaries (after a trip, a
// deleted folder, or a drive added) once the re-arm delay has passed. It is
// optional work and respects the budget.
func (m *Module) refreshCanaries() {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	p := m.policy()
	if rt == nil || !p.IsEnabled() || !p.Canaries.on() || !rt.Budget().Allow() {
		return
	}
	if !m.corr.rearmDue(m.now()) {
		return
	}
	if err := m.syncCanaries(p); err != nil {
		rt.Logger().Printf("prevent: refreshing canaries: %v", err)
	}
}

// correlation pairs canary trips with mass-modification alerts and with the
// process telemetry last saw touching a canary.
type correlation struct {
	mu        sync.Mutex
	touchAt   time.Time
	touchProc *events.Process
	massAt    time.Time
	mass      map[string]interface{}
	tripAt    time.Time
	tripPath  string
}

func within(at, now time.Time) bool { return !at.IsZero() && now.Sub(at) <= correlationWindow }

func (c *correlation) touched(now time.Time, p *events.Process) {
	if p == nil {
		return
	}
	cp := *p
	c.mu.Lock()
	c.touchAt, c.touchProc = now, &cp
	c.mu.Unlock()
}

// recordTrip notes a canary trip and returns the process that touched a
// canary and the mass-modification alert seen within the window, if any.
func (c *correlation) recordTrip(now time.Time, path string) (*events.Process, map[string]interface{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tripAt, c.tripPath = now, path
	var proc *events.Process
	if within(c.touchAt, now) && c.touchProc != nil {
		cp := *c.touchProc
		proc = &cp
	}
	var mass map[string]interface{}
	if within(c.massAt, now) && c.mass != nil {
		mass = map[string]interface{}{}
		for k, v := range c.mass {
			mass[k] = v
		}
	}
	return proc, mass
}

// recordMass notes a mass-modification alert and returns the canary tripped
// within the window, if any.
func (c *correlation) recordMass(now time.Time, al MassModAlert, p *events.Process) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.massAt = now
	c.mass = map[string]interface{}{"distinct_files": al.Distinct, "detected_at": now.UTC().Format(time.RFC3339)}
	if p != nil {
		c.mass["pid"] = p.PID
		c.mass["process"] = p.Name
	}
	if within(c.tripAt, now) {
		return c.tripPath, true
	}
	return "", false
}

func (c *correlation) rearmDue(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tripAt.IsZero() || now.Sub(c.tripAt) >= rearmAfter
}
