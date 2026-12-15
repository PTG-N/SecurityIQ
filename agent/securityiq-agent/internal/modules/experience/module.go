// Package experience is digital experience monitoring (decision 14, batch
// D1; docs/agent/EXPERIENCE.md): device-health and network aggregates and
// synthetic https probes to the targets listed in the signed `experience`
// policy section.
//
// The module is read-only. It handles no command, starts no process and
// changes nothing on the device; its only writes are its own state file
// under rt.StateDir() (CLAUDE.md rule 7). Nothing in its policy is executed
// (rule 1): targets are URLs it requests with a fixed GET or HEAD.
package experience

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

const (
	stateFile        = "experience-state.json"
	netCheckEvery    = time.Minute
	bootRetry        = time.Hour
	pingCount        = 3
	pingTimeout      = time.Second
	dnsTimeout       = 2 * time.Second
	degradedHoldTime = 10 * time.Minute
)

// Module is the `experience` module.
type Module struct {
	// NewCollector overrides the platform collector (tests).
	NewCollector func() collector
	// testProber overrides the probe trust store and dialer (tests); nil
	// means the system roots plus the policy's ca_certificates_pem.
	testProber *prober
	// Platform overrides runtime.GOOS (tests).
	Platform string

	mu        sync.Mutex
	rt        module.Runtime
	cfg       settings
	health    module.Health
	policyCh  chan struct{}
	probeKick chan struct{}
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	state     persisted
	lastEmit  error
	emitErrAt time.Time

	skippedRounds int
	lastRound     time.Time
	lastReport    time.Time
}

type persisted struct {
	LastBootID string    `json:"last_boot_id,omitempty"`
	ReportedAt time.Time `json:"boot_reported_at,omitempty"`
}

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
)

// New returns the module with production defaults.
func New() *Module { return &Module{} }

func (m *Module) Name() string { return "experience" }

func (m *Module) platform() string {
	if m.Platform != "" {
		return m.Platform
	}
	return runtime.GOOS
}

func (m *Module) Supported() error {
	switch m.platform() {
	case "windows", "linux", "darwin":
		return nil
	}
	return fmt.Errorf("experience monitoring is not implemented on %s", m.platform())
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *Module) setHealth(s module.HealthState, detail string) {
	m.mu.Lock()
	if m.health.State != s || m.health.Detail != detail {
		m.health = module.Health{State: s, Detail: detail, Since: time.Now().UTC()}
	}
	m.mu.Unlock()
}

func (m *Module) settings() settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.sample == 0 {
		return defaults()
	}
	return m.cfg
}

// ApplyPolicy takes the `experience` section. An invalid section is refused
// and the previous settings stay. A changed target list runs a probe round
// at once.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	s, err := parseConfig(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	prev := m.cfg
	m.cfg = s
	pch, kick := m.policyCh, m.probeKick
	m.mu.Unlock()
	if pch != nil {
		select {
		case pch <- struct{}{}:
		default:
		}
	}
	if kick != nil && s.enabled && len(s.targets) > 0 && (!prev.enabled || prev.targetsKey != s.targetsKey) {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	m.refreshHealth()
	return nil
}

func (m *Module) refreshHealth() {
	s := m.settings()
	if !s.enabled {
		m.setHealth(module.Disabled, "experience monitoring is off in policy")
		return
	}
	m.mu.Lock()
	emitErr, at := m.lastEmit, m.emitErrAt
	skipped := m.skippedRounds
	m.mu.Unlock()
	if emitErr != nil && time.Since(at) < degradedHoldTime {
		m.setHealth(module.Degraded, "an experience event was not queued: "+emitErr.Error())
		return
	}
	detail := fmt.Sprintf("sampling every %s, reporting every %s, %d probe target(s) every %s", s.sample, s.report, len(s.targets), s.probe)
	if skipped > 0 {
		detail += fmt.Sprintf("; %d probe round(s) skipped for the resource budget", skipped)
	}
	m.setHealth(module.Healthy, detail)
}

// Start loads the module's state and starts the sampler and the prober.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.rt = rt
	m.cancel = cancel
	m.policyCh = make(chan struct{}, 1)
	m.probeKick = make(chan struct{}, 1)
	m.mu.Unlock()
	m.loadState()
	m.refreshHealth()
	newC := m.NewCollector
	if newC == nil {
		newC = newCollector
	}
	c := newC()
	m.wg.Add(2)
	go func() { defer m.wg.Done(); m.sampler(ctx, c) }()
	go func() { defer m.wg.Done(); m.probeLoop(ctx) }()
	// A section applied before Start runs its first round now.
	if s := m.settings(); s.enabled && len(s.targets) > 0 {
		m.probeKick <- struct{}{}
	}
	return nil
}

func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	cancel := m.cancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Module) emit(typ events.Type, raw map[string]interface{}) {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	err := rt.Emit(events.Event{Type: typ, Severity: events.SevInfo, OccurredAt: time.Now().UTC(), Raw: raw})
	m.mu.Lock()
	if err != nil {
		m.lastEmit, m.emitErrAt = err, time.Now()
	}
	m.mu.Unlock()
	if err != nil {
		rt.Logger().Printf("experience: %s not queued: %v", typ, err)
	}
	m.refreshHealth()
}

// ── State (module-private, under StateDir) ─────────────────────────────────

func (m *Module) statePath() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rt == nil || m.rt.StateDir() == "" {
		return ""
	}
	return filepath.Join(m.rt.StateDir(), stateFile)
}

func (m *Module) loadState() {
	p := m.statePath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var st persisted
	if json.Unmarshal(raw, &st) == nil {
		m.mu.Lock()
		m.state = st
		m.mu.Unlock()
	}
}

func (m *Module) saveState() {
	p := m.statePath()
	if p == "" {
		return
	}
	m.mu.Lock()
	raw, _ := json.Marshal(m.state)
	m.mu.Unlock()
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		_ = os.Rename(tmp, p)
	}
}

// ── Sampler ────────────────────────────────────────────────────────────────

type sampler struct {
	c          collector
	w          *window
	lastNet    time.Time
	lastCrash  time.Time
	lastBootTr time.Time
	osBuild    string
}

func (m *Module) sampler(ctx context.Context, c collector) {
	sp := &sampler{c: c, lastCrash: time.Now()}
	for ctx.Err() == nil {
		s := m.settings()
		if !s.enabled {
			sp.w = nil
			select {
			case <-ctx.Done():
				return
			case <-m.policyCh:
				continue
			}
		}
		if sp.w == nil {
			sp.w = newWindow(time.Now())
			sp.lastCrash = time.Now()
			m.sampleOnce(ctx, sp, s) // primes the CPU and disk deltas
		}
		t := time.NewTimer(s.sample)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-m.policyCh:
			t.Stop()
			continue
		case <-t.C:
		}
		m.sampleOnce(ctx, sp, s)
		if time.Since(sp.w.start) >= s.report-time.Second {
			m.report(sp, s)
			sp.w = newWindow(time.Now())
		}
	}
}

// sampleOnce reads the counters once. It is skipped while the governor
// says no (counted in the report).
func (m *Module) sampleOnce(ctx context.Context, sp *sampler, s settings) {
	w := sp.w
	if !m.rt.Budget().Allow() {
		w.budgetSkips++
		return
	}
	w.samples++
	c := sp.c
	if pct, src, ok := c.CPUPercent(); ok {
		w.addCPU(pct, src)
	}
	if pct, total, ok := c.Memory(); ok {
		w.addMem(pct, total)
	}
	if used, free, ok := c.Disk(); ok {
		w.diskUsed, w.diskFree, w.hasDisk = used, free, true
	}
	if q, ok := c.DiskQueue(); ok {
		w.addQueue(q)
	}
	if b, ok := c.Battery(); ok {
		w.battery, w.hasBattery = b, true
	}
	if s.collectNetwork && time.Since(sp.lastNet) >= netCheckEvery-time.Second {
		sp.lastNet = time.Now()
		m.networkCheck(ctx, sp, s)
	}
}

func (m *Module) networkCheck(ctx context.Context, sp *sampler, s settings) {
	w := sp.w
	n := sp.c.Network()
	w.addNet(n)
	if n.Gateway != nil {
		if st, ok := sp.c.Ping(ctx, n, pingCount, pingTimeout); ok {
			if st.Received > 0 {
				w.gwSum += st.avg()
				w.gwN++
			}
			w.lossSum += st.lossPct()
			w.lossN++
		} else {
			w.missing("gateway_rtt_ms")
		}
	}
	name := ""
	for _, t := range s.targets {
		if net.ParseIP(t.Host()) == nil {
			name = t.Host()
			break
		}
	}
	if name == "" || len(n.DNSServers) == 0 {
		w.missing("dns_ms")
		return
	}
	if d, ok := dnsTime(ctx, n.DNSServers[0], name, dnsTimeout); ok {
		w.dnsSum += d
		w.dnsN++
	} else {
		w.dnsFail++
	}
}

// report emits one experience_sample for the window.
func (m *Module) report(sp *sampler, s settings) {
	w := sp.w
	now := time.Now()
	w.end = now
	if s.collectCrashes {
		if recs, ok := sp.c.Crashes(sp.lastCrash, now); ok {
			for _, r := range recs {
				w.crashes.add(r)
			}
		} else {
			w.missing("crashes")
		}
	}
	sp.lastCrash = now
	if s.collectBoot && time.Since(sp.lastBootTr) >= bootRetry {
		if b, ok := sp.c.Boot(); ok {
			m.mu.Lock()
			fresh := b.ID != "" && b.ID != m.state.LastBootID
			m.mu.Unlock()
			if fresh {
				w.boot = &b
			} else {
				sp.lastBootTr = now // reported already: look again in an hour
			}
		} else {
			sp.lastBootTr = now
			w.missing("boot_ms")
		}
	}
	if sp.osBuild == "" {
		sp.osBuild = sp.c.OSBuild()
	}
	m.emit(events.ExperienceSample, w.raw(m.platform(), sp.osBuild))
	if w.boot != nil {
		m.mu.Lock()
		m.state.LastBootID, m.state.ReportedAt = w.boot.ID, now.UTC()
		m.mu.Unlock()
		m.saveState()
		sp.lastBootTr = now
	}
	m.mu.Lock()
	m.lastReport = now
	m.mu.Unlock()
}

// ── Prober ─────────────────────────────────────────────────────────────────

func (m *Module) probeLoop(ctx context.Context) {
	for ctx.Err() == nil {
		s := m.settings()
		var wait <-chan time.Time
		var t *time.Timer
		if s.enabled && len(s.targets) > 0 {
			t = time.NewTimer(s.probe)
			wait = t.C
		}
		select {
		case <-ctx.Done():
		case <-m.probeKick:
		case <-wait:
		}
		if t != nil {
			t.Stop()
		}
		if ctx.Err() != nil {
			return
		}
		if s = m.settings(); s.enabled && len(s.targets) > 0 {
			m.probeRound(ctx, s)
		}
	}
}

func (m *Module) prober(s settings) *prober {
	if m.testProber != nil {
		return m.testProber
	}
	return &prober{roots: rootPool(s.extraRoots)}
}

// probeRound probes every target once, in order, and emits one
// experience_probe. Skipped as a whole while the governor says no.
func (m *Module) probeRound(ctx context.Context, s settings) {
	if !m.rt.Budget().Allow() {
		m.mu.Lock()
		m.skippedRounds++
		m.mu.Unlock()
		m.refreshHealth()
		return
	}
	p := m.prober(s)
	started := time.Now().UTC()
	results := make([]map[string]interface{}, 0, len(s.targets))
	okN := 0
	for _, t := range s.targets {
		var r probeResult
		if ctx.Err() != nil {
			return
		}
		if !m.rt.Budget().Allow() {
			h, _ := hostPort(t.URL)
			r = probeResult{TargetID: t.ID, Host: h, Via: viaDirect, Error: errBudget}
			if t.ViaAccess {
				r.Via = viaAccessGW
			}
		} else {
			r = p.probe(ctx, t, s)
		}
		if r.OK {
			okN++
		}
		results = append(results, r.raw())
	}
	m.mu.Lock()
	skipped := m.skippedRounds
	m.skippedRounds = 0
	m.lastRound = started
	m.mu.Unlock()
	raw := map[string]interface{}{
		"round_id": events.NewID(started), "started_at": started.Format(time.RFC3339),
		"duration_ms": round1(ms(time.Since(started))), "targets": len(s.targets), "ok": okN, "results": results,
	}
	if skipped > 0 {
		raw["skipped_budget"] = skipped
	}
	m.emit(events.ExperienceProbe, raw)
}
