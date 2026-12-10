// Package software is the `software` module: installed-software inventory
// with allow/deny policy. Owned by the patch lane.
//
// It also handles INSTALL_SOFTWARE and UNINSTALL_SOFTWARE (decision 4,
// install.go): signed catalogue packages only, fixed argument lists only,
// reported asynchronously. Each inventory run lists
// installed software, diffs it against the previous run kept in StateDir,
// and emits a `policy_drift` event for each newly installed item that
// policy denies or does not approve. The first run, and the first run
// after a policy change, evaluate everything installed.
package software

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

const (
	stateFile = "inventory.json"
	// maxDriftEvents caps policy_drift events per run; the rest are
	// counted in one summary event.
	maxDriftEvents = 50
	// maxItems guards against a runaway provider.
	maxItems    = 50000
	budgetRetry = 10 * time.Minute
)

// Config is the `software` policy section (see
// docs/agent/proposals/patch-policy.md).
type Config struct {
	// IntervalMinutes between inventories (±20% jitter). Default 720,
	// minimum 60, maximum 10080.
	IntervalMinutes int `json:"interval_minutes"`
	// Allow lists approved product names (case-insensitive, "*" wildcard).
	// When Allow and AllowPublishers are both empty, nothing is
	// "unapproved"; only Deny applies.
	Allow []string `json:"allow"`
	// AllowPublishers approves every product from a matching publisher.
	AllowPublishers []string `json:"allow_publishers"`
	// Deny lists forbidden product names; a deny match wins over allow.
	// INSTALL_SOFTWARE checks it against both the manifest's product name
	// and the MSI's own ProductName.
	Deny []string `json:"deny"`
	// RequireSignedPackages refuses INSTALL_SOFTWARE for a package with no
	// Authenticode signature. Absent means true. An invalid signature is
	// refused whatever this says (security review SR-08).
	RequireSignedPackages *bool `json:"require_signed_packages,omitempty"`
	// AllowedPublishers lists the signers whose packages INSTALL_SOFTWARE
	// may install (security review SR2-07). Empty refuses every install.
	// Entries: "cn:<exact CN>", "sha256:<leaf certificate SHA-256>",
	// "ca-sha256:<SHA-256 of an intermediate or root in the verified
	// chain>", or a plain string, which is an exact CN. The internal CA
	// deployment pins the company's issuing CA with ca-sha256.
	AllowedPublishers []string `json:"allowed_publishers,omitempty"`
}

// Module is the software inventory capability.
type Module struct {
	// Providers overrides platform detection (tests).
	Providers []Provider
	Runner    runner.Runner
	Now       func() time.Time
	// FirstDelay before the first inventory; zero means random 1–5 min.
	FirstDelay time.Duration
	// Packages overrides how signed packages are obtained (tests); by
	// default the runtime's module.SoftwarePackages capability is used.
	Packages PackageFetcher
	// Checker reads a package's signer and MSI properties; nil means the
	// platform implementation (Windows only; elsewhere it refuses).
	Checker PackageChecker
	// GOOS overrides the platform for install planning (tests).
	GOOS string
	// BudgetPoll is how often a waiting command re-checks rt.Budget();
	// zero means 30 s.
	BudgetPoll time.Duration

	mu       sync.Mutex
	cfg      Config
	cfgHash  string
	interval time.Duration
	provider Provider
	health   module.Health
	done     chan struct{}
	opMu     sync.Mutex
	// recMu serialises installs.json: every read, and every load-modify-
	// save, so concurrent commands never lose a record and a read never
	// overlaps the atomic replace (which fails on Windows).
	recMu    sync.Mutex
	rt       module.Runtime
	ctx      context.Context
	stopLoop context.CancelFunc
	job      *swJob
	jobs     sync.WaitGroup
}

// New returns a software module for this platform.
func New() *Module { return &Module{} }

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
)

func (m *Module) Name() string { return "software" }

func (m *Module) candidates() []Provider {
	if m.Providers != nil {
		return m.Providers
	}
	r := m.Runner
	if r == nil {
		r = runner.Exec{}
	}
	return platformProviders(r)
}

func pick(ps []Provider) (Provider, error) {
	var reasons []string
	for _, p := range ps {
		if err := p.Available(); err != nil {
			reasons = append(reasons, p.Name()+": "+err.Error())
			continue
		}
		return p, nil
	}
	if len(reasons) == 0 {
		return nil, errors.New("no software inventory provider for this platform")
	}
	return nil, errors.New("no usable software inventory provider (" + strings.Join(reasons, "; ") + ")")
}

func (m *Module) Supported() error {
	_, err := pick(m.candidates())
	return err
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *Module) setHealth(s module.HealthState, d string) {
	m.mu.Lock()
	m.health = module.Health{State: s, Detail: d, Since: time.Now().UTC()}
	m.mu.Unlock()
}

func (m *Module) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// ApplyPolicy implements module.PolicyConsumer. Invalid sections are
// rejected and the previous policy stays.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	cfg := Config{IntervalMinutes: 720}
	if len(section) > 0 && string(section) != "null" {
		if err := json.Unmarshal(section, &cfg); err != nil {
			return fmt.Errorf("software policy: %w", err)
		}
	}
	switch {
	case cfg.IntervalMinutes == 0:
		cfg.IntervalMinutes = 720
	case cfg.IntervalMinutes < 60:
		cfg.IntervalMinutes = 60
	case cfg.IntervalMinutes > 10080:
		cfg.IntervalMinutes = 10080
	}
	for _, list := range [][]string{cfg.Allow, cfg.AllowPublishers, cfg.Deny, cfg.AllowedPublishers} {
		for _, p := range list {
			if strings.TrimSpace(p) == "" || len(p) > 256 || strings.ContainsAny(p, "\x00\r\n") {
				return fmt.Errorf("software policy: invalid pattern %q", p)
			}
		}
	}
	if _, err := parsePublishers(cfg.AllowedPublishers); err != nil {
		return fmt.Errorf("software policy: %w", err)
	}
	norm, _ := json.Marshal(struct {
		A, P, D []string
	}{lowerSorted(cfg.Allow), lowerSorted(cfg.AllowPublishers), lowerSorted(cfg.Deny)})
	sum := sha256.Sum256(norm)
	m.mu.Lock()
	m.cfg, m.cfgHash = cfg, hex.EncodeToString(sum[:8])
	m.interval = time.Duration(cfg.IntervalMinutes) * time.Minute
	m.mu.Unlock()
	return nil
}

func lowerSorted(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(strings.TrimSpace(s))
	}
	sort.Strings(out)
	return out
}

func (m *Module) policy() (Config, string, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.interval == 0 {
		m.mu.Unlock()
		_ = m.ApplyPolicy(nil)
		m.mu.Lock()
	}
	return m.cfg, m.cfgHash, m.interval
}

// Start implements module.Module.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	p, err := pick(m.candidates())
	if err != nil {
		return err
	}
	ctx, stopLoop := context.WithCancel(ctx)
	m.mu.Lock()
	m.provider = p
	m.done = make(chan struct{})
	m.rt, m.ctx, m.stopLoop = rt, ctx, stopLoop
	m.mu.Unlock()
	m.setHealth(module.Healthy, "")
	delay := m.FirstDelay
	if delay == 0 {
		delay = time.Minute + time.Duration(rand.Int63n(int64(4*time.Minute)))
	}
	go func() {
		defer close(m.done)
		for {
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			if !rt.Budget().Allow() {
				delay = budgetRetry
				continue
			}
			_ = m.RunOnce(ctx, rt)
			_, _, iv := m.policy()
			delay = jitter(iv)
		}
	}()
	return nil
}

// Stop cancels a running install or uninstall (it completes as Failed with
// the detail "agent stopping") and the inventory loop, and waits for both
// up to ctx.
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	j, stopLoop, done := m.job, m.stopLoop, m.done
	m.mu.Unlock()
	if j != nil {
		j.cancel()
	}
	if stopLoop != nil {
		stopLoop()
	}
	wait := make(chan struct{})
	go func() { m.jobs.Wait(); close(wait) }()
	select {
	case <-wait:
	case <-ctx.Done():
		if j != nil {
			m.complete(j, stopping(j.c.Params["softwareId"]))
		}
		return nil
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	return nil
}

func jitter(d time.Duration) time.Duration {
	span := float64(d) * 0.2
	return time.Duration(float64(d) - span + rand.Float64()*2*span)
}

type snapshot struct {
	CollectedAt time.Time `json:"collected_at"`
	Provider    string    `json:"provider"`
	PolicyHash  string    `json:"policy_hash"`
	Items       []Item    `json:"items"`
}

// Diff is the change between two inventories.
type Diff struct {
	Added, Removed, Changed []Item
}

// DiffItems compares two inventories by Item.Key; Changed holds the new
// version of items whose version differs.
func DiffItems(prev, cur []Item) Diff {
	old := map[string]Item{}
	for _, i := range prev {
		old[i.Key()] = i
	}
	var d Diff
	seen := map[string]bool{}
	for _, i := range cur {
		k := i.Key()
		seen[k] = true
		o, ok := old[k]
		switch {
		case !ok:
			d.Added = append(d.Added, i)
		case o.Version != i.Version:
			d.Changed = append(d.Changed, i)
		}
	}
	for _, i := range prev {
		if !seen[i.Key()] {
			d.Removed = append(d.Removed, i)
		}
	}
	return d
}

// RunOnce takes one inventory, diffs it and emits drift events.
func (m *Module) RunOnce(ctx context.Context, rt module.Runtime) error {
	m.mu.Lock()
	p := m.provider
	m.mu.Unlock()
	if p == nil {
		return errors.New("software module not started")
	}
	cfg, hash, _ := m.policy()
	m.opMu.Lock()
	items, err := p.List(ctx)
	m.opMu.Unlock()
	if err != nil {
		m.setHealth(module.Degraded, "inventory: "+err.Error())
		return err
	}
	items = uniq(items)
	if len(items) > maxItems {
		items = items[:maxItems]
	}

	prev, _ := loadSnapshot(rt.StateDir())
	var evaluate []Item
	change := "added"
	if prev == nil || prev.Provider != p.Name() || prev.PolicyHash != hash {
		evaluate, change = items, "present" // baseline: evaluate everything
	} else {
		evaluate = DiffItems(prev.Items, items).Added
	}

	now := m.now().UTC()
	emitted, suppressed := 0, 0
	for _, it := range evaluate {
		verdict, pattern := judge(cfg, it)
		if verdict == "" {
			continue
		}
		if emitted >= maxDriftEvents {
			suppressed++
			continue
		}
		emitted++
		sev, rule, desc := events.SevMedium, "software.unapproved", "Unapproved software installed: "+it.Name
		if verdict == "denied" {
			sev, rule, desc = events.SevHigh, "software.denied", "Denied software installed: "+it.Name
		}
		raw := map[string]interface{}{
			"kind": "software", "change": change, "verdict": verdict, "name": it.Name,
			"version": it.Version, "publisher": it.Publisher, "source": it.Source,
		}
		if pattern != "" {
			raw["matched"] = pattern
		}
		if it.Scope != "" {
			raw["scope"] = it.Scope
		}
		ev := events.Event{Type: events.PolicyDrift, Severity: sev, OccurredAt: now,
			Rule: &events.Rule{ID: rule, Description: desc}, Raw: raw}
		if it.Path != "" {
			ev.File = &events.File{Path: it.Path}
		}
		_ = rt.Emit(ev)
	}
	if suppressed > 0 {
		_ = rt.Emit(events.Event{Type: events.PolicyDrift, Severity: events.SevMedium, OccurredAt: now,
			Rule: &events.Rule{ID: "software.summary", Description: fmt.Sprintf("%d more software policy violations not listed", suppressed)},
			Raw:  map[string]interface{}{"kind": "software", "suppressed": suppressed, "change": change}})
	}

	if err := saveSnapshot(rt.StateDir(), &snapshot{CollectedAt: now, Provider: p.Name(), PolicyHash: hash, Items: items}); err != nil {
		rt.Logger().Printf("software: persisting inventory: %v", err)
	}
	m.setHealth(module.Healthy, fmt.Sprintf("%d items", len(items)))
	return nil
}

func uniq(items []Item) []Item {
	seen := map[string]bool{}
	out := items[:0:0]
	for _, i := range items {
		if !seen[i.Key()] {
			seen[i.Key()] = true
			out = append(out, i)
		}
	}
	return out
}

// judge returns "denied", "unapproved" or "" and the matching pattern.
func judge(cfg Config, it Item) (string, string) {
	for _, p := range cfg.Deny {
		if Match(p, it.Name) {
			return "denied", p
		}
	}
	if len(cfg.Allow) == 0 && len(cfg.AllowPublishers) == 0 {
		return "", ""
	}
	for _, p := range cfg.Allow {
		if Match(p, it.Name) {
			return "", ""
		}
	}
	for _, p := range cfg.AllowPublishers {
		if it.Publisher != "" && Match(p, it.Publisher) {
			return "", ""
		}
	}
	return "unapproved", ""
}

// Match is a case-insensitive glob where "*" matches any run of characters
// and every other character is literal.
func Match(pattern, s string) bool {
	p, t := strings.ToLower(strings.TrimSpace(pattern)), strings.ToLower(strings.TrimSpace(s))
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == t
	}
	if !strings.HasPrefix(t, parts[0]) {
		return false
	}
	t = t[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(t, mid)
		if i < 0 {
			return false
		}
		t = t[i+len(mid):]
	}
	return strings.HasSuffix(t, last)
}

func loadSnapshot(dir string) (*snapshot, error) {
	if dir == "" {
		return nil, errors.New("no state dir")
	}
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return nil, err
	}
	var s snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func saveSnapshot(dir string, s *snapshot) error {
	if dir == "" {
		return nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, stateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, stateFile))
}
