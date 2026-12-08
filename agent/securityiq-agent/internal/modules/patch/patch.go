// Package patch is the `patch` module: OS update assessment and
// INSTALL_PATCHES execution inside maintenance windows. Owned by the patch
// lane. It replaces ManageEngine Endpoint Central / AWX patch playbooks.
//
// Assessment is read-only and runs on a jittered schedule from policy. Each
// run emits one `patch_status` event summarising missing updates. Installs
// happen only inside INSTALL_PATCHES (a verified, approved command), only
// for ids in the latest assessment that policy allows, only inside a
// maintenance window, and never reboot unless policy says
// "if_required_in_window".
//
// Platforms: Windows Update Agent (wua.go + wua.ps1), apt and dnf (Linux),
// softwareupdate (macOS). All processes start through the runner package.
package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

const (
	// maxListed caps the per-update list in patch_status raw and outputs.
	maxListed = 200
	// maxIDsPerCommand caps one INSTALL_PATCHES.
	maxIDsPerCommand = 200
	// staleAfter: an older assessment is refreshed before an install.
	staleAfter = 24 * time.Hour
	// budgetRetry is the delay after the governor refuses optional work.
	budgetRetry = 10 * time.Minute
	stateFile   = "assessment.json"
)

// Module is the patch capability.
type Module struct {
	// Providers overrides platform detection (tests). The first available
	// provider is used.
	Providers []Provider
	// Runner overrides the exec runner used by platform providers.
	Runner runner.Runner
	// Now overrides the clock (tests).
	Now func() time.Time
	// FirstDelay is the delay before the first scheduled assessment; zero
	// means a random 30 s – 3 min so a fleet restart does not stampede.
	FirstDelay time.Duration

	mu       sync.Mutex
	pol      *policy
	provider Provider
	last     *Assessment
	health   module.Health
	rt       module.Runtime
	ctx      context.Context
	kick     chan struct{}
	done     chan struct{}

	opMu       sync.Mutex // serialises provider operations (package managers lock)
	installing atomic.Bool
	jobs       sync.WaitGroup
}

// New returns a patch module for this platform.
func New() *Module { return &Module{} }

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
)

// Assessment is the latest list of missing updates, persisted in StateDir.
type Assessment struct {
	AssessedAt    time.Time `json:"assessed_at"`
	Provider      string    `json:"provider"`
	Updates       []Update  `json:"updates"`
	RebootPending bool      `json:"reboot_pending"`
}

func (m *Module) Name() string { return "patch" }

func (m *Module) runner() runner.Runner {
	if m.Runner != nil {
		return m.Runner
	}
	return runner.Exec{}
}

func (m *Module) candidates(dir string) []Provider {
	if m.Providers != nil {
		return m.Providers
	}
	return platformProviders(m.runner(), dir)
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
		return nil, errors.New("no patch provider for this platform")
	}
	return nil, errors.New("no usable patch provider (" + strings.Join(reasons, "; ") + ")")
}

// Supported implements module.Module.
func (m *Module) Supported() error {
	_, err := pick(m.candidates(""))
	return err
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *Module) setHealth(s module.HealthState, detail string) {
	m.mu.Lock()
	m.health = module.Health{State: s, Detail: detail, Since: time.Now().UTC()}
	m.mu.Unlock()
}

func (m *Module) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// ApplyPolicy implements module.PolicyConsumer. An invalid section is
// rejected and the previous policy stays in force.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	p, err := parsePolicy(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.pol = p
	m.mu.Unlock()
	return nil
}

func (m *Module) policy() *policy {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pol == nil {
		p, _ := parsePolicy(nil)
		m.pol = p
	}
	return m.pol
}

// Start implements module.Module.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	ps := m.candidates(rt.StateDir())
	prov, err := pick(ps)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.rt, m.ctx, m.provider = rt, ctx, prov
	m.kick = make(chan struct{}, 1)
	m.done = make(chan struct{})
	m.mu.Unlock()
	m.loadState(rt)
	m.setHealth(module.Healthy, "")

	delay := m.FirstDelay
	if delay == 0 {
		delay = 30*time.Second + time.Duration(rand.Int63n(int64(150*time.Second)))
	}
	go m.loop(ctx, rt, delay)
	return nil
}

func (m *Module) loop(ctx context.Context, rt module.Runtime, delay time.Duration) {
	defer close(m.done)
	for {
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-m.kick:
			t.Stop()
		case <-t.C:
		}
		if !rt.Budget().Allow() {
			delay = budgetRetry
			continue
		}
		_, _ = m.Assess(ctx, "scheduled")
		delay = jitter(m.policy().interval)
	}
}

// Stop implements module.Module: waits for the loop, and for a running
// install job up to ctx (an install is never killed by Stop itself; the
// agent's context cancellation bounds it).
func (m *Module) Stop(ctx context.Context) error {
	if m.done != nil {
		select {
		case <-m.done:
		case <-ctx.Done():
			return nil
		}
	}
	wait := make(chan struct{})
	go func() { m.jobs.Wait(); close(wait) }()
	select {
	case <-wait:
	case <-ctx.Done():
	}
	return nil
}

// Trigger requests an assessment now.
func (m *Module) Trigger() {
	if m.kick == nil {
		return
	}
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func jitter(d time.Duration) time.Duration {
	span := float64(d) * 0.2
	return time.Duration(float64(d) - span + rand.Float64()*2*span)
}

// Assess runs one assessment, stores and persists it, and emits patch_status.
func (m *Module) Assess(ctx context.Context, reason string) (*Assessment, error) {
	m.mu.Lock()
	prov, rt := m.provider, m.rt
	m.mu.Unlock()
	if prov == nil || rt == nil {
		return nil, errors.New("patch module not started")
	}
	m.opMu.Lock()
	ups, err := prov.Assess(ctx)
	var pending bool
	if err == nil {
		pending, _ = prov.RebootPending(ctx) // advisory; an error means unknown
	}
	m.opMu.Unlock()
	if err != nil {
		m.setHealth(module.Degraded, "assessment: "+err.Error())
		_ = rt.Emit(events.Event{
			Type: events.PatchStatus, Severity: events.SevLow, OccurredAt: m.now().UTC(),
			Raw: map[string]interface{}{"kind": "assessment_failed", "reason": reason, "provider": prov.Name(), "error": err.Error()},
		})
		return nil, err
	}
	if ups == nil {
		ups = []Update{}
	}
	a := &Assessment{AssessedAt: m.now().UTC(), Provider: prov.Name(), Updates: ups, RebootPending: pending}
	m.mu.Lock()
	m.last = a
	m.mu.Unlock()
	if err := m.saveState(rt, a); err != nil {
		rt.Logger().Printf("patch: persisting assessment: %v", err)
	}
	m.setHealth(module.Healthy, "")
	m.emitAssessment(rt, a, reason)
	return a, nil
}

func (m *Module) emitAssessment(rt module.Runtime, a *Assessment, reason string) {
	pol := m.policy()
	sev := events.SevInfo
	byClass := map[string]interface{}{}
	bySev := map[string]interface{}{}
	eligible := 0
	list := make([]interface{}, 0, minInt(len(a.Updates), maxListed))
	for i, u := range a.Updates {
		sev = maxSeverity(sev, u.Severity)
		byClass[string(u.Classification)] = intOf(byClass[string(u.Classification)]) + 1
		bySev[string(u.Severity)] = intOf(bySev[string(u.Severity)]) + 1
		ok, _ := pol.approve(u)
		if ok {
			eligible++
		}
		if i < maxListed {
			list = append(list, updateRaw(u, ok))
		}
	}
	_ = rt.Emit(events.Event{
		Type: events.PatchStatus, Severity: sev, OccurredAt: a.AssessedAt,
		Raw: map[string]interface{}{
			"kind": "assessment", "reason": reason, "provider": a.Provider,
			"assessed_at": a.AssessedAt.Format(time.RFC3339), "missing_total": len(a.Updates),
			"eligible_total": eligible, "by_classification": byClass, "by_severity": bySev,
			"reboot_pending": a.RebootPending, "updates": list, "truncated": len(a.Updates) > maxListed,
		},
	})
}

func updateRaw(u Update, eligible bool) map[string]interface{} {
	r := map[string]interface{}{
		"id": u.ID, "name": u.Name, "title": u.Title, "classification": string(u.Classification),
		"severity": string(u.Severity), "eligible": eligible,
	}
	if u.Version != "" {
		r["version"] = u.Version
	}
	if u.CurrentVersion != "" {
		r["current_version"] = u.CurrentVersion
	}
	if u.VendorSeverity != "" {
		r["vendor_severity"] = u.VendorSeverity
	}
	if len(u.Advisories) > 0 {
		adv := make([]interface{}, len(u.Advisories))
		for i, a := range u.Advisories {
			adv[i] = a
		}
		r["advisories"] = adv
	}
	if u.RebootRequired {
		r["reboot_required"] = true
	}
	if u.SizeBytes > 0 {
		r["size_bytes"] = u.SizeBytes
	}
	if u.Ambiguous {
		r["ambiguous"] = true
	}
	return r
}

func intOf(v interface{}) int {
	n, _ := v.(int)
	return n
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Latest returns the most recent assessment, or nil.
func (m *Module) Latest() *Assessment {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last
}

func (m *Module) saveState(rt module.Runtime, a *Assessment) error {
	dir := rt.StateDir()
	if dir == "" {
		return nil
	}
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, stateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, stateFile))
}

// loadState restores the persisted assessment if it came from the same
// provider and every id is well-formed; anything else is ignored.
func (m *Module) loadState(rt module.Runtime) {
	dir := rt.StateDir()
	if dir == "" {
		return
	}
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return
	}
	var a Assessment
	if json.Unmarshal(b, &a) != nil || a.Provider != m.provider.Name() {
		return
	}
	for _, u := range a.Updates {
		if !ValidID(u.ID) {
			return
		}
	}
	m.mu.Lock()
	m.last = &a
	m.mu.Unlock()
}

// Handles implements module.CommandHandler.
func (m *Module) Handles() []command.Type { return []command.Type{command.InstallPatches} }

// parseIDs splits and re-validates the patchIds parameter.
func parseIDs(s string) ([]string, error) {
	if s == "" {
		return nil, errors.New("patchIds is empty")
	}
	seen := map[string]bool{}
	var ids []string
	for _, id := range strings.Split(s, ",") {
		if !ValidID(id) {
			return nil, fmt.Errorf("%q is not a catalogue id", id)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) > maxIDsPerCommand {
		return nil, fmt.Errorf("%d ids exceeds the limit of %d per command", len(ids), maxIDsPerCommand)
	}
	return ids, nil
}

// Execute implements module.CommandHandler for INSTALL_PATCHES.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: m.Name()}
	fail := func(detail string, out map[string]interface{}) command.Result {
		res.Status, res.Detail, res.Output, res.FinishedAt = command.Failed, detail, out, time.Now().UTC()
		return res
	}
	if c.Type != command.InstallPatches {
		res.Status, res.Detail, res.FinishedAt = command.Unsupported, "patch module does not handle "+string(c.Type), time.Now().UTC()
		return res
	}
	m.mu.Lock()
	prov, rt, mctx := m.provider, m.rt, m.ctx
	m.mu.Unlock()
	if prov == nil || rt == nil {
		return fail("patch module is not running", nil)
	}
	ids, err := parseIDs(c.Params["patchIds"])
	if err != nil {
		return fail(err.Error(), nil)
	}
	pol := m.policy()
	now := m.now()
	open, closes := pol.inWindow(now)
	if !open {
		out := map[string]interface{}{"reason": "outside_maintenance_window"}
		detail := "outside maintenance window: no window is configured in the patch policy"
		if next := pol.nextWindow(now); !next.IsZero() {
			out["next_window"] = next.UTC().Format(time.RFC3339)
			detail = "outside maintenance window; next window opens " + next.Format(time.RFC3339)
		}
		return fail(detail, out)
	}
	if !m.installing.CompareAndSwap(false, true) {
		return fail("another INSTALL_PATCHES is still running on this device", map[string]interface{}{"reason": "busy"})
	}
	release := true
	defer func() {
		if release {
			m.installing.Store(false)
		}
	}()

	a := m.Latest()
	if a == nil || now.Sub(a.AssessedAt) > staleAfter || a.Provider != prov.Name() {
		if a, err = m.Assess(ctx, "pre_install"); err != nil {
			return fail("cannot assess before install: "+err.Error(), nil)
		}
	}

	// Plan: every id must be in the latest assessment and allowed by policy.
	byID := map[string]Update{}
	for _, u := range a.Updates {
		byID[u.ID] = u
	}
	var plan []Update
	var outcomes []Outcome
	refused := 0
	for _, id := range ids {
		u, ok := byID[id]
		if !ok {
			outcomes = append(outcomes, Outcome{ID: id, Status: OutNotMissing, Detail: "not missing on this device in the latest assessment"})
			continue
		}
		if ok, why := pol.approve(u); !ok {
			refused++
			outcomes = append(outcomes, Outcome{ID: id, Status: OutRefused, Detail: why})
			continue
		}
		plan = append(plan, u)
	}
	base := map[string]interface{}{"provider": prov.Name(), "dry_run": pol.cfg.DryRun, "assessed_at": a.AssessedAt.Format(time.RFC3339)}
	if refused > 0 {
		// Fail closed: install nothing if any requested id is not permitted.
		base["outcomes"] = outcomesRaw(outcomes)
		return fail(fmt.Sprintf("refused: %d of %d ids are not permitted by the device patch policy; nothing was installed", refused, len(ids)), base)
	}
	if len(plan) == 0 {
		base["outcomes"] = outcomesRaw(outcomes)
		res.Status, res.Detail, res.Output, res.FinishedAt = command.Succeeded, "nothing to install: no requested id is missing", base, time.Now().UTC()
		return res
	}

	// The install runs on the module's context, not the command's: a
	// package manager must never be killed because a command deadline
	// passed. The handler waits for it as long as the command allows.
	if mctx == nil {
		mctx = context.Background()
	}
	done := make(chan command.Result, 1)
	release = false
	m.jobs.Add(1)
	go func() {
		defer m.jobs.Done()
		defer m.installing.Store(false)
		done <- m.runInstall(mctx, rt, prov, pol, c, plan, outcomes, closes, base)
	}()

	wait := ctx
	if dl, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		wait, cancel = context.WithDeadline(context.Background(), dl.Add(-5*time.Second))
		defer cancel()
	}
	select {
	case r := <-done:
		return r
	case <-wait.Done():
		base["state"] = "running"
		return fail("install is still running past the command deadline; its outcome will arrive as a patch_status event with this command_id", base)
	}
}

func (m *Module) runInstall(ctx context.Context, rt module.Runtime, prov Provider, pol *policy, c command.Command,
	plan []Update, outcomes []Outcome, closes time.Time, base map[string]interface{}) command.Result {
	dry := pol.cfg.DryRun
	ictx, cancel := context.WithTimeout(ctx, pol.timeout)
	m.opMu.Lock()
	got, err := prov.Install(ictx, plan, dry)
	m.opMu.Unlock()
	cancel()
	if err != nil {
		got = nil
		for _, u := range plan {
			got = append(got, Outcome{ID: u.ID, Status: OutFailed, Detail: err.Error()})
		}
	}

	// Re-assess after a real install; it also verifies outcomes the provider
	// could not attribute per update.
	if !dry {
		actx, acancel := context.WithTimeout(ctx, 30*time.Minute)
		after, aerr := m.Assess(actx, "post_install")
		acancel()
		still := map[string]bool{}
		if after != nil {
			for _, u := range after.Updates {
				still[u.ID] = true
			}
		}
		for i := range got {
			if got[i].Status != outUnknown {
				continue
			}
			switch {
			case aerr != nil:
				got[i].Status, got[i].Detail = OutFailed, strings.TrimSpace(got[i].Detail+" (could not verify: "+aerr.Error()+")")
			case still[got[i].ID]:
				got[i].Status = OutFailed
				if got[i].Detail == "" {
					got[i].Detail = "still missing after install"
				}
			default:
				got[i].Status, got[i].Detail = OutInstalled, ""
			}
		}
	}
	outcomes = append(outcomes, got...)

	sevOf := map[string]events.Severity{}
	for _, u := range plan {
		sevOf[u.ID] = u.Severity
	}
	failed, needReboot := 0, false
	evSev := events.SevInfo
	for _, o := range outcomes {
		switch o.Status {
		case OutFailed:
			failed++
			evSev = maxSeverity(evSev, sevOf[o.ID])
		case OutInstalled:
			needReboot = needReboot || o.RebootRequired
		}
	}
	if !dry {
		if p, err := prov.RebootPending(ctx); err == nil && p {
			needReboot = true
		}
	}

	rebootScheduled, rebootNote := false, ""
	switch {
	case dry || !needReboot:
	case pol.cfg.Reboot != RebootIfRequiredInWn:
		rebootNote = "reboot required; policy does not allow the agent to reboot"
	default:
		if open, _ := pol.inWindow(m.now()); !open {
			rebootNote = "reboot required; maintenance window closed before install finished"
		} else if err := prov.Reboot(ctx); err != nil {
			rebootNote = "reboot required; scheduling it failed: " + err.Error()
		} else {
			rebootScheduled, rebootNote = true, "reboot scheduled in 5 minutes"
		}
	}

	base["outcomes"] = outcomesRaw(outcomes)
	base["reboot_required"] = needReboot && !dry
	base["reboot_scheduled"] = rebootScheduled
	base["window_closes"] = closes.UTC().Format(time.RFC3339)
	if rebootNote != "" {
		base["reboot_note"] = rebootNote
	}
	raw := map[string]interface{}{"kind": "install", "failed": failed, "requested": len(outcomes)}
	for k, v := range base {
		raw[k] = v
	}
	_ = rt.Emit(events.Event{Type: events.PatchStatus, Severity: evSev, OccurredAt: m.now().UTC(), CommandID: c.ID, Raw: raw})

	res := command.Result{CommandID: c.ID, Type: c.Type, Module: m.Name(), Output: base, FinishedAt: time.Now().UTC()}
	verb := "installed"
	if dry {
		verb = "simulated (dry run)"
	}
	if failed > 0 {
		res.Status, res.Detail = command.Failed, fmt.Sprintf("%d of %d updates failed", failed, len(plan))
	} else {
		res.Status, res.Detail = command.Succeeded, fmt.Sprintf("%d updates %s", len(plan), verb)
	}
	if rebootNote != "" {
		res.Detail += "; " + rebootNote
	}
	return res
}

func outcomesRaw(list []Outcome) []interface{} {
	sort.SliceStable(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	out := make([]interface{}, 0, minInt(len(list), maxListed))
	for i, o := range list {
		if i >= maxListed {
			break
		}
		r := map[string]interface{}{"id": o.ID, "status": o.Status}
		if o.Detail != "" {
			r["detail"] = o.Detail
		}
		if o.RebootRequired {
			r["reboot_required"] = true
		}
		out = append(out, r)
	}
	return out
}
