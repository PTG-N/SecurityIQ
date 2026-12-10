// Package collect is the agent's "collect" module. It replaces osquery for
// approved queries and Velociraptor for forensic artefact collection, without
// either tool's generic execution surface:
//
//   - RUN_APPROVED_QUERY {queryId}: the id names a built-in Go collector.
//     There is no SQL. Rows come back in command.Result.Output, capped by
//     count and bytes.
//   - COLLECT_ARTEFACT {artefactId}: the id names a built-in bundle of
//     collectors. The module answers Accepted, writes a size-capped JSON
//     bundle under its state directory and completes the command with a
//     summary (row counts, size, SHA-256, excerpt). Where the Runtime has
//     the module.ArtefactUploads capability the bundle is then uploaded,
//     retried until the command deadline, and deleted once it has a ref
//     (upload.go).
//   - The signed query catalogue (ARTIFACT_KIND_QUERY_CATALOGUE) can only
//     enable or disable built-in ids, set row limits and set schedules.
//     Scheduled queries emit inventory_change events for rows added, removed
//     or changed since the previous run.
//
// Every process the module starts is one of a fixed set of invocations
// compiled into the agent (runner.go).
package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name.
const Name = "collect"

var (
	_ module.Module         = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
)

const (
	queryTimeout       = 2 * time.Minute
	maxArtefactTimeout = 10 * time.Minute
	minArtefactTimeout = 30 * time.Second
)

// Module is the collect capability.
type Module struct {
	// Runner starts the fixed invocations; tests inject a fake.
	Runner Runner
	// Collectors overrides the platform collectors (tests only).
	Collectors map[string]collectorFunc
	// CatalogueDir overrides where the installed catalogue is read from.
	CatalogueDir string
	// Now overrides the clock (tests only).
	Now func() time.Time
	// Tick is how often schedules and the catalogue are checked (default 1m).
	Tick time.Duration
	// FirstDelay is the minimum wait before the first scheduled run.
	FirstDelay time.Duration
	// UploadRetry is the upload retry tick and first backoff (default 30s).
	UploadRetry time.Duration

	mu       sync.Mutex
	rt       module.Runtime
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	pol      *Policy
	set      *settings
	catStamp string
	health   module.Health
	busy     chan struct{} // one artefact collection at a time
	started  time.Time
	schedMu  sync.Mutex // one scheduled run at a time
	lastRuns map[string]time.Time

	uploader module.ArtefactUploads // nil when the Runtime lacks it
	upMu     sync.Mutex             // guards uploads and upKick
	uploads  *uploadState
	upKick   chan struct{}
}

// New returns the module with the production runner and collectors.
func New() *Module {
	p, _ := ParsePolicy(nil)
	return &Module{Runner: execRunner{}, pol: p, set: defaultSettings(), busy: make(chan struct{}, 1),
		Tick: time.Minute, FirstDelay: 2 * time.Minute,
		health: module.Health{State: module.Degraded, Detail: "not started", Since: time.Now().UTC()}}
}

func (m *Module) Name() string { return Name }

// Supported reports unsupported where no collector exists for this OS.
func (m *Module) Supported() error {
	if len(m.collectors()) == 0 {
		return fmt.Errorf("collect has no collectors on %s", runtime.GOOS)
	}
	return nil
}

// Handles implements module.CommandHandler.
func (m *Module) Handles() []command.Type {
	return []command.Type{command.RunApprovedQuery, command.CollectArtefact}
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *Module) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Module) collectors() map[string]collectorFunc {
	if m.Collectors != nil {
		return m.Collectors
	}
	return collectors()
}

func (m *Module) runner() Runner {
	if m.Runner == nil {
		return execRunner{}
	}
	return m.Runner
}

func (m *Module) setHealth(s module.HealthState, d string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.health.State != s || m.health.Detail != d {
		m.health = module.Health{State: s, Detail: d, Since: m.now().UTC()}
	}
}

// refreshHealth derives health from policy and catalogue state.
func (m *Module) refreshHealth() {
	m.mu.Lock()
	pol, set, rt := m.pol, m.set, m.rt
	m.mu.Unlock()
	switch {
	case rt == nil:
		return
	case !pol.enabled():
		m.setHealth(module.Disabled, "disabled by policy")
	case len(set.Notes) > 0:
		m.setHealth(module.Degraded, strings.Join(set.Notes, "; "))
	default:
		m.setHealth(module.Healthy, fmt.Sprintf("%s; %d queries, %d artefacts on %s", set.Source,
			len(SupportedQueriesOf(m.collectors())), len(SupportedArtefactsOf(m.collectors())), runtime.GOOS))
	}
}

// ApplyPolicy validates and installs the section; on error the previous
// policy stays in force.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	p, err := ParsePolicy(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.pol = p
	m.mu.Unlock()
	m.refreshHealth()
	return nil
}

func (m *Module) policy() *Policy {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pol
}

func (m *Module) catDir() string {
	if m.CatalogueDir != "" {
		return m.CatalogueDir
	}
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	if rt == nil {
		return ""
	}
	return catalogueDir(rt.StateDir())
}

// reloadCatalogue re-reads the catalogue when its file changed.
func (m *Module) reloadCatalogue() *settings {
	dir := m.catDir()
	stamp := ""
	if fi, err := os.Stat(filepath.Join(dir, "current")); err == nil {
		stamp = fmt.Sprintf("%d/%d", fi.Size(), fi.ModTime().UnixNano())
	}
	m.mu.Lock()
	if m.set != nil && stamp == m.catStamp && stamp != "" {
		s := m.set
		m.mu.Unlock()
		return s
	}
	m.mu.Unlock()
	s := defaultSettings()
	if dir != "" {
		s = loadSettings(dir)
	}
	m.mu.Lock()
	m.set, m.catStamp = s, stamp
	m.mu.Unlock()
	m.refreshHealth()
	return s
}

// Start loads the catalogue and begins the schedule loop.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	if rt == nil || rt.StateDir() == "" {
		return errors.New("collect needs a state directory")
	}
	if err := os.MkdirAll(rt.StateDir(), 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.rt, m.ctx, m.cancel, m.started = rt, ctx, cancel, m.now()
	if m.busy == nil {
		m.busy = make(chan struct{}, 1)
	}
	if m.pol == nil {
		m.pol, _ = ParsePolicy(nil)
	}
	m.mu.Unlock()
	m.reloadCatalogue()
	m.refreshHealth()
	// Clear out leftovers and over-quota bundles from an earlier run.
	p := m.policy()
	_ = pruneBundles(m.bundleDir(), p.BundleKeep, int64(p.BundleTotalMB)<<20)
	m.wg.Add(1)
	go m.loop(ctx)
	m.startUploads(ctx, rt)
	return nil
}

// Stop cancels the loop and any running collection.
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	cancel := m.cancel
	m.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Module) bundleDir() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return filepath.Join(m.rt.StateDir(), "bundles")
}

func (m *Module) env(limit int) *env {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	return &env{runner: m.runner(), budget: rt.Budget(), limit: limit}
}

// Execute implements module.CommandHandler. The command has passed
// command.Verifier; its only parameter is a catalogue id, which is looked up
// in the closed lists of this package and never used for anything else.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: Name}
	finish := func(s command.Status, detail string, out map[string]interface{}) command.Result {
		res.Status, res.Detail, res.Output, res.FinishedAt = s, detail, out, m.now().UTC()
		return res
	}
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	if rt == nil {
		return finish(command.Failed, "collect module is not started", nil)
	}
	if !m.policy().enabled() {
		return finish(command.Rejected, "collect is disabled by policy", nil)
	}
	switch c.Type {
	case command.RunApprovedQuery:
		return m.runQuery(ctx, c, finish)
	case command.CollectArtefact:
		return m.collectArtefact(c, finish)
	}
	return finish(command.Rejected, "collect does not handle "+string(c.Type), nil)
}

type finishFunc func(command.Status, string, map[string]interface{}) command.Result

func (m *Module) runQuery(ctx context.Context, c command.Command, finish finishFunc) command.Result {
	id := c.Params["queryId"]
	spec, ok := lookupQuery(id)
	if !ok {
		return finish(command.Rejected, fmt.Sprintf("unknown query id %q", id), nil)
	}
	set := m.reloadCatalogue()
	cfg := set.Queries[spec.ID]
	if !cfg.Enabled {
		return finish(command.Rejected, fmt.Sprintf("query %q is disabled by the %s", spec.ID, set.Source), nil)
	}
	fn, ok := m.collectors()[spec.ID]
	if !ok {
		return finish(command.Unsupported, fmt.Sprintf("query %q is not available on %s", spec.ID, runtime.GOOS), nil)
	}
	e := m.env(cfg.MaxRows)
	if !e.allow() {
		return finish(command.Failed, "agent is over its resource budget; retry later", nil)
	}
	qctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	start := m.now()
	rows, err := safeCollect(qctx, e, fn)
	total := len(rows)
	capped, truncated := capRows(rows, cfg.MaxRows, OutputRowBytes)
	out := map[string]interface{}{
		"query_id":    spec.ID,
		"rows":        rowsToJSON(capped),
		"row_count":   len(capped),
		"total_rows":  total,
		"truncated":   truncated,
		"catalogue":   set.Source,
		"duration_ms": m.now().Sub(start).Milliseconds(),
	}
	if err != nil {
		out["error"] = capString(err.Error())
		if errors.Is(err, errUnsupported) {
			return finish(command.Unsupported, err.Error(), out)
		}
		if len(capped) == 0 {
			return finish(command.Failed, capString(err.Error()), out)
		}
	}
	return finish(command.Succeeded, fmt.Sprintf("%d rows", len(capped)), out)
}

func (m *Module) collectArtefact(c command.Command, finish finishFunc) command.Result {
	id := c.Params["artefactId"]
	spec, ok := lookupArtefact(id)
	if !ok {
		return finish(command.Rejected, fmt.Sprintf("unknown artefact id %q", id), nil)
	}
	set := m.reloadCatalogue()
	cfg := set.Artefacts[spec.ID]
	if !cfg.Enabled {
		return finish(command.Rejected, fmt.Sprintf("artefact %q is disabled by the %s", spec.ID, set.Source), nil)
	}
	cs := m.collectors()
	supported := false
	for _, s := range spec.Sections {
		if _, ok := cs[s]; ok {
			supported = true
		}
	}
	if !supported {
		return finish(command.Unsupported, fmt.Sprintf("artefact %q is not available on %s", spec.ID, runtime.GOOS), nil)
	}
	e := m.env(cfg.MaxRows)
	if !e.allow() {
		return finish(command.Failed, "agent is over its resource budget; retry later", nil)
	}
	select {
	case m.busy <- struct{}{}:
	default:
		return finish(command.Failed, "another artefact collection is running; retry later", nil)
	}
	// The server keeps an accepted COLLECT_ARTEFACT open until the
	// command's expiry, so the work must finish before then.
	timeout := maxArtefactTimeout
	if !c.ExpiresAt.IsZero() {
		if left := c.ExpiresAt.Sub(m.now()) - 15*time.Second; left < timeout {
			timeout = left
		}
	}
	if timeout < minArtefactTimeout {
		timeout = minArtefactTimeout
	}
	m.mu.Lock()
	base := m.ctx
	m.mu.Unlock()
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		// The slot is freed before the completion is reported, so whoever
		// sees the completion can start the next collection at once.
		release := sync.OnceFunc(func() { <-m.busy })
		defer release()
		ctx, cancel := context.WithTimeout(base, timeout)
		defer cancel()
		m.completeArtefact(ctx, c, spec, cfg, e, cs, release)
	}()
	return finish(command.Accepted, fmt.Sprintf("collecting %s into a bundle", spec.ID),
		map[string]interface{}{"artefact_id": spec.ID, "sections": len(spec.Sections)})
}

func (m *Module) completeArtefact(ctx context.Context, c command.Command, spec ArtefactSpec, cfg artefactCfg, e *env, cs map[string]collectorFunc, release func()) {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: Name}
	done := func(s command.Status, d string, out map[string]interface{}) {
		res.Status, res.Detail, res.Output, res.FinishedAt = s, d, out, m.now().UTC()
		release()
		rt.CompleteCommand(res)
	}
	defer func() {
		if r := recover(); r != nil {
			done(command.Failed, fmt.Sprintf("collection failed: %v", r), nil)
		}
	}()
	p := m.policy()
	maxBytes := int64(p.BundleMaxMB) << 20
	dir := m.bundleDir()
	// Make room first: the new bundle plus the kept ones stay under quota.
	_ = pruneBundles(dir, p.BundleKeep-1, int64(p.BundleTotalMB)<<20-maxBytes)
	start := m.now().UTC()
	b := &Bundle{Format: BundleFormat, BundleID: bundleName(c.ID, start), CommandID: c.ID, ArtefactID: spec.ID,
		DeviceID: rt.DeviceID(), Hostname: rt.Hostname(), Platform: runtime.GOOS, StartedAt: start}
	b.Sections = collectSections(ctx, e, cs, spec, cfg.MaxRows, int(maxBytes))
	b.FinishedAt = m.now().UTC()
	path, size, sum, err := writeBundle(dir, b, maxBytes)
	if err != nil {
		done(command.Failed, "storing bundle: "+capString(err.Error()), nil)
		return
	}
	_ = pruneBundles(dir, p.BundleKeep, int64(p.BundleTotalMB)<<20)
	rows, failed := 0, 0
	for _, s := range b.Sections {
		rows += s.RowCount
		if s.Error != "" {
			failed++
		}
	}
	status := command.Succeeded
	detail := fmt.Sprintf("bundle %s: %d rows in %d sections, %d bytes, sha256 %s", b.BundleID, rows, len(b.Sections), size, sum)
	if failed == len(b.Sections) {
		status = command.Failed
		detail = "every section failed; " + detail
	}
	// The summary goes out before the upload, so it can only say whether
	// one will be attempted. The entry is recorded first, so a crash
	// between completing and uploading still resumes on restart.
	upload := uploadFieldUnavailable
	m.mu.Lock()
	hasUploader := m.uploader != nil
	m.mu.Unlock()
	queued := false
	switch {
	case hasUploader && status != command.Succeeded:
		upload = uploadFieldSkipped
	case hasUploader:
		if queued = m.queueUpload(path, c.ID, size, sum, uploadDeadline(c.IssuedAt, start)); queued {
			upload = uploadFieldPending
		}
	}
	done(status, detail, summary(b, path, size, sum, upload))
	if queued {
		m.kickUploads()
	}
}

// SupportedQueriesOf lists the query ids a collector set implements.
func SupportedQueriesOf(cs map[string]collectorFunc) []string {
	var out []string
	for _, q := range querySpecs {
		if _, ok := cs[q.ID]; ok {
			out = append(out, q.ID)
		}
	}
	return out
}

// SupportedArtefactsOf lists the artefact ids a collector set implements.
func SupportedArtefactsOf(cs map[string]collectorFunc) []string {
	var out []string
	for _, a := range artefactSpecs {
		for _, s := range a.Sections {
			if _, ok := cs[s]; ok {
				out = append(out, a.ID)
				break
			}
		}
	}
	return out
}
