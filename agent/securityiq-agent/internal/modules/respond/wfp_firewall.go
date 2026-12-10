package respond

// WFP isolation: apply, verify, re-apply and release a plan through an
// abstract engine. No build tag: tested on every runner with a fake engine;
// wfp_windows.go supplies the fwpuclnt.dll engine.
//
// State: <StateDir>/isolation-wfp.json records the filter keys BEFORE the
// transaction commits, so a crash at any point leaves a record that names
// every filter that may exist. Release deletes exactly those keys (a key
// that no longer exists is fine) and nothing else.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

// errWFPNotFound is returned by wfpEngine.DeleteFilter for a missing key.
var errWFPNotFound = errors.New("wfp object not found")

// wfpEngine is one open filter-engine session. Add calls between Begin and
// Commit are atomic: Abort (or a failed Commit) leaves no trace.
type wfpEngine interface {
	Begin() error
	Commit() error
	Abort() error
	// EnsureProviderAndSubLayer adds the persistent SecurityIQ provider and
	// sublayer; already existing is not an error.
	EnsureProviderAndSubLayer() error
	// AddFilter adds one persistent filter in the SecurityIQ sublayer.
	AddFilter(f wfpFilterSpec) error
	// DeleteFilter removes a filter by key; errWFPNotFound if absent.
	DeleteFilter(key wfpGUID) error
	// FilterExists reports whether a filter with key exists.
	FilterExists(key wfpGUID) (bool, error)
	// RemoveProviderAndSubLayer deletes the sublayer and provider if no
	// filter uses them any more; in use or absent is not an error.
	RemoveProviderAndSubLayer() error
	Close() error
}

type wfpOpener func() (wfpEngine, error)

// wfpRecord is the persisted isolation state.
type wfpRecord struct {
	Version   int             `json:"version"`
	Signature string          `json:"signature"`
	Filters   []wfpFilterSpec `json:"filters"`
	// Stale are keys of an earlier plan that may still exist (a replace
	// that crashed before its record was finalised). Always deleted.
	Stale     []wfpGUID `json:"stale,omitempty"`
	Allow     []string  `json:"allow"`
	Resolvers []string  `json:"resolvers,omitempty"`
	// AgentApp is the agent's application id as text (the NT device path
	// the agent permit matches), empty when no agent permit was added.
	AgentApp string `json:"agent_app,omitempty"`
	// AgentEndpoints are the control-plane address:port pairs the agent
	// permit is limited to (empty: no agent permit).
	AgentEndpoints []string         `json:"agent_endpoints,omitempty"`
	Options        IsolationOptions `json:"options"`
	AppliedAt      time.Time        `json:"applied_at"`
}

// wfpFirewall implements Isolate / Release / Verify over an engine.
type wfpFirewall struct {
	open      wfpOpener
	resolvers func() ([]netip.Addr, error)
	// appID returns the agent executable's WFP application id; nil (or an
	// error) means no agent permit, which is stricter, never looser.
	appID func() ([]byte, error)
	// endpoints are the control plane's current addresses for the agent
	// permit (set by the responder before Isolate; empty: no permit).
	endpoints []netip.AddrPort
	statePath string
	newKey    func() (wfpGUID, error)
}

func newWFPFirewall(stateDir string, open wfpOpener, resolvers func() ([]netip.Addr, error)) *wfpFirewall {
	return &wfpFirewall{open: open, resolvers: resolvers, newKey: newWFPKey,
		statePath: filepath.Join(stateDir, "isolation-wfp.json")}
}

func (f *wfpFirewall) readRecord() (*wfpRecord, error) {
	b, err := os.ReadFile(f.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r wfpRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("WFP isolation record is corrupt: %w", err)
	}
	return &r, nil
}

// FilterCount returns the number of recorded filters (0 when not isolated
// or the record is unreadable).
func (f *wfpFirewall) FilterCount() int {
	rec, err := f.readRecord()
	if err != nil || rec == nil {
		return 0
	}
	return len(rec.Filters)
}

// Isolated reports whether a WFP isolation record exists.
func (f *wfpFirewall) Isolated() bool {
	_, err := os.Stat(f.statePath)
	return err == nil
}

// Isolate applies (or re-asserts) isolation. It is idempotent: when the
// recorded plan matches, only missing filters are re-added under their
// recorded keys; otherwise the old filters are replaced in one transaction.
// It reports how many filters it (re-)added.
func (f *wfpFirewall) Isolate(ctx context.Context, allow []netip.Prefix, opts IsolationOptions) (added int, err error) {
	var resolvers []netip.Addr
	if f.resolvers != nil && opts.AllowDNS {
		// A failure to read resolvers is not fatal: DNS then only reaches
		// the allow hosts (which the allow-host permits cover).
		resolvers, _ = f.resolvers()
	}
	var appID []byte
	// The image id is needed for the agent permit and for agent-only allow
	// hosts (SR2-04). Unknown: no agent permit, and allow hosts limited to
	// SYSTEM alone (never looser).
	needID := (opts.AllowAgent && len(f.endpoints) > 0) || !opts.AllowHostsAnyProcess
	if f.appID != nil && needID {
		if id, err := f.appID(); err == nil && wfp.ValidAppID(id) {
			appID = id
		}
	}
	var endpoints []netip.AddrPort
	if appID != nil && opts.AllowAgent {
		endpoints = f.endpoints
	}
	plan, err := buildWFPPlan(wfpPlanInput{Allow: allow, Resolvers: resolvers, AgentAppID: appID,
		AgentEndpoints: endpoints, Opts: opts})
	if err != nil {
		return 0, err
	}
	sig := planSignature(plan)
	old, err := f.readRecord()
	if err != nil {
		return 0, err
	}
	eng, err := f.open()
	if err != nil {
		return 0, fmt.Errorf("open WFP engine: %w", err)
	}
	defer eng.Close()

	if old != nil && old.Signature == sig && len(old.Stale) == 0 {
		return f.repair(eng, old)
	}

	// Replace (or first apply): new keys, record first, then one transaction
	// that deletes the old filters and adds the new ones.
	for i := range plan {
		if plan[i].Key, err = f.newKey(); err != nil {
			return 0, err
		}
	}
	rec := &wfpRecord{Version: 1, Signature: sig, Filters: plan, AppliedAt: time.Now().UTC(),
		AgentApp: wfp.AppIDString(appID), Options: opts}
	for _, p := range allow {
		rec.Allow = append(rec.Allow, p.String())
	}
	for _, r := range resolvers {
		rec.Resolvers = append(rec.Resolvers, r.String())
	}
	if len(endpoints) > 0 {
		eps, _ := normaliseEndpoints(endpoints)
		for _, ep := range eps {
			rec.AgentEndpoints = append(rec.AgentEndpoints, ep.String())
		}
	}
	if old != nil {
		rec.Stale = append(rec.Stale, old.Stale...)
		for _, o := range old.Filters {
			rec.Stale = append(rec.Stale, o.Key)
		}
	}
	if err := writeJSONAtomic(f.statePath, rec); err != nil {
		return 0, fmt.Errorf("record WFP filter keys: %w", err)
	}
	restore := func() {
		if old != nil {
			_ = writeJSONAtomic(f.statePath, old)
		} else {
			_ = os.Remove(f.statePath)
		}
	}
	if err := ctx.Err(); err != nil {
		restore()
		return 0, err
	}
	if err := eng.Begin(); err != nil {
		restore()
		return 0, fmt.Errorf("WFP transaction: %w", err)
	}
	fail := func(err error) (int, error) {
		_ = eng.Abort()
		restore()
		return 0, err
	}
	for _, k := range rec.Stale {
		if err := eng.DeleteFilter(k); err != nil && !errors.Is(err, errWFPNotFound) {
			return fail(fmt.Errorf("delete old isolation filter %s: %w", k, err))
		}
	}
	if err := eng.EnsureProviderAndSubLayer(); err != nil {
		return fail(fmt.Errorf("add WFP provider/sublayer: %w", err))
	}
	for _, flt := range plan {
		if err := eng.AddFilter(flt); err != nil {
			return fail(fmt.Errorf("add WFP filter %q: %w", flt.Name, err))
		}
	}
	if err := eng.Commit(); err != nil {
		restore()
		return 0, fmt.Errorf("commit WFP transaction: %w", err)
	}
	rec.Stale = nil
	if err := writeJSONAtomic(f.statePath, rec); err != nil {
		// The filters are in place and the pending record (with the stale
		// keys) still names all of them, so release stays exact.
		return len(plan), fmt.Errorf("isolation applied, but finalising the record failed: %w", err)
	}
	return len(plan), nil
}

// repair re-adds any recorded filter that is missing (deleted by hand or by
// another tool) under its recorded key, in one transaction.
func (f *wfpFirewall) repair(eng wfpEngine, rec *wfpRecord) (int, error) {
	var missing []wfpFilterSpec
	for _, flt := range rec.Filters {
		ok, err := eng.FilterExists(flt.Key)
		if err != nil {
			return 0, fmt.Errorf("check WFP filter %s: %w", flt.Key, err)
		}
		if !ok {
			missing = append(missing, flt)
		}
	}
	if len(missing) == 0 {
		return 0, nil
	}
	if err := eng.Begin(); err != nil {
		return 0, fmt.Errorf("WFP transaction: %w", err)
	}
	if err := eng.EnsureProviderAndSubLayer(); err != nil {
		_ = eng.Abort()
		return 0, fmt.Errorf("add WFP provider/sublayer: %w", err)
	}
	for _, flt := range missing {
		if err := eng.AddFilter(flt); err != nil {
			_ = eng.Abort()
			return 0, fmt.Errorf("re-add WFP filter %q: %w", flt.Name, err)
		}
	}
	if err := eng.Commit(); err != nil {
		return 0, fmt.Errorf("commit WFP transaction: %w", err)
	}
	return len(missing), nil
}

// Verify counts recorded filters that are missing (0 when not isolated).
func (f *wfpFirewall) Verify() (missing int, err error) {
	rec, err := f.readRecord()
	if err != nil || rec == nil {
		return 0, err
	}
	eng, err := f.open()
	if err != nil {
		return 0, err
	}
	defer eng.Close()
	for _, flt := range rec.Filters {
		ok, err := eng.FilterExists(flt.Key)
		if err != nil {
			return 0, err
		}
		if !ok {
			missing++
		}
	}
	return missing, nil
}

// Release deletes exactly the recorded filters (current and stale) in one
// transaction, then the sublayer and provider if unused, then the record.
// Without a record there is nothing of ours to remove: not an error.
func (f *wfpFirewall) Release(ctx context.Context) error {
	rec, err := f.readRecord()
	if err != nil {
		return err
	}
	if rec == nil {
		return nil
	}
	eng, err := f.open()
	if err != nil {
		return fmt.Errorf("open WFP engine: %w", err)
	}
	defer eng.Close()
	if err := eng.Begin(); err != nil {
		return fmt.Errorf("WFP transaction: %w", err)
	}
	keys := append([]wfpGUID(nil), rec.Stale...)
	for _, flt := range rec.Filters {
		keys = append(keys, flt.Key)
	}
	for _, k := range keys {
		if err := eng.DeleteFilter(k); err != nil && !errors.Is(err, errWFPNotFound) {
			_ = eng.Abort()
			return fmt.Errorf("delete isolation filter %s: %w", k, err)
		}
	}
	if err := eng.Commit(); err != nil {
		return fmt.Errorf("commit WFP transaction: %w", err)
	}
	// Outside the transaction: a sublayer still referenced by filters we
	// did not create (none expected) simply stays.
	_ = eng.RemoveProviderAndSubLayer()
	if err := os.Remove(f.statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
