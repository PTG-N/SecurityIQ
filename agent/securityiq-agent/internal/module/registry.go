package module

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
)

// Registry owns the set of modules and routes commands and policy to them.
type Registry struct {
	mu       sync.RWMutex
	modules  map[string]Module
	order    []string
	handlers map[command.Type]string
	status   map[string]Health // overrides for modules the registry stopped
	watchers map[events.Type][]string
	// quarantiner is the module implementing QuarantineProvider, if any.
	quarantiner string
	// terminator and isolator implement TerminateProvider and
	// IsolateProvider (decision 17, respond), if any.
	terminator, isolator string
	log                  *log.Logger
	// disabled holds modules turned off by policy (agentctl.modules):
	// StartAll skips them and they report Disabled.
	disabled map[string]string
	// OnPanic, when set, is told the module whose call panicked (the
	// guard's crash circuit breaker). Set before StartAll; must not block.
	OnPanic func(module string)
}

// NewRegistry returns an empty registry.
func NewRegistry(logger *log.Logger) *Registry {
	if logger == nil {
		logger = log.Default()
	}
	return &Registry{
		modules:  map[string]Module{},
		handlers: map[command.Type]string{},
		status:   map[string]Health{},
		watchers: map[events.Type][]string{},
		disabled: map[string]string{},
		log:      logger,
	}
}

// SetDisabled marks modules that StartAll must not start (turned off by
// policy before start). Modules not in the catalogue of registered names are
// ignored.
func (r *Registry) SetDisabled(names map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, reason := range names {
		if _, ok := r.modules[name]; ok {
			r.disabled[name] = reason
			r.status[name] = Health{State: Disabled, Detail: reason, Since: time.Now().UTC()}
		}
	}
}

// Disable stops a running module and marks it Disabled; its commands are
// answered unsupported and observers no longer see events. Starting it
// again needs a new process (modules start once). Idempotent.
func (r *Registry) Disable(ctx context.Context, name, reason string) error {
	m := r.get(name)
	if m == nil {
		return fmt.Errorf("no module %q", name)
	}
	r.mu.Lock()
	_, already := r.disabled[name]
	prev, hadStatus := r.status[name]
	r.disabled[name] = reason
	r.mu.Unlock()
	r.setStatus(name, Disabled, reason)
	if already || (hadStatus && (prev.State == Unsupported || prev.State == Failed)) {
		return nil
	}
	stopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return r.guard(name, func() error { return m.Stop(stopCtx) })
}

// IsDisabled reports whether a module was turned off by policy.
func (r *Registry) IsDisabled(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.disabled[name]
	return ok
}

// CanSuspend reports whether the module implements EnforcementSuspender.
func (r *Registry) CanSuspend(name string) bool {
	_, ok := r.get(name).(EnforcementSuspender)
	return ok
}

// SuspendEnforcement calls the module's EnforcementSuspender, guarded
// against panics. A module without one returns an error.
func (r *Registry) SuspendEnforcement(name string, suspend bool, reason string) error {
	s, ok := r.get(name).(EnforcementSuspender)
	if !ok {
		return fmt.Errorf("module %q cannot suspend its enforcement", name)
	}
	return r.guard(name, func() error { return s.SuspendEnforcement(suspend, reason) })
}

// Register adds a module. It fails on a duplicate name, a command type owned
// by another module, or a command type missing from the catalogue.
func (r *Registry) Register(m Module) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := m.Name()
	if name == "" {
		return errors.New("module name is empty")
	}
	if _, dup := r.modules[name]; dup {
		return fmt.Errorf("module %q registered twice", name)
	}
	if h, ok := m.(CommandHandler); ok {
		for _, t := range h.Handles() {
			if _, known := command.Lookup(t); !known {
				return fmt.Errorf("module %q handles %q, which is not in the command catalogue", name, t)
			}
			if owner, taken := r.handlers[t]; taken {
				return fmt.Errorf("command %q is handled by both %q and %q", t, owner, name)
			}
		}
		for _, t := range h.Handles() {
			r.handlers[t] = name
		}
	}
	if o, ok := m.(EventObserver); ok {
		for _, t := range o.Observes() {
			if !events.Known(t) {
				return fmt.Errorf("module %q observes unknown event type %q", name, t)
			}
		}
		for _, t := range o.Observes() {
			r.watchers[t] = append(r.watchers[t], name)
		}
	}
	if _, ok := m.(QuarantineProvider); ok {
		if r.quarantiner != "" {
			return fmt.Errorf("quarantine is provided by both %q and %q", r.quarantiner, name)
		}
		r.quarantiner = name
	}
	if _, ok := m.(TerminateProvider); ok {
		if r.terminator != "" {
			return fmt.Errorf("process termination is provided by both %q and %q", r.terminator, name)
		}
		r.terminator = name
	}
	if _, ok := m.(IsolateProvider); ok {
		if r.isolator != "" {
			return fmt.Errorf("isolation is provided by both %q and %q", r.isolator, name)
		}
		r.isolator = name
	}
	r.modules[name] = m
	r.order = append(r.order, name)
	return nil
}

// QuarantineDetected routes an automatic quarantine (module.LocalQuarantine)
// from module caller to the registered QuarantineProvider. It stamps the
// caller as the detecting module, validates the request and fails closed:
// no provider, a provider that is failed, unsupported or disabled, the
// provider asking for itself, or a panic all return an error.
func (r *Registry) QuarantineDetected(ctx context.Context, caller, path, sha256 string, d Detection) (string, error) {
	r.mu.RLock()
	owner := r.quarantiner
	r.mu.RUnlock()
	if owner == "" {
		return "", ErrNoQuarantine
	}
	if caller == "" || caller == owner {
		return "", errors.New("refused: automatic quarantine must be requested by a detecting module")
	}
	d.Module = caller
	if err := d.Validate(sha256); err != nil {
		return "", err
	}
	if st := r.statusOf(owner); st == Failed || st == Unsupported || st == Disabled {
		return "", fmt.Errorf("%w (module %s is %s)", ErrNoQuarantine, owner, st)
	}
	p := r.get(owner).(QuarantineProvider)
	var id string
	err := r.guard(owner, func() error {
		var e error
		id, e = p.QuarantineDetected(ctx, path, sha256, d)
		return e
	})
	if err != nil {
		return "", err
	}
	if id == "" {
		return "", errors.New("quarantine provider returned no id")
	}
	return id, nil
}

// TerminateTreeDetected routes an automatic tree termination
// (module.LocalTerminate) from module caller to the registered
// TerminateProvider, like QuarantineDetected: the caller is stamped as the
// detecting module and everything fails closed.
func (r *Registry) TerminateTreeDetected(ctx context.Context, caller string, root ProcessRef, d Detection) ([]TreeKill, error) {
	r.mu.RLock()
	owner := r.terminator
	r.mu.RUnlock()
	if owner == "" {
		return nil, ErrNoTerminate
	}
	if caller == "" || caller == owner {
		return nil, errors.New("refused: automatic termination must be requested by a detecting module")
	}
	d.Module = caller
	if err := d.ValidateAction(); err != nil {
		return nil, err
	}
	if root.PID <= 4 || root.Path == "" {
		return nil, errors.New("refused: the tree root needs a user-space pid and its image path")
	}
	if st := r.statusOf(owner); st == Failed || st == Unsupported || st == Disabled {
		return nil, fmt.Errorf("%w (module %s is %s)", ErrNoTerminate, owner, st)
	}
	p := r.get(owner).(TerminateProvider)
	var out []TreeKill
	err := r.guard(owner, func() error {
		var e error
		out, e = p.TerminateTreeDetected(ctx, root, d)
		return e
	})
	return out, err
}

// IsolateDetected routes an automatic isolation (module.LocalIsolate) from
// module caller to the registered IsolateProvider; fails closed.
func (r *Registry) IsolateDetected(ctx context.Context, caller string, d Detection) error {
	r.mu.RLock()
	owner := r.isolator
	r.mu.RUnlock()
	if owner == "" {
		return ErrNoIsolate
	}
	if caller == "" || caller == owner {
		return errors.New("refused: automatic isolation must be requested by a detecting module")
	}
	d.Module = caller
	if err := d.ValidateAction(); err != nil {
		return err
	}
	if st := r.statusOf(owner); st == Failed || st == Unsupported || st == Disabled {
		return fmt.Errorf("%w (module %s is %s)", ErrNoIsolate, owner, st)
	}
	p := r.get(owner).(IsolateProvider)
	return r.guard(owner, func() error { return p.IsolateDetected(ctx, d) })
}

// Notify fans a validated event out to the modules observing its type,
// skipping the module that emitted it. A panicking observer is marked failed
// and stops receiving events; the event itself is unaffected.
func (r *Registry) Notify(e events.Event) {
	r.mu.RLock()
	names := r.watchers[e.Type]
	r.mu.RUnlock()
	for _, name := range names {
		if name == e.Module {
			continue
		}
		if st := r.statusOf(name); st == Failed || st == Unsupported || st == Disabled {
			continue
		}
		o := r.get(name).(EventObserver)
		if err := r.guard(name, func() error { o.Observe(e); return nil }); err != nil {
			r.setStatus(name, Failed, "observe: "+err.Error())
		}
	}
}

// StartAll starts every supported module. A module that fails or panics on
// start is recorded as failed; the others still start.
func (r *Registry) StartAll(ctx context.Context, rtFor func(Module) Runtime) {
	r.mu.RLock()
	names := append([]string(nil), r.order...)
	r.mu.RUnlock()
	for _, name := range names {
		m := r.get(name)
		if r.IsDisabled(name) {
			continue
		}
		if err := m.Supported(); err != nil {
			r.setStatus(name, Unsupported, err.Error())
			continue
		}
		err := r.guard(name, func() error { return m.Start(ctx, rtFor(m)) })
		if err != nil {
			r.setStatus(name, Failed, "start: "+err.Error())
			r.log.Printf("module %s failed to start: %v", name, err)
		}
	}
}

// StopAll stops modules in reverse registration order.
func (r *Registry) StopAll(ctx context.Context) {
	r.mu.RLock()
	names := append([]string(nil), r.order...)
	r.mu.RUnlock()
	for i := len(names) - 1; i >= 0; i-- {
		name := names[i]
		m := r.get(name)
		if r.IsDisabled(name) {
			continue // stopped by Disable, or never started
		}
		stopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if err := r.guard(name, func() error { return m.Stop(stopCtx) }); err != nil {
			r.log.Printf("module %s stop: %v", name, err)
		}
		cancel()
	}
}

// Dispatch routes a verified command to its owning module. The caller must
// have run command.Verifier first; Dispatch does not re-check signatures.
func (r *Registry) Dispatch(ctx context.Context, c command.Command) command.Result {
	r.mu.RLock()
	owner, ok := r.handlers[c.Type]
	r.mu.RUnlock()
	res := command.Result{CommandID: c.ID, Type: c.Type, FinishedAt: time.Now().UTC()}
	if !ok {
		res.Status, res.Detail = command.Unsupported, "no module on this device handles "+string(c.Type)
		return res
	}
	res.Module = owner
	if st := r.statusOf(owner); st == Failed || st == Unsupported || st == Disabled {
		res.Status, res.Detail = command.Unsupported, fmt.Sprintf("module %s is %s", owner, st)
		return res
	}
	h := r.get(owner).(CommandHandler)
	var out command.Result
	err := r.guard(owner, func() error { out = h.Execute(ctx, c); return nil })
	if err != nil {
		res.Status, res.Detail = command.Failed, err.Error()
		r.setStatus(owner, Failed, err.Error())
		return res
	}
	out.CommandID, out.Type, out.Module = c.ID, c.Type, owner
	if out.FinishedAt.IsZero() {
		out.FinishedAt = time.Now().UTC()
	}
	return out
}

// ApplyPolicy hands each PolicyConsumer its section of the policy document,
// keyed by module name. A missing section means "use defaults".
func (r *Registry) ApplyPolicy(sections map[string]json.RawMessage) map[string]error {
	errs := map[string]error{}
	r.mu.RLock()
	names := append([]string(nil), r.order...)
	r.mu.RUnlock()
	for _, name := range names {
		pc, ok := r.get(name).(PolicyConsumer)
		if !ok {
			continue
		}
		sec := sections[name]
		if err := r.guard(name, func() error { return pc.ApplyPolicy(sec) }); err != nil {
			errs[name] = err
		}
	}
	return errs
}

// HealthReport returns every module's health, sorted by name.
func (r *Registry) HealthReport() map[string]Health {
	r.mu.RLock()
	names := append([]string(nil), r.order...)
	r.mu.RUnlock()
	sort.Strings(names)
	out := make(map[string]Health, len(names))
	for _, name := range names {
		r.mu.RLock()
		override, has := r.status[name]
		r.mu.RUnlock()
		if has {
			out[name] = override
			continue
		}
		var h Health
		if err := r.guard(name, func() error { h = r.get(name).Health(); return nil }); err != nil {
			h = Health{State: Failed, Detail: err.Error(), Since: time.Now().UTC()}
		}
		out[name] = h
	}
	return out
}

func (r *Registry) get(name string) Module {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.modules[name]
	if !ok {
		return nil
	}
	return m
}

func (r *Registry) setStatus(name string, s HealthState, detail string) {
	r.mu.Lock()
	r.status[name] = Health{State: s, Detail: detail, Since: time.Now().UTC()}
	r.mu.Unlock()
}

func (r *Registry) statusOf(name string) HealthState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if h, ok := r.status[name]; ok {
		return h.State
	}
	return Healthy
}

// guard runs fn and converts a panic into an error, so one module's bug
// cannot take the agent down.
func (r *Registry) guard(name string, fn func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic in module %s: %v", name, p)
			r.log.Printf("%v\n%s", err, debug.Stack())
			if r.OnPanic != nil {
				r.OnPanic(name)
			}
		}
	}()
	return fn()
}

// Names lists registered modules in registration order.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.order...)
}

// Commands lists the command types some registered module handles.
func (r *Registry) Commands() []command.Type {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]command.Type, 0, len(r.handlers))
	for t := range r.handlers {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
