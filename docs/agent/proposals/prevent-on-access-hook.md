# Proposal: on-access scanning hook (telemetry → prevent)

Lane: prevent · Status: applied by the core lane on 9 Dec 2026 · Needs: core lane (module contract,
cmd/agent wiring); telemetry lanes (no code change beyond emitting file
events they already emit).

## Problem

On-access scanning, canary checks and the ransomware mass-modification
heuristic all need the file events the telemetry module produces
(`file_create`, `file_modify`, `file_rename`, `file_delete`, `fim_change`).
Lanes must not import each other, and `module.Runtime` has no way to receive
another module's events.

## What the prevent lane ships

`internal/modules/prevent` exposes, on `*prevent.Module`:

```go
// Never blocks. Feeds the mass-modification heuristic, triggers an
// immediate canary check when a canary path is touched, and (if
// on_access.enabled) queues create/modify/rename/fim_change paths for a
// budgeted background scan. Ignores events emitted by "prevent" itself and
// paths under its StateDir.
func (m *Module) OnFileEvent(ev events.Event)

// Synchronous single-file scan with the current verified engine; emits
// scan_result (+ detection when malicious). Returns errNoEngine when no
// signed set is loaded.
func (m *Module) ScanFileNow(path string) (prevent.FileResult, error)
```

`OnFileEvent` costs one map lookup, one sliding-window update and at most a
non-blocking channel send; it is safe to call from the event pipeline's hot
path. The scan itself runs on the prevent module's own goroutine, skips work
when `Budget().Allow()` is false, de-duplicates queued paths and counts
overflow as drops (health `degraded`).

## Proposed contract change (core lane)

Add an optional interface to `internal/module/module.go`:

```go
// EventObserver is implemented by modules that consume other modules'
// telemetry. Observe must not block and must not retain e's pointers.
type EventObserver interface {
	// Observes lists the event types the module wants.
	Observes() []events.Type
	Observe(e events.Event)
}
```

and have the runtime's `Emit` path, after `Validate` succeeds and before
queueing for upload, fan the event out to every registered observer whose
`Observes()` includes `e.Type` (guarded by the registry's panic isolation,
never for events the observer emitted itself).

The prevent module would then implement:

```go
func (m *Module) Observes() []events.Type {
	return []events.Type{events.FileCreate, events.FileModify, events.FileRename,
		events.FileDelete, events.FIMChange}
}
func (m *Module) Observe(e events.Event) { m.OnFileEvent(e) }
```

No module imports another; telemetry lanes change nothing.

## Alternatives considered

- *Telemetry calls prevent directly*: breaks "lanes never import each other".
- *Prevent runs its own file watcher*: duplicates ETW/eBPF/ESF sensors and
  doubles the CPU cost on every endpoint.
- *Blocking (pre-execution) on-access*: needs a minifilter / fanotify
  permission events / ESF AUTH, which rule 5 reserves for an architect
  decision. This proposal is detect-after-write only.
