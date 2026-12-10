package agentrt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// ErrQueueFull is returned by Emit when the pipeline is saturated.
var ErrQueueFull = errors.New("event queue full; event dropped")

// Pipeline is the bounded in-memory queue between modules and the uploader.
// It never blocks a module: when full, events are dropped and counted, and the
// count is reported on the next batch so the server knows evidence is missing.
type Pipeline struct {
	ch      chan events.Event
	dropped atomic.Uint64
	invalid atomic.Uint64
}

// NewPipeline returns a pipeline holding up to capacity events.
func NewPipeline(capacity int) *Pipeline {
	if capacity <= 0 {
		capacity = 10000
	}
	return &Pipeline{ch: make(chan events.Event, capacity)}
}

// Drain removes up to max events without blocking.
func (p *Pipeline) Drain(max int) []events.Event {
	out := make([]events.Event, 0, max)
	for len(out) < max {
		select {
		case e := <-p.ch:
			out = append(out, e)
		default:
			return out
		}
	}
	return out
}

// TakeDropped returns and resets the dropped+invalid counters.
func (p *Pipeline) TakeDropped() uint64 {
	return p.dropped.Swap(0) + p.invalid.Swap(0)
}

// Len is the current queue depth.
func (p *Pipeline) Len() int { return len(p.ch) }

// Host carries the device facts every module runtime shares.
type Host struct {
	DeviceID string
	Hostname string
	StateDir string // agent state root; each module gets StateDir/modules/<name>
	Logger   *log.Logger
	Pipeline *Pipeline
	Governor *Governor
	// Notify, when set, receives every validated event before it is queued
	// (module.Registry.Notify in production). It must not block.
	Notify func(events.Event)
	// Complete, when set, receives late command results (Accepted commands).
	Complete func(command.Result)
	// Packages, when set, fetches and verifies a signed software package
	// (decision 4). Unset means modules are refused.
	Packages func(ctx context.Context, softwareID string) (module.SoftwarePackage, error)
	// Uploads, when set, uploads a collected artefact bundle bound to its
	// COLLECT_ARTEFACT command (WIRE.md "Artefact upload"). Unset means
	// modules are refused.
	Uploads func(ctx context.Context, commandID string, r io.ReaderAt, size int64, sha256 string) (string, error)
	// Artefacts, when set, returns a pushed artefact re-verified with the
	// command key (module.VerifiedArtefacts). Unset means modules are
	// refused.
	Artefacts func(kind string) ([]byte, string, error)
}

// ForModule returns the Runtime handed to one module.
func (h *Host) ForModule(m module.Module) module.Runtime {
	name := m.Name()
	dir := filepath.Join(h.StateDir, "modules", name)
	_ = os.MkdirAll(dir, 0o700)
	base := h.Logger
	if base == nil {
		base = log.Default()
	}
	return &moduleRuntime{
		host: h,
		name: name,
		dir:  dir,
		log:  log.New(base.Writer(), fmt.Sprintf("%s[%s] ", base.Prefix(), name), base.Flags()),
	}
}

type moduleRuntime struct {
	host *Host
	name string
	dir  string
	log  *log.Logger
}

var (
	_ module.Runtime           = (*moduleRuntime)(nil)
	_ module.SoftwarePackages  = (*moduleRuntime)(nil)
	_ module.ArtefactUploads   = (*moduleRuntime)(nil)
	_ module.VerifiedArtefacts = (*moduleRuntime)(nil)
)

// ReadVerifiedArtefact implements module.VerifiedArtefacts; it fails closed
// when the agent has no artefact source.
func (r *moduleRuntime) ReadVerifiedArtefact(kind string) ([]byte, string, error) {
	if r.host.Artefacts == nil {
		return nil, "", errors.New("verified artefacts are not available on this agent")
	}
	return r.host.Artefacts(kind)
}

// UploadArtefact implements module.ArtefactUploads; it fails closed when the
// agent has no upload route.
func (r *moduleRuntime) UploadArtefact(ctx context.Context, commandID string, rd io.ReaderAt, size int64, sha256 string) (string, error) {
	if r.host.Uploads == nil {
		return "", errors.New("artefact upload is not available on this agent")
	}
	return r.host.Uploads(ctx, commandID, rd, size, sha256)
}

// FetchSoftwarePackage implements module.SoftwarePackages; it fails closed
// when the agent has no package source.
func (r *moduleRuntime) FetchSoftwarePackage(ctx context.Context, id string) (module.SoftwarePackage, error) {
	if r.host.Packages == nil {
		return module.SoftwarePackage{}, errors.New("software packages are not available on this agent")
	}
	return r.host.Packages(ctx, id)
}

func (r *moduleRuntime) DeviceID() string    { return r.host.DeviceID }
func (r *moduleRuntime) Hostname() string    { return r.host.Hostname }
func (r *moduleRuntime) Logger() *log.Logger { return r.log }
func (r *moduleRuntime) StateDir() string    { return r.dir }
func (r *moduleRuntime) Budget() module.Budget {
	if r.host.Governor == nil {
		return alwaysAllow{}
	}
	return r.host.Governor
}

// Emit stamps the module name and device identity (a module cannot speak for
// another module or device), validates, and queues without blocking.
func (r *moduleRuntime) Emit(e events.Event) error {
	e.Module = r.name
	e.DeviceID = r.host.DeviceID
	if e.Hostname == "" {
		e.Hostname = r.host.Hostname
	}
	if e.ID == "" {
		e.ID = events.NewID(time.Now())
	}
	e.RedactSecrets()
	if err := e.Validate(); err != nil {
		r.host.Pipeline.invalid.Add(1)
		return err
	}
	if r.host.Notify != nil {
		r.host.Notify(e)
	}
	select {
	case r.host.Pipeline.ch <- e:
		return nil
	default:
		r.host.Pipeline.dropped.Add(1)
		return ErrQueueFull
	}
}

// CompleteCommand forwards a late command result, stamped with this module.
func (r *moduleRuntime) CompleteCommand(res command.Result) {
	if res.CommandID == "" || r.host.Complete == nil {
		return
	}
	res.Module = r.name
	if res.FinishedAt.IsZero() {
		res.FinishedAt = time.Now().UTC()
	}
	r.host.Complete(res)
}

type alwaysAllow struct{}

func (alwaysAllow) Allow() bool { return true }
