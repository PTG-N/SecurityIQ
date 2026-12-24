package agentrt

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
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

// ErrShed is returned by Emit when an optional event is shed: the agent is
// over its resource budget, or the queue is half full and the rest is kept
// for essential events.
var ErrShed = errors.New("optional event shed: agent over budget or event queue half full")

// Optional reports whether events of type t are optional: high-volume
// telemetry that the runtime sheds first under pressure. Every other type
// (process start and exit, FIM, logons, detections, response actions,
// posture, inventory, agent health and tamper) is essential and is dropped
// only when the queue is completely full.
//
// Modules may shed more on their own (telemetry sheds file, registry, DNS
// and image-load events first and never sheds process, FIM or logon events);
// the runtime never sheds an essential type.
func Optional(t events.Type) bool {
	switch t {
	case events.ImageLoad,
		events.FileCreate, events.FileModify, events.FileDelete, events.FileRename,
		events.NetConnect, events.NetListen, events.DNSQuery,
		events.RegistrySet, events.RegistryDelete:
		return true
	}
	return false
}

// Pipeline is the bounded in-memory queue between modules and the uploader.
// It never blocks a module: when full, events are dropped and counted, and the
// count is reported on the next batch so the server knows evidence is missing.
//
// Shedding order: optional events (see Optional) go first, when the
// governor reports the agent over budget or when the queue is half full;
// the other half of the queue is reserved for essential events, which are
// never shed and are only dropped when the queue is full.
type Pipeline struct {
	ch      chan events.Event
	dropped atomic.Uint64
	invalid atomic.Uint64
	shed    atomic.Uint64
	shedAll atomic.Uint64 // since start, for tests and status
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

// TakeDropped returns and resets the dropped+invalid+shed counters: every
// event that a module emitted and the server will not receive.
func (p *Pipeline) TakeDropped() uint64 {
	return p.dropped.Swap(0) + p.invalid.Swap(0) + p.shed.Swap(0)
}

// Shed returns how many optional events have been shed since start.
func (p *Pipeline) Shed() uint64 { return p.shedAll.Load() }

func (p *Pipeline) countShed() {
	p.shed.Add(1)
	p.shedAll.Add(1)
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
	// ControlPlane, when set, returns the control plane's endpoints
	// (module.ControlPlaneEndpoints; ControlPlaneResolver). Unset means
	// modules are refused.
	ControlPlane func(ctx context.Context) ([]netip.AddrPort, error)
	// Quarantine, when set, routes an automatic quarantine from the named
	// module to the quarantine provider (module.Registry.QuarantineDetected
	// in production; module.LocalQuarantine, decision 10). Unset means
	// modules are refused.
	Quarantine func(ctx context.Context, caller, path, sha256 string, d module.Detection) (string, error)
	// Escrow, when set, sends a sealed BitLocker recovery password over the
	// control-plane channel (module.KeyEscrow, decision 17). Unset means
	// modules are refused.
	Escrow func(ctx context.Context, req module.EscrowRequest) (module.EscrowAck, error)
	// Terminate and Isolate, when set, route an automatic tree termination
	// or isolation from the named module (module.LocalTerminate,
	// module.LocalIsolate, decision 17; Registry routes in production,
	// behind the guard). Unset means modules are refused.
	Terminate func(ctx context.Context, caller string, root module.ProcessRef, d module.Detection) ([]module.TreeKill, error)
	Isolate   func(ctx context.Context, caller string, d module.Detection) error
	// Gateways, when set, dials an access gateway with the device
	// certificate (module.GatewayDialer, decision 14). Unset means modules
	// are refused.
	Gateways func(ctx context.Context, t module.GatewayTarget) (*tls.Conn, error)
	// Isolation, when set, reports the merged isolation status
	// (module.IsolationView; Registry.IsolationStatus in production).
	Isolation func() *module.IsolationStatus
	// UserSignIn, when set, starts and redeems user sign-ins for private
	// access over the control-plane channel (module.UserSignIn, lane idp).
	// Unset means modules are refused.
	UserSignIn module.UserSignIn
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

	_ module.ControlPlaneEndpoints = (*moduleRuntime)(nil)
	_ module.LocalQuarantine       = (*moduleRuntime)(nil)
	_ module.GatewayDialer         = (*moduleRuntime)(nil)
	_ module.IsolationView         = (*moduleRuntime)(nil)
	_ module.UserSignIn            = (*moduleRuntime)(nil)
	_ module.KeyEscrow             = (*moduleRuntime)(nil)
	_ module.LocalTerminate        = (*moduleRuntime)(nil)
	_ module.LocalIsolate          = (*moduleRuntime)(nil)
)

// EscrowRecoveryKey implements module.KeyEscrow; fails closed without a route.
func (r *moduleRuntime) EscrowRecoveryKey(ctx context.Context, req module.EscrowRequest) (module.EscrowAck, error) {
	if r.host.Escrow == nil {
		return module.EscrowAck{}, module.ErrNoKeyEscrow
	}
	return r.host.Escrow(ctx, req)
}

// TerminateTreeDetected implements module.LocalTerminate; the caller is
// always this runtime's module.
func (r *moduleRuntime) TerminateTreeDetected(ctx context.Context, root module.ProcessRef, d module.Detection) ([]module.TreeKill, error) {
	if r.host.Terminate == nil {
		return nil, module.ErrNoTerminate
	}
	return r.host.Terminate(ctx, r.name, root, d)
}

// IsolateDetected implements module.LocalIsolate.
func (r *moduleRuntime) IsolateDetected(ctx context.Context, d module.Detection) error {
	if r.host.Isolate == nil {
		return module.ErrNoIsolate
	}
	return r.host.Isolate(ctx, r.name, d)
}

// StartUserSignIn implements module.UserSignIn; it fails closed when the
// agent has no sign-in route.
func (r *moduleRuntime) StartUserSignIn(ctx context.Context, req module.UserSignInStart) (module.UserSignInStarted, error) {
	if r.host.UserSignIn == nil {
		return module.UserSignInStarted{}, module.ErrNoUserSignIn
	}
	return r.host.UserSignIn.StartUserSignIn(ctx, req)
}

// RedeemUserSignIn implements module.UserSignIn.
func (r *moduleRuntime) RedeemUserSignIn(ctx context.Context, req module.UserSignInRedeem) (module.UserAccessTicket, error) {
	if r.host.UserSignIn == nil {
		return module.UserAccessTicket{}, module.ErrNoUserSignIn
	}
	return r.host.UserSignIn.RedeemUserSignIn(ctx, req)
}

// EndUserSignIn implements module.UserSignIn.
func (r *moduleRuntime) EndUserSignIn(ctx context.Context, ticketID string) error {
	if r.host.UserSignIn == nil {
		return module.ErrNoUserSignIn
	}
	return r.host.UserSignIn.EndUserSignIn(ctx, ticketID)
}

// QuarantineDetected implements module.LocalQuarantine. The caller is
// always this runtime's module, so a module cannot ask on behalf of
// another. It fails closed when the agent has no quarantine route.
func (r *moduleRuntime) QuarantineDetected(ctx context.Context, path, sha256 string, d module.Detection) (string, error) {
	if r.host.Quarantine == nil {
		return "", module.ErrNoQuarantine
	}
	return r.host.Quarantine(ctx, r.name, path, sha256, d)
}

// ControlPlaneEndpoints implements module.ControlPlaneEndpoints; it fails
// closed when the agent has no endpoint source.
func (r *moduleRuntime) ControlPlaneEndpoints(ctx context.Context) ([]netip.AddrPort, error) {
	if r.host.ControlPlane == nil {
		return nil, errors.New("control-plane endpoints are not available on this agent")
	}
	return r.host.ControlPlane(ctx)
}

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
//
// Optional events (see Pipeline for the order):
//   - over budget: shed before any other work, so a flood costs one type
//     switch and one governor check per event, and observers do not see
//     them (telemetry already sheds them before Emit in that state);
//   - queue half full: validated and passed to observers (prevent's
//     on-access scan), but not queued, so the rest of the queue stays free
//     for essential events.
func (r *moduleRuntime) Emit(e events.Event) error {
	optional := Optional(e.Type)
	if optional && r.host.Governor != nil && !r.host.Governor.Allow() {
		r.host.Pipeline.countShed()
		return ErrShed
	}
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
	if optional && len(r.host.Pipeline.ch) >= cap(r.host.Pipeline.ch)/2 {
		r.host.Pipeline.countShed()
		return ErrShed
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

// DialGateway implements module.GatewayDialer; it fails closed when the
// agent has no dialer (module.ErrNoGatewayDialer).
func (r *moduleRuntime) DialGateway(ctx context.Context, t module.GatewayTarget) (*tls.Conn, error) {
	if r.host.Gateways == nil {
		return nil, module.ErrNoGatewayDialer
	}
	return r.host.Gateways(ctx, t)
}

// CurrentIsolation implements module.IsolationView; nil when the agent has
// no isolation source or no module reports.
func (r *moduleRuntime) CurrentIsolation() *module.IsolationStatus {
	if r.host.Isolation == nil {
		return nil
	}
	return r.host.Isolation()
}
