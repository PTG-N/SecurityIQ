// Package moduletest gives every lane the same fake Runtime for unit tests.
package moduletest

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

var (
	_ module.Runtime           = (*Runtime)(nil)
	_ module.VerifiedArtefacts = (*Runtime)(nil)

	_ module.ControlPlaneEndpoints = (*Runtime)(nil)
	_ module.LocalQuarantine       = (*Runtime)(nil)
	_ module.GatewayDialer         = (*Runtime)(nil)
	_ module.IsolationView         = (*Runtime)(nil)
	_ module.UserSignIn            = (*Runtime)(nil)
	_ module.KeyEscrow             = (*Runtime)(nil)
	_ module.LocalTerminate        = (*Runtime)(nil)
	_ module.LocalIsolate          = (*Runtime)(nil)
)

// Artefact is a pushed artefact the test pretends the agent has verified.
type Artefact struct {
	Data    []byte
	Version string
	// Err, when set, is returned instead (e.g. a signature failure).
	Err error
}

// Runtime records emitted events and rejects invalid ones exactly as the real
// runtime does, so a module that passes here will not be dropped in the field.
type Runtime struct {
	Device string
	Host   string
	Dir    string
	Module string // module name stamped on events; default "test-module"
	Deny   bool   // when true, Budget().Allow() returns false
	// Artefacts are served by ReadVerifiedArtefact, keyed by kind
	// (module.ArtefactQueryCatalogue, ...). A missing kind returns
	// module.ErrNoArtefact; a kind not in module.ReadableArtefactKinds is
	// refused, as in the real runtime.
	Artefacts map[string]Artefact
	// ControlPlane is served by ControlPlaneEndpoints. Empty (or
	// ControlPlaneErr set) returns an error, as the real runtime does when
	// it has no endpoint source or cannot resolve the server.
	ControlPlane    []netip.AddrPort
	ControlPlaneErr error
	// Quarantine serves QuarantineDetected (module.LocalQuarantine): a
	// started respond module in an end-to-end test, or a fake. Nil returns
	// module.ErrNoQuarantine, as the real runtime does without a provider.
	Quarantine module.QuarantineProvider
	// Gateway serves DialGateway (module.GatewayDialer): in tests usually
	// agent.GatewayTLSConfig + agent.DialGatewayTLS with a test certificate.
	// Nil returns module.ErrNoGatewayDialer, as the real runtime does before
	// enrolment.
	Gateway func(ctx context.Context, t module.GatewayTarget) (*tls.Conn, error)
	// SignIn serves module.UserSignIn (a fake control plane). Nil returns
	// module.ErrNoUserSignIn, as the real runtime does before enrolment.
	SignIn module.UserSignIn
	// Escrow serves module.KeyEscrow (a fake control plane that opens the
	// sealed message with the test escrow key). Nil returns
	// module.ErrNoKeyEscrow, as the real runtime does before enrolment.
	Escrow func(ctx context.Context, req module.EscrowRequest) (module.EscrowAck, error)
	// Terminator and Isolator serve module.LocalTerminate and
	// module.LocalIsolate (a started respond module or a fake). Nil returns
	// module.ErrNoTerminate / module.ErrNoIsolate.
	Terminator module.TerminateProvider
	Isolator   module.IsolateProvider
	// isolation is served by CurrentIsolation; set it with SetIsolation.
	isolation *module.IsolationStatus
	mu        sync.Mutex
	events    []events.Event
	invalid   []error
	completed []command.Result
}

// ControlPlaneEndpoints implements module.ControlPlaneEndpoints from
// ControlPlane and ControlPlaneErr.
func (r *Runtime) ControlPlaneEndpoints(context.Context) ([]netip.AddrPort, error) {
	if r.ControlPlaneErr != nil {
		return nil, r.ControlPlaneErr
	}
	if len(r.ControlPlane) == 0 {
		return nil, errors.New("moduletest: no control-plane endpoints")
	}
	return append([]netip.AddrPort(nil), r.ControlPlane...), nil
}

// QuarantineDetected implements module.LocalQuarantine like the real
// runtime: it stamps this runtime's module name as the detecting module,
// validates the request and forwards it to Quarantine (fails closed when
// nil).
func (r *Runtime) QuarantineDetected(ctx context.Context, path, sha256 string, d module.Detection) (string, error) {
	if r.Quarantine == nil {
		return "", module.ErrNoQuarantine
	}
	d.Module = r.ModuleName()
	if err := d.Validate(sha256); err != nil {
		return "", err
	}
	id, err := r.Quarantine.QuarantineDetected(ctx, path, sha256, d)
	if err == nil && id == "" {
		return "", errors.New("moduletest: quarantine provider returned no id")
	}
	return id, err
}

// EscrowRecoveryKey implements module.KeyEscrow through Escrow.
func (r *Runtime) EscrowRecoveryKey(ctx context.Context, req module.EscrowRequest) (module.EscrowAck, error) {
	if r.Escrow == nil {
		return module.EscrowAck{}, module.ErrNoKeyEscrow
	}
	return r.Escrow(ctx, req)
}

// TerminateTreeDetected implements module.LocalTerminate like the real
// runtime: module stamped, request validated, forwarded to Terminator.
func (r *Runtime) TerminateTreeDetected(ctx context.Context, root module.ProcessRef, d module.Detection) ([]module.TreeKill, error) {
	if r.Terminator == nil {
		return nil, module.ErrNoTerminate
	}
	d.Module = r.ModuleName()
	if err := d.ValidateAction(); err != nil {
		return nil, err
	}
	if root.PID <= 4 || root.Path == "" {
		return nil, errors.New("refused: the tree root needs a user-space pid and its image path")
	}
	return r.Terminator.TerminateTreeDetected(ctx, root, d)
}

// IsolateDetected implements module.LocalIsolate through Isolator.
func (r *Runtime) IsolateDetected(ctx context.Context, d module.Detection) error {
	if r.Isolator == nil {
		return module.ErrNoIsolate
	}
	d.Module = r.ModuleName()
	if err := d.ValidateAction(); err != nil {
		return err
	}
	return r.Isolator.IsolateDetected(ctx, d)
}

// CompleteCommand records late results so tests can assert on them.
func (r *Runtime) CompleteCommand(res command.Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	res.Module = r.ModuleName()
	r.completed = append(r.completed, res)
}

// Completed returns the late results reported so far.
func (r *Runtime) Completed() []command.Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]command.Result(nil), r.completed...)
}

func (r *Runtime) DeviceID() string {
	if r.Device == "" {
		return "DEV-TEST000000000000"
	}
	return r.Device
}

// ModuleName is the name stamped on emitted events.
func (r *Runtime) ModuleName() string {
	if r.Module == "" {
		return "test-module"
	}
	return r.Module
}

func (r *Runtime) Hostname() string {
	if r.Host == "" {
		return "test-host"
	}
	return r.Host
}

// Emit stamps and validates exactly like the production runtime
// (internal/agentrt): module, device id, hostname and event id are filled in.
func (r *Runtime) Emit(e events.Event) error {
	e.Module = r.ModuleName()
	e.DeviceID = r.DeviceID()
	if e.Hostname == "" {
		e.Hostname = r.Hostname()
	}
	if e.ID == "" {
		e.ID = events.NewID(time.Now())
	}
	e.RedactSecrets()
	if err := e.Validate(); err != nil {
		r.mu.Lock()
		r.invalid = append(r.invalid, err)
		r.mu.Unlock()
		return err
	}
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
	return nil
}

func (r *Runtime) Logger() *log.Logger {
	if os.Getenv("MODULETEST_VERBOSE") != "" {
		return log.New(os.Stderr, "[module] ", 0)
	}
	return log.New(io.Discard, "", 0)
}

func (r *Runtime) StateDir() string { return r.Dir }

func (r *Runtime) Budget() module.Budget { return budget{!r.Deny} }

// Events returns a copy of everything emitted so far.
func (r *Runtime) Events() []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]events.Event(nil), r.events...)
}

// Invalid returns validation errors for events the module tried to emit.
func (r *Runtime) Invalid() []error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]error(nil), r.invalid...)
}

type budget struct{ ok bool }

func (b budget) Allow() bool { return b.ok }

// ReadVerifiedArtefact implements module.VerifiedArtefacts from Artefacts.
func (r *Runtime) ReadVerifiedArtefact(kind string) ([]byte, string, error) {
	readable := false
	for _, k := range module.ReadableArtefactKinds {
		readable = readable || k == kind
	}
	if !readable {
		return nil, "", errors.New("artefact kind " + kind + " is not readable by modules")
	}
	r.mu.Lock()
	a, ok := r.Artefacts[kind]
	r.mu.Unlock()
	if !ok {
		return nil, "", module.ErrNoArtefact
	}
	if a.Err != nil {
		return nil, "", a.Err
	}
	return append([]byte(nil), a.Data...), a.Version, nil
}

// DialGateway implements module.GatewayDialer from Gateway.
func (r *Runtime) DialGateway(ctx context.Context, t module.GatewayTarget) (*tls.Conn, error) {
	if r.Gateway == nil {
		return nil, module.ErrNoGatewayDialer
	}
	return r.Gateway(ctx, t)
}

// SetIsolation sets what CurrentIsolation reports (nil: no report).
func (r *Runtime) SetIsolation(s *module.IsolationStatus) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.isolation = s
}

// CurrentIsolation implements module.IsolationView.
func (r *Runtime) CurrentIsolation() *module.IsolationStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.isolation == nil {
		return nil
	}
	c := *r.isolation
	return &c
}

// StartUserSignIn implements module.UserSignIn from SignIn.
func (r *Runtime) StartUserSignIn(ctx context.Context, req module.UserSignInStart) (module.UserSignInStarted, error) {
	if r.SignIn == nil {
		return module.UserSignInStarted{}, module.ErrNoUserSignIn
	}
	return r.SignIn.StartUserSignIn(ctx, req)
}

// RedeemUserSignIn implements module.UserSignIn from SignIn.
func (r *Runtime) RedeemUserSignIn(ctx context.Context, req module.UserSignInRedeem) (module.UserAccessTicket, error) {
	if r.SignIn == nil {
		return module.UserAccessTicket{}, module.ErrNoUserSignIn
	}
	return r.SignIn.RedeemUserSignIn(ctx, req)
}

// EndUserSignIn implements module.UserSignIn from SignIn.
func (r *Runtime) EndUserSignIn(ctx context.Context, ticketID string) error {
	if r.SignIn == nil {
		return module.ErrNoUserSignIn
	}
	return r.SignIn.EndUserSignIn(ctx, ticketID)
}
