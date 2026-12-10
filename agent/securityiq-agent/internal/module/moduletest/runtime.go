// Package moduletest gives every lane the same fake Runtime for unit tests.
package moduletest

import (
	"context"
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
	mu              sync.Mutex
	events          []events.Event
	invalid         []error
	completed       []command.Result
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
