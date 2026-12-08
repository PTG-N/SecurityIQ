// Package moduletest gives every lane the same fake Runtime for unit tests.
package moduletest

import (
	"io"
	"log"
	"os"
	"sync"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

var _ module.Runtime = (*Runtime)(nil)

// Runtime records emitted events and rejects invalid ones exactly as the real
// runtime does, so a module that passes here will not be dropped in the field.
type Runtime struct {
	Device  string
	Host    string
	Dir     string
	Deny    bool // when true, Budget().Allow() returns false
	mu      sync.Mutex
	events  []events.Event
	invalid []error
}

func (r *Runtime) DeviceID() string {
	if r.Device == "" {
		return "DEV-TEST000000000000"
	}
	return r.Device
}

func (r *Runtime) Hostname() string {
	if r.Host == "" {
		return "test-host"
	}
	return r.Host
}

func (r *Runtime) Emit(e events.Event) error {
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
