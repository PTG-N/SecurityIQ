package respond

// Isolation intent: what ISOLATE_ENDPOINT asked for, kept under StateDir so
// that the isolation can be re-asserted when the agent starts (after a
// crash, a service restart or a reboot). Platform-neutral; implements the
// linux lane's proposal 3 (docs/agent/proposals/linux-telemetry-respond.md).
//
// Rule 7 note: re-asserting a previously COMMANDED isolation at start-up is
// a device-state change outside a command handler. It only ever re-applies
// the exact allow list of the original, verified ISOLATE_ENDPOINT command,
// is reported as a response_action carrying that command's id, and is
// undone only by RELEASE_ISOLATION. Documented for the architect in
// docs/agent/proposals/windows-respond-policy.md.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

const isolationIntentFile = "isolation-intent.json"

// isolationIntent is the persisted request.
type isolationIntent struct {
	Allow      []string  `json:"allow"`
	CommandID  string    `json:"command_id"`
	IsolatedAt time.Time `json:"isolated_at"`
	// Options are the respond.isolation options in force when the command
	// ran; re-apply uses them, so a reboot never loosens an isolation
	// before the policy arrives. Absent in records of older agents: then
	// the current policy's options apply.
	Options *IsolationOptions `json:"options,omitempty"`
}

// isolationHealther is optionally implemented by a Responder whose
// isolation can run in a degraded mode (Windows: netsh fallback).
//
// detail is reported even when not degraded (for example which mechanism
// enforces an isolation: "isolation: WFP, 34 persistent filters").
type isolationHealther interface {
	IsolationHealth() (degraded bool, detail string)
}

// isolationOptioner is optionally implemented by a Responder that honours
// respond.isolation (Windows). The module passes the current options
// before every Isolate call, including the re-apply at start.
type isolationOptioner interface {
	SetIsolationOptions(IsolationOptions)
}

// isolationMethoder is implemented by every platform Responder: which
// mechanism enforces the isolation it applied (module.IsolationWFP,
// IsolationNetsh, IsolationNft, IsolationPF), "" when it cannot tell.
type isolationMethoder interface {
	IsolationMethod() string
}

// noteIsolated records the enforcing mechanism after a successful Isolate.
func (m *Module) noteIsolated() {
	method := ""
	if im, ok := m.resp.(isolationMethoder); ok {
		method = im.IsolationMethod()
	}
	m.mu.Lock()
	m.isoMethod = method
	m.mu.Unlock()
}

// IsolationStatus implements module.IsolationReporter for the heartbeat.
// It is read from the persisted isolation record on every call, so it is
// true exactly while an ISOLATE_ENDPOINT is in force and not released,
// including after a restart (the record is what Start re-applies). A
// record that cannot be parsed still means "isolated" (the isolation was
// commanded and never released; Health reports the problem), with no
// since or method. Nil before Start.
func (m *Module) IsolationStatus() *module.IsolationStatus {
	m.mu.Lock()
	rt, method, isoErr := m.rt, m.isoMethod, m.isoErr
	m.mu.Unlock()
	if rt == nil {
		return nil
	}
	in, _, err := readIntent(rt.StateDir())
	switch {
	case err != nil:
		return &module.IsolationStatus{Isolated: true}
	case in == nil:
		return &module.IsolationStatus{}
	}
	if isoErr != nil {
		method = "" // not enforced since the failed re-apply
	}
	return &module.IsolationStatus{Isolated: true, Since: in.IsolatedAt.UTC(), Method: method}
}

func intentPath(stateDir string) string { return filepath.Join(stateDir, isolationIntentFile) }

// writeIntent records an isolation without options (the current policy's
// options apply at re-apply). Kept for the OS lanes' tests.
func writeIntent(stateDir, commandID string, allow []netip.Prefix) error {
	return writeIntentOpts(stateDir, commandID, allow, nil)
}

func writeIntentOpts(stateDir, commandID string, allow []netip.Prefix, opts *IsolationOptions) error {
	in := isolationIntent{CommandID: commandID, IsolatedAt: time.Now().UTC(), Options: opts}
	for _, p := range allow {
		in.Allow = append(in.Allow, p.String())
	}
	return writeJSONAtomic(intentPath(stateDir), in)
}

// readIntent returns nil, nil when the device is not isolated. A corrupt or
// unusable record is an error: the caller must not guess an allow list.
func readIntent(stateDir string) (*isolationIntent, []netip.Prefix, error) {
	b, err := os.ReadFile(intentPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var in isolationIntent
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, nil, fmt.Errorf("isolation record is corrupt: %w", err)
	}
	if in.CommandID == "" || len(in.Allow) == 0 {
		return nil, nil, errors.New("isolation record has no command id or allow list")
	}
	var allow []netip.Prefix
	for _, s := range in.Allow {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() == 0 {
			return nil, nil, fmt.Errorf("isolation record has an invalid allow entry %q", s)
		}
		allow = append(allow, p)
	}
	return &in, allow, nil
}

func removeIntent(stateDir string) error {
	err := os.Remove(intentPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// reapplyTimeout bounds the start-up re-assertion (netsh can be slow).
const reapplyTimeout = 2 * time.Minute

// reapplyIsolation runs at Start. If the state directory says the device is
// isolated, it calls Isolate again with the recorded allow list (Isolate is
// idempotent: on Windows it verifies the WFP filters by key and re-adds any
// that are missing) and reports the outcome as a response_action event
// referencing the original command.
func (m *Module) reapplyIsolation(ctx context.Context) {
	m.mu.Lock()
	rt, resp, opts := m.rt, m.resp, m.cfg.Isolation
	m.mu.Unlock()
	in, allow, err := readIntent(rt.StateDir())
	if in == nil && err == nil {
		return
	}
	if err != nil {
		rt.Logger().Printf("respond: cannot re-apply isolation: %v", err)
		m.mu.Lock()
		m.isoErr = err
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(ctx, reapplyTimeout)
	defer cancel()
	if in.Options != nil {
		opts = *in.Options
	}
	agentPermit := m.prepareIsolation(ctx, opts)
	err = resp.Isolate(ctx, allow)
	if err == nil {
		m.noteIsolated()
	}
	m.mu.Lock()
	m.isoErr = err
	m.mu.Unlock()
	if err != nil {
		rt.Logger().Printf("respond: re-applying isolation of command %s failed: %v", in.CommandID, err)
	}
	list := make([]string, 0, len(allow))
	for _, p := range allow {
		list = append(list, p.String())
	}
	ev := m.actionEvent(in.CommandID, map[string]string{
		"action": "ISOLATE_ENDPOINT", "trigger": "isolation_reapply", "allow": strings.Join(list, ","),
		"agent_permit": agentPermit,
	}, events.RespIsolated, err)
	if emitErr := rt.Emit(ev); emitErr != nil {
		rt.Logger().Printf("respond: emit isolation re-apply event: %v", emitErr)
	}
}
