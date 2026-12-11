package respond

import (
	"context"
	"errors"
	"fmt"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/command/pathsafe"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

var _ module.QuarantineProvider = (*Module)(nil)

// QuarantineDetected is the automatic quarantine entry point (decision 10,
// module.LocalQuarantine). The runtime calls it on behalf of a detecting
// module (prevent) after checking the Detection; policy (whether automatic
// quarantine is on, the severity threshold, the rate cap) is the caller's.
//
// It runs exactly the QUARANTINE_FILE path: the command catalogue's
// parameter rules (pathsafe.Local for the path, lowercase hex SHA-256),
// then quarantineStore.Quarantine with the same refusals (SR-04 local
// paths, protected and system paths, the agent's state directory and
// executable, the store itself, links in any component (SR-03), the
// store's DACL on Windows). The SHA-256 is required and checked on the
// moved file: a file changed since the scan is put back and refused with
// module.ErrQuarantineChanged. The quarantine id restores with RESTORE_FILE.
//
// Every call, refused or not, emits one response_action with automatic
// true (CONTRACTS.md "Automatic response actions").
func (m *Module) QuarantineDetected(ctx context.Context, path, sha256 string, d module.Detection) (string, error) {
	m.mu.Lock()
	rt, store := m.rt, m.store
	m.mu.Unlock()
	if rt == nil || store == nil {
		return "", errors.New("respond module is not running")
	}
	err := ctx.Err()
	if err == nil {
		err = d.Validate(sha256)
	}
	if err == nil {
		err = checkQuarantineParams(path, sha256)
	}
	var item QuarantineItem
	if err == nil {
		item, err = store.Quarantine(path, sha256, autoCommandID, m.protectedQuarantinePath)
		var mismatch *hashMismatchError
		if errors.As(err, &mismatch) {
			err = fmt.Errorf("%w: %v", module.ErrQuarantineChanged, err)
		}
	}
	raw := map[string]string{"action": string(command.QuarantineFile)}
	if err == nil {
		raw["quarantine_id"] = item.ID
	}
	ev := m.actionEvent("", raw, events.RespQuarantined, err)
	ev.Automatic = true
	if err == nil {
		ev.CommandID = item.CommandID // auto-<quarantine id>
	} else {
		ev.CommandID = events.AutoCommandPrefix + ev.ID
	}
	if d.Severity == events.SevHigh || d.Severity == events.SevCritical {
		ev.Severity = d.Severity
	}
	ev.File = &events.File{Path: path, Size: item.Size}
	if sha256Re.MatchString(sha256) {
		ev.File.SHA256 = sha256
		ev.Raw["sha256"] = sha256
	}
	if d.Name != "" && len(d.Name) <= 128 {
		ev.Rule = &events.Rule{ID: d.Name}
		ev.Raw["detection"] = d.Name
	}
	ev.Raw["automatic"] = true
	ev.Raw["detection_severity"] = string(d.Severity)
	ev.Raw["detected_by"] = d.Module
	if d.EventKey != "" {
		ev.Raw["detection_event_key"] = d.EventKey
	}
	if emitErr := rt.Emit(ev); emitErr != nil {
		rt.Logger().Printf("respond: emit automatic quarantine of %s: %v", path, emitErr)
	}
	if err != nil {
		return "", err
	}
	return item.ID, nil
}

// checkQuarantineParams applies the command catalogue's QUARANTINE_FILE
// parameter rules, which command.Verifier applies to a command.
func checkQuarantineParams(path, sha256 string) error {
	if err := pathsafe.Local(path); err != nil {
		return fmt.Errorf("refused: parameter \"path\": %v", err)
	}
	if !sha256Re.MatchString(sha256) {
		return errors.New("refused: parameter \"sha256\": must be lowercase hex SHA-256")
	}
	return nil
}
