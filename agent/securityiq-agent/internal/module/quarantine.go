package module

import (
	"context"
	"errors"
	"regexp"

	"github.com/securityiq/agent/internal/events"
)

// LocalQuarantine is an optional Runtime capability (type-asserted, like
// SoftwarePackages): automatic quarantine of a file the calling module has
// just detected as malware (decision 10, docs/agent/decisions/
// 2026-12-11-decisions-10-12.md). It is the only way a module other than
// the quarantine owner may move a file, and it never runs a command.
//
// The runtime routes the call to the one registered module that implements
// QuarantineProvider (respond), so an automatic quarantine goes through
// exactly the same path, refusals and store as QUARANTINE_FILE, and its id
// can be restored with RESTORE_FILE. It fails closed: no provider, a
// provider that is not running, a malformed request or any refusal returns
// an error and nothing is moved.
//
// sha256 is required: the file must still hash to it when it is moved, so
// a file changed since the scan is refused (ErrQuarantineChanged), not
// quarantined blindly. The caller decides whether policy allows the call;
// the provider re-checks nothing about policy, only safety.
type LocalQuarantine interface {
	QuarantineDetected(ctx context.Context, path, sha256 string, d Detection) (quarantineID string, err error)
}

// QuarantineProvider is implemented by the single module that owns the
// quarantine store (respond). The Registry refuses a second provider. The
// runtime has already stamped Detection.Module with the calling module and
// checked the Detection with Validate.
type QuarantineProvider interface {
	QuarantineDetected(ctx context.Context, path, sha256 string, d Detection) (quarantineID string, err error)
}

// Detection describes what triggered an automatic quarantine. It is copied
// into the provider's response_action event.
type Detection struct {
	// Name is the rule or signature name (events.Rule.ID of the detection).
	Name string
	// Severity of the detection: only high or critical may quarantine.
	Severity events.Severity
	// Module is the detecting module. The runtime sets it; a value the
	// caller set is overwritten.
	Module string
	// EventKey links to the detection event when the caller has one.
	EventKey string
}

// Errors of LocalQuarantine.
var (
	// ErrNoQuarantine: no running module provides quarantine on this agent.
	ErrNoQuarantine = errors.New("automatic quarantine is not available: no quarantine provider is running")
	// ErrQuarantineChanged: the file no longer has the detected hash.
	ErrQuarantineChanged = errors.New("refused: file changed since it was scanned")
)

var (
	detectionNameRe = regexp.MustCompile(`^[A-Za-z0-9_.:\-]{1,128}$`)
	detectionSHARe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate checks a request before any provider sees it.
func (d Detection) Validate(sha256 string) error {
	if !detectionNameRe.MatchString(d.Name) {
		return errors.New("refused: detection name must be 1-128 letters, digits or _.:-")
	}
	if d.Severity != events.SevHigh && d.Severity != events.SevCritical {
		return errors.New("refused: only high or critical detections may be quarantined automatically")
	}
	if d.Module == "" {
		return errors.New("refused: detecting module unknown")
	}
	if !detectionSHARe.MatchString(sha256) {
		return errors.New("refused: sha256 must be lowercase hex SHA-256")
	}
	return nil
}
