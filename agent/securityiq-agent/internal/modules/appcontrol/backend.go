package appcontrol

import (
	"context"
	"errors"
	"os"
	"strings"
)

// PolicyFile is one canonical policy document to deploy under its ID.
type PolicyFile struct {
	ID  string
	XML []byte
}

// ActivePolicy is one App Control policy the device reports.
type ActivePolicy struct {
	ID     string `json:"policy_id"`
	BaseID string `json:"base_policy_id,omitempty"`
	Name   string `json:"name,omitempty"`
	// Enforced: loaded and in effect (CiTool IsEnforced); the fixture and
	// the file listing report true for every policy on disk.
	Enforced bool `json:"enforced"`
	OnDisk   bool `json:"on_disk"`
	System   bool `json:"system,omitempty"`
}

// backend deploys and removes the SecurityIQ policy pair. Every
// implementation changes the device only when the module calls Deploy or
// Remove from a command handler or the guardrail suspension.
type backend interface {
	// Method names the mechanism: citool, wmi or fixture.
	Method() string
	// Check reports why App Control cannot be managed here (nil: it can).
	Check(ctx context.Context) error
	// Deploy converts and activates each file, in order (base first).
	Deploy(ctx context.Context, files []PolicyFile) error
	// Remove deactivates the policies with these IDs (only SecurityIQ's).
	// restart: Windows unloads them only at the next restart.
	Remove(ctx context.Context, ids []string) (restart bool, err error)
	// Active lists the policies in force (or on disk, where the device
	// cannot list loaded policies).
	Active(ctx context.Context) ([]ActivePolicy, error)
}

// eventSource reads rendered CodeIntegrity events.
type eventSource interface {
	// Latest is the newest record id in the channel (0: empty).
	Latest(ctx context.Context) (uint64, error)
	// Read returns up to max events with a record id above after, oldest first.
	Read(ctx context.Context, after uint64, max int) ([]string, error)
	// LocalPath maps an NT device path (\Device\HarddiskVolume3\x) to a
	// drive path (C:\x); unknown volumes are returned unchanged.
	LocalPath(nt string) string
}

var errUnsupported = errors.New("Windows App Control is managed on Windows only")

// platformBackend and platformEvents are set by the Windows build
// (backend_windows.go); nil elsewhere.
var (
	platformBackend func(stateDir string) backend
	platformEvents  func() eventSource
)

// fixtureBackend is set only in builds with the appctlfixture tag
// (fixture_tag.go): the local-pilot e2e on Linux. Release builds cannot
// select it.
var fixtureBackend func(dir string) (backend, eventSource)

// FixtureEnv names the fixture directory in appctlfixture builds.
const FixtureEnv = "SECURITYIQ_APPCTL_FIXTURE"

func selectBackend(stateDir string) (backend, eventSource) {
	if fixtureBackend != nil {
		if dir := os.Getenv(FixtureEnv); dir != "" {
			return fixtureBackend(dir)
		}
	}
	if platformBackend == nil {
		return nil, nil
	}
	var src eventSource
	if platformEvents != nil {
		src = platformEvents()
	}
	return platformBackend(stateDir), src
}

// isOurs reports whether id is one of the two SecurityIQ policy IDs.
func isOurs(id string) bool {
	u := normGUID(id)
	return u == BasePolicyID || u == SupplementalPolicyID
}

// normGUID upper-cases a GUID and adds braces.
func normGUID(id string) string {
	u := strings.ToUpper(strings.TrimSpace(id))
	if u != "" && !strings.HasPrefix(u, "{") {
		u = "{" + u + "}"
	}
	return u
}
