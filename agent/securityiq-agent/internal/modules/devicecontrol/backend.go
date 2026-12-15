package devicecontrol

import (
	"context"
	"os"
	"sort"

	"github.com/securityiq/agent/internal/events"
)

// Device is one device as a backend sees it.
type Device struct {
	// Key identifies the device for this backend while it is attached
	// (Windows instance id, sysfs path, IOKit registry id, fixture key).
	Key        string `json:"key"`
	VendorID   string `json:"vendor_id,omitempty"`
	ProductID  string `json:"product_id,omitempty"`
	Serial     string `json:"serial,omitempty"`
	Class      string `json:"device_class"`
	Bus        string `json:"bus"`
	Name       string `json:"name,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
	MountPoint string `json:"mount_point,omitempty"`
	// HasHID: the device (or another function of the same physical device)
	// has a human-interface or hub interface; it is never blocked as a whole.
	HasHID bool `json:"has_hid,omitempty"`
	// InterfaceLevel: the backend blocks only the device's functions of the
	// blocked class (a Linux interface, a Windows child or MI_xx node), so a
	// HID function of the same device keeps working.
	InterfaceLevel bool `json:"interface_level,omitempty"`
	// PendingAuth: the OS holds the device unauthorised until the agent
	// decides (Linux strict mode); an allowed device is authorised by Release.
	PendingAuth bool `json:"pending_auth,omitempty"`
	// Protected: the backend found the boot/system disk or the disk with the
	// agent's state on it; never blocked. Reason says which.
	Protected     bool   `json:"protected,omitempty"`
	ProtectReason string `json:"protect_reason,omitempty"`
}

func (d Device) payload() *events.Device {
	class, bus := d.Class, d.Bus
	if !events.DeviceClasses[class] {
		class = ClassOther
	}
	if !events.DeviceBuses[bus] {
		bus = "other"
	}
	return &events.Device{VendorID: lowerHex4(d.VendorID), ProductID: lowerHex4(d.ProductID), Serial: d.Serial, Class: class,
		Bus: bus, Name: d.Name, InstanceID: d.InstanceID, MountPoint: d.MountPoint}
}

// lowerHex4 returns v when it is four lowercase hex digits, else "" (an
// event with a malformed id would be dropped; a missing one is honest).
func lowerHex4(v string) string {
	if len(v) != 4 {
		return ""
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return ""
		}
	}
	return v
}

// Global is the OS-wide part of an applied state (Windows installation and
// removable-storage policies, Linux strict mode).
type Global struct {
	// ClassActions holds every class whose action is block or read_only.
	ClassActions map[string]string
	// AllowIDs: vvvv:pppp and vvvv:pppp:serial that must stay usable (allow
	// list, encrypted models, unexpired exceptions).
	AllowIDs   []string
	NotifyText string
	Strict     bool
}

// Record is what the module changed on the device (enforced.json), so
// REMOVE_DEVICE_CONTROL undoes exactly that and nothing else.
type Record struct {
	// Registry values written (Windows): "<key path>|<value name>".
	Registry []string `json:"registry,omitempty"`
	// Disabled maps a device key to how it was disabled ("devnode",
	// "authorized:<sysfs path>", "eject:<disk>", "fixture").
	Disabled map[string]string `json:"disabled,omitempty"`
	// ReadOnly maps a device key to the read-only mechanism detail.
	ReadOnly map[string]string `json:"read_only,omitempty"`
	// StrictRoots are root hubs set to authorized_default 0 (Linux).
	StrictRoots []string `json:"strict_roots,omitempty"`
}

func (r *Record) init() {
	if r.Disabled == nil {
		r.Disabled = map[string]string{}
	}
	if r.ReadOnly == nil {
		r.ReadOnly = map[string]string{}
	}
}

func (r *Record) empty() bool {
	return len(r.Registry) == 0 && len(r.Disabled) == 0 && len(r.ReadOnly) == 0 && len(r.StrictRoots) == 0
}

// backend is one OS's device source and enforcer. Every mutating method is
// called only from a verified command's effect (DEVICE-CONTROL.md section 3).
type backend interface {
	Name() string
	// List returns the attached devices.
	List(ctx context.Context) ([]Device, error)
	// ApplyGlobal makes the OS-wide settings match g (writing only what it
	// records in rec).
	ApplyGlobal(ctx context.Context, g Global, rec *Record) error
	// Enforce blocks or sets read-only one device; returns the mechanism.
	Enforce(ctx context.Context, d Device, action string, notify string, rec *Record) (string, error)
	// Release undoes Enforce for the device key (the device may be gone).
	Release(ctx context.Context, key string, rec *Record) error
	// RemoveGlobal undoes ApplyGlobal.
	RemoveGlobal(ctx context.Context, rec *Record) error
	// ConsoleUser is the user signed in at the console, or "".
	ConsoleUser() string
}

// fixtureBackend is set only in builds with the devctlfixture tag
// (local-pilot e2e); release builds never contain it.
var fixtureBackend func(dir string) backend

// FixtureEnv names the fixture directory in devctlfixture builds.
const FixtureEnv = "SECURITYIQ_DEVCTL_FIXTURE"

func selectBackend() backend {
	if fixtureBackend != nil {
		if dir := os.Getenv(FixtureEnv); dir != "" {
			return fixtureBackend(dir)
		}
	}
	return newPlatformBackend()
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
