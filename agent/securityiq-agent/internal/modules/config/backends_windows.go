//go:build windows

package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"github.com/securityiq/agent/internal/cfgfacts"
)

func platformBackends() map[string]Backend {
	return map[string]Backend{
		"win.firewall.profiles":   firewallBackend{},
		"win.smb1.disabled":       regBackend{key: cfgfacts.RegSMB1, name: "SMB1", target: fixed(0)},
		"win.lsa.protection":      regBackend{key: cfgfacts.RegLSA, name: "RunAsPPL", target: fixed(1)},
		"win.screen_lock.timeout": regBackend{key: cfgfacts.RegSystemPol, name: "InactivityTimeoutSecs", target: func(p Params) (uint32, bool) { return uint32(p["seconds"]), false }},
		"win.rdp.nla": regBackend{key: cfgfacts.RegRDP, name: "UserAuthentication", target: fixed(1), applicable: func() error {
			if !cfgfacts.KeyExists(cfgfacts.RegRDP) {
				return fmt.Errorf("%w: the RDP-Tcp listener is not configured on this device", ErrNotApplicable)
			}
			return nil
		}},
		"win.defender.realtime": regBackend{key: cfgfacts.RegDefRTP, name: "DisableRealtimeMonitoring", target: func(Params) (uint32, bool) { return 0, true }, applicable: func() error {
			ok, err := cfgfacts.DefenderPresent()
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: Microsoft Defender is not installed or another antivirus is active", ErrNotApplicable)
			}
			return nil
		}},
		"win.guest.disabled":          guestBackend{},
		"win.account_policy.password": passwordBackend{},
		"win.account_policy.lockout":  lockoutBackend{},
		"win.audit_policy.baseline":   auditBackend{},
	}
}

func fixed(v uint32) func(Params) (uint32, bool) {
	return func(Params) (uint32, bool) { return v, false }
}

// ── registry writes (HKLM, 64-bit view, fixed key and value names) ────────

var (
	advapi32           = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKeyEx = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValueEx  = advapi32.NewProc("RegSetValueExW")
	procRegDeleteValue = advapi32.NewProc("RegDeleteValueW")
	procRegCloseKey    = advapi32.NewProc("RegCloseKey")
)

const (
	hkeyLocalMachine = 0x80000002
	keySetValue      = 0x0002
	keyCreateSubKey  = 0x0004
	keyWow64_64      = 0x0100
	regDWORD         = 4
	errFileNotFound  = 2
)

func regSetDWORD(key, name string, v uint32) error {
	k, _ := syscall.UTF16PtrFromString(key)
	var h syscall.Handle
	var disp uint32
	if r, _, _ := procRegCreateKeyEx.Call(hkeyLocalMachine, uintptr(unsafe.Pointer(k)), 0, 0, 0,
		keySetValue|keyCreateSubKey|keyWow64_64, 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disp))); r != 0 {
		return fmt.Errorf("RegCreateKeyEx HKLM\\%s: %w", key, syscall.Errno(r))
	}
	defer procRegCloseKey.Call(uintptr(h))
	n, _ := syscall.UTF16PtrFromString(name)
	if r, _, _ := procRegSetValueEx.Call(uintptr(h), uintptr(unsafe.Pointer(n)), 0, regDWORD, uintptr(unsafe.Pointer(&v)), 4); r != 0 {
		return fmt.Errorf("RegSetValueEx HKLM\\%s\\%s: %w", key, name, syscall.Errno(r))
	}
	return nil
}

func regDelete(key, name string) error {
	k, _ := syscall.UTF16PtrFromString(key)
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(hkeyLocalMachine, k, 0, keySetValue|keyWow64_64, &h); err != nil {
		if err == syscall.Errno(errFileNotFound) {
			return nil
		}
		return fmt.Errorf("open HKLM\\%s: %w", key, err)
	}
	defer syscall.RegCloseKey(h)
	n, _ := syscall.UTF16PtrFromString(name)
	if r, _, _ := procRegDeleteValue.Call(uintptr(h), uintptr(unsafe.Pointer(n))); r != 0 && r != errFileNotFound {
		return fmt.Errorf("RegDeleteValue HKLM\\%s\\%s: %w", key, name, syscall.Errno(r))
	}
	return nil
}

func restoreDWORD(key, name string, d cfgfacts.DWORD) error {
	if d.Exists {
		return regSetDWORD(key, name, d.Value)
	}
	return regDelete(key, name)
}

// notDomainController: account policy on a domain controller is the
// domain's policy; the agent never changes it.
func notDomainController() error {
	if cfgfacts.KeyExists(`SYSTEM\CurrentControlSet\Services\NTDS\Parameters`) {
		return fmt.Errorf("%w: this is a domain controller; local account policy is the domain policy there", ErrNotApplicable)
	}
	return nil
}

// ── one registry DWORD ────────────────────────────────────────────────────

type regBackend struct {
	key, name  string
	target     func(Params) (value uint32, absent bool)
	applicable func() error
}

func (b regBackend) Applicable(context.Context) error {
	if b.applicable != nil {
		return b.applicable()
	}
	return nil
}

func (b regBackend) Read(context.Context) (json.RawMessage, error) {
	d, err := cfgfacts.ReadDWORD(b.key, b.name)
	if err != nil {
		return nil, err
	}
	return mustJSON(d), nil
}

func (b regBackend) InTarget(cur json.RawMessage, p Params) bool {
	var d cfgfacts.DWORD
	if json.Unmarshal(cur, &d) != nil {
		return false
	}
	v, absent := b.target(p)
	if absent {
		return !d.Exists
	}
	return d.Exists && d.Value == v
}

func (b regBackend) Safe(context.Context, Params) error { return nil }

func (b regBackend) Apply(_ context.Context, p Params) error {
	v, absent := b.target(p)
	if absent {
		return regDelete(b.key, b.name)
	}
	return regSetDWORD(b.key, b.name, v)
}

func (b regBackend) Restore(_ context.Context, prev json.RawMessage) error {
	var d cfgfacts.DWORD
	if err := json.Unmarshal(prev, &d); err != nil {
		return err
	}
	return restoreDWORD(b.key, b.name, d)
}

// ── firewall profiles ─────────────────────────────────────────────────────

type firewallBackend struct{}

func (firewallBackend) Applicable(context.Context) error {
	if _, err := programPath("netsh"); err != nil {
		return fmt.Errorf("%w: %v", ErrNotApplicable, err)
	}
	return nil
}

func (firewallBackend) Read(context.Context) (json.RawMessage, error) {
	st := map[string]cfgfacts.DWORD{}
	for _, p := range cfgfacts.FirewallProfiles {
		d, err := cfgfacts.FirewallLocalEnabled(p.Reg)
		if err != nil {
			return nil, err
		}
		st[p.Label] = d
	}
	return mustJSON(st), nil
}

func (firewallBackend) InTarget(cur json.RawMessage, _ Params) bool {
	var st map[string]cfgfacts.DWORD
	if json.Unmarshal(cur, &st) != nil {
		return false
	}
	for _, p := range cfgfacts.FirewallProfiles {
		if d := st[p.Label]; !d.Exists || d.Value != 1 {
			return false
		}
	}
	return true
}

// Safe: a profile whose default outbound action is Block could cut the agent
// off from the control plane when turned on.
func (firewallBackend) Safe(context.Context, Params) error {
	for _, p := range cfgfacts.FirewallProfiles {
		on, err := cfgfacts.FirewallLocalEnabled(p.Reg)
		if err != nil {
			return err
		}
		if on.Exists && on.Value == 1 {
			continue
		}
		block, err := cfgfacts.FirewallBlocksOutbound(p.Reg)
		if err != nil {
			return err
		}
		if block {
			return fmt.Errorf("the %s profile blocks outbound traffic by default; turning it on could cut off the control plane", p.Label)
		}
	}
	return nil
}

func (firewallBackend) Apply(ctx context.Context, _ Params) error {
	for _, p := range cfgfacts.FirewallProfiles {
		if _, err := runFixed(ctx, "netsh", "advfirewall", "set", p.Netsh, "state", "on"); err != nil {
			return err
		}
	}
	return nil
}

func (firewallBackend) Restore(ctx context.Context, prev json.RawMessage) error {
	var st map[string]cfgfacts.DWORD
	if err := json.Unmarshal(prev, &st); err != nil {
		return err
	}
	for _, p := range cfgfacts.FirewallProfiles {
		d := st[p.Label]
		switch {
		case !d.Exists:
			if err := regDelete(cfgfacts.RegFwLocal+`\`+p.Reg, "EnableFirewall"); err != nil {
				return err
			}
		case d.Value == 0:
			if _, err := runFixed(ctx, "netsh", "advfirewall", "set", p.Netsh, "state", "off"); err != nil {
				return err
			}
		}
	}
	return nil
}

// ── Guest account ─────────────────────────────────────────────────────────

type guestBackend struct{}

func (guestBackend) Applicable(context.Context) error { return notDomainController() }

func (guestBackend) Read(context.Context) (json.RawMessage, error) {
	g, err := cfgfacts.ReadGuest()
	if err != nil {
		return nil, err
	}
	return mustJSON(map[string]bool{"disabled": g.Disabled}), nil
}

func (guestBackend) InTarget(cur json.RawMessage, _ Params) bool {
	var m map[string]bool
	return json.Unmarshal(cur, &m) == nil && m["disabled"]
}

func (guestBackend) Safe(context.Context, Params) error  { return nil }
func (guestBackend) Apply(context.Context, Params) error { return cfgfacts.SetGuestDisabled(true) }
func (guestBackend) Restore(_ context.Context, prev json.RawMessage) error {
	var m map[string]bool
	if err := json.Unmarshal(prev, &m); err != nil {
		return err
	}
	return cfgfacts.SetGuestDisabled(m["disabled"])
}

// ── password and lockout policy ───────────────────────────────────────────

type passwordBackend struct{}

func maxAgeSecs(days int) uint32 {
	if days == 0 {
		return cfgfacts.TimeqForever
	}
	return uint32(days) * 86400
}

func (passwordBackend) Applicable(context.Context) error { return notDomainController() }

func (passwordBackend) Read(context.Context) (json.RawMessage, error) {
	p, err := cfgfacts.ReadPasswordPolicy()
	if err != nil {
		return nil, err
	}
	return mustJSON(p), nil
}

func (passwordBackend) InTarget(cur json.RawMessage, p Params) bool {
	var c cfgfacts.PasswordPolicy
	return json.Unmarshal(cur, &c) == nil && c.MinLength == uint32(p["min_length"]) &&
		c.History == uint32(p["history"]) && c.MaxAgeSecs == maxAgeSecs(p["max_age_days"])
}

func (passwordBackend) Safe(context.Context, Params) error { return nil }

func (passwordBackend) Apply(_ context.Context, p Params) error {
	c, err := cfgfacts.ReadPasswordPolicy()
	if err != nil {
		return err
	}
	c.MinLength, c.History, c.MaxAgeSecs = uint32(p["min_length"]), uint32(p["history"]), maxAgeSecs(p["max_age_days"])
	if c.MaxAgeSecs != cfgfacts.TimeqForever && c.MinAgeSecs >= c.MaxAgeSecs {
		return errors.New("the current minimum password age is not below the requested maximum age")
	}
	return cfgfacts.WritePasswordPolicy(c)
}

func (passwordBackend) Restore(_ context.Context, prev json.RawMessage) error {
	var c cfgfacts.PasswordPolicy
	if err := json.Unmarshal(prev, &c); err != nil {
		return err
	}
	return cfgfacts.WritePasswordPolicy(c)
}

type lockoutBackend struct{}

func (lockoutBackend) Applicable(context.Context) error { return notDomainController() }

func (lockoutBackend) Read(context.Context) (json.RawMessage, error) {
	l, err := cfgfacts.ReadLockoutPolicy()
	if err != nil {
		return nil, err
	}
	return mustJSON(l), nil
}

func lockoutTarget(p Params) cfgfacts.LockoutPolicy {
	return cfgfacts.LockoutPolicy{Threshold: uint32(p["threshold"]), DurationSecs: uint32(p["duration_minutes"]) * 60,
		WindowSecs: uint32(p["window_minutes"]) * 60}
}

func (lockoutBackend) InTarget(cur json.RawMessage, p Params) bool {
	var c cfgfacts.LockoutPolicy
	return json.Unmarshal(cur, &c) == nil && c == lockoutTarget(p)
}

// Safe: the bounds (threshold >= 5, duration >= 15 min) are enforced by the
// catalogue; the item is high-impact and needs an approved command.
func (lockoutBackend) Safe(context.Context, Params) error { return nil }

func (lockoutBackend) Apply(_ context.Context, p Params) error {
	return cfgfacts.WriteLockoutPolicy(lockoutTarget(p))
}

func (lockoutBackend) Restore(_ context.Context, prev json.RawMessage) error {
	var c cfgfacts.LockoutPolicy
	if err := json.Unmarshal(prev, &c); err != nil {
		return err
	}
	return cfgfacts.WriteLockoutPolicy(c)
}

// ── audit policy ──────────────────────────────────────────────────────────

type auditBackend struct{}

func (auditBackend) Applicable(context.Context) error { return nil }

func (auditBackend) Read(context.Context) (json.RawMessage, error) {
	v, err := cfgfacts.ReadAuditBaseline()
	if err != nil {
		return nil, err
	}
	return mustJSON(v), nil
}

func (auditBackend) InTarget(cur json.RawMessage, _ Params) bool {
	var v []uint32
	if json.Unmarshal(cur, &v) != nil || len(v) != len(cfgfacts.AuditBaseline) {
		return false
	}
	for _, x := range v {
		if x&(cfgfacts.AuditSuccess|cfgfacts.AuditFailure) != cfgfacts.AuditSuccess|cfgfacts.AuditFailure {
			return false
		}
	}
	return true
}

func (auditBackend) Safe(context.Context, Params) error { return nil }

func (auditBackend) Apply(context.Context, Params) error {
	v, err := cfgfacts.ReadAuditBaseline()
	if err != nil {
		return err
	}
	for i := range v {
		v[i] |= cfgfacts.AuditSuccess | cfgfacts.AuditFailure
	}
	return cfgfacts.WriteAuditBaseline(v)
}

func (auditBackend) Restore(_ context.Context, prev json.RawMessage) error {
	var v []uint32
	if err := json.Unmarshal(prev, &v); err != nil {
		return err
	}
	return cfgfacts.WriteAuditBaseline(v)
}
