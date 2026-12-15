//go:build windows

package cfgfacts

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// Registry locations the Windows checks read and the config module writes.
// All under HKEY_LOCAL_MACHINE, 64-bit view.
const (
	RegSMB1      = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`            // SMB1
	RegLSA       = `SYSTEM\CurrentControlSet\Control\Lsa`                                 // RunAsPPL
	RegSystemPol = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`            // InactivityTimeoutSecs
	RegRDP       = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp` // UserAuthentication
	RegDefRTP    = `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`    // DisableRealtimeMonitoring
	RegDefender  = `SOFTWARE\Microsoft\Windows Defender`
	RegFwLocal   = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	RegFwPolicy  = `SOFTWARE\Policies\Microsoft\WindowsFirewall`
	RegWinDefend = `SYSTEM\CurrentControlSet\Services\WinDefend`
)

const (
	hkeyLocalMachine = 0x80000002
	keyQueryValue    = 0x0001
	keyWow64_64      = 0x0100
	regDWORD         = 4
	errFileNotFound  = syscall.Errno(2)
)

// DWORD is a registry DWORD that may be absent.
type DWORD struct {
	Exists bool   `json:"exists"`
	Value  uint32 `json:"value"`
}

// ReadDWORD reads HKLM\key\name. Absent key or value is Exists=false.
func ReadDWORD(key, name string) (DWORD, error) {
	k, _ := syscall.UTF16PtrFromString(key)
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(hkeyLocalMachine, k, 0, keyQueryValue|keyWow64_64, &h); err != nil {
		if err == errFileNotFound {
			return DWORD{}, nil
		}
		return DWORD{}, fmt.Errorf("open HKLM\\%s: %w", key, err)
	}
	defer syscall.RegCloseKey(h)
	n, _ := syscall.UTF16PtrFromString(name)
	var typ, size uint32 = 0, 4
	var v uint32
	err := syscall.RegQueryValueEx(h, n, nil, &typ, (*byte)(unsafe.Pointer(&v)), &size)
	if err == errFileNotFound {
		return DWORD{}, nil
	}
	if err != nil {
		return DWORD{}, fmt.Errorf("read HKLM\\%s\\%s: %w", key, name, err)
	}
	if typ != regDWORD {
		return DWORD{}, fmt.Errorf("HKLM\\%s\\%s is type %d, not DWORD", key, name, typ)
	}
	return DWORD{Exists: true, Value: v}, nil
}

// KeyExists reports whether HKLM\key exists.
func KeyExists(key string) bool {
	k, _ := syscall.UTF16PtrFromString(key)
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(hkeyLocalMachine, k, 0, keyQueryValue|keyWow64_64, &h); err != nil {
		return false
	}
	syscall.RegCloseKey(h)
	return true
}

// ── Firewall ──────────────────────────────────────────────────────────────

// FirewallProfiles: registry sub-key names of the three profiles (Private is
// "StandardProfile" in the registry) and their netsh names.
var FirewallProfiles = []struct{ Reg, Netsh, Label string }{
	{"DomainProfile", "domainprofile", "Domain"},
	{"StandardProfile", "privateprofile", "Private"},
	{"PublicProfile", "publicprofile", "Public"},
}

// FirewallLocalEnabled reads the local store's EnableFirewall of a profile
// (what netsh writes).
func FirewallLocalEnabled(regProfile string) (DWORD, error) {
	return ReadDWORD(RegFwLocal+`\`+regProfile, "EnableFirewall")
}

// FirewallBlocksOutbound reports whether a profile's default outbound action
// is Block, from Group Policy or the local store.
func FirewallBlocksOutbound(regProfile string) (bool, error) {
	for _, base := range []string{RegFwPolicy, RegFwLocal} {
		d, err := ReadDWORD(base+`\`+regProfile, "DefaultOutboundAction")
		if err != nil {
			return false, err
		}
		if d.Exists {
			return d.Value == 1, nil
		}
	}
	return false, nil
}

// ── Defender ──────────────────────────────────────────────────────────────

// DefenderPresent: the WinDefend service exists and its Start is not 4
// (disabled), which is how Windows leaves it when another antivirus is active.
func DefenderPresent() (bool, error) {
	d, err := ReadDWORD(RegWinDefend, "Start")
	if err != nil {
		return false, err
	}
	return d.Exists && d.Value != 4, nil
}

// ── Accounts (netapi32) ───────────────────────────────────────────────────

var (
	netapi32              = syscall.NewLazyDLL("netapi32.dll")
	procNetUserModalsGet  = netapi32.NewProc("NetUserModalsGet")
	procNetUserModalsSet  = netapi32.NewProc("NetUserModalsSet")
	procNetUserEnum       = netapi32.NewProc("NetUserEnum")
	procNetUserSetInfo    = netapi32.NewProc("NetUserSetInfo")
	procNetApiBufferFree  = netapi32.NewProc("NetApiBufferFree")
	advapi32              = syscall.NewLazyDLL("advapi32.dll")
	procAuditQuerySystem  = advapi32.NewProc("AuditQuerySystemPolicy")
	procAuditSetSystem    = advapi32.NewProc("AuditSetSystemPolicy")
	procAuditFree         = advapi32.NewProc("AuditFree")
	procLookupPrivilege   = advapi32.NewProc("LookupPrivilegeValueW")
	procAdjustPrivileges  = advapi32.NewProc("AdjustTokenPrivileges")
	errNetUnknownUserGone = errors.New("built-in Guest account (RID 501) not found")
)

// TimeqForever is NetUserModals' "never" for ages and durations.
const TimeqForever = 0xFFFFFFFF

// PasswordPolicy is USER_MODALS_INFO_0 (field order is the Win32 layout).
type PasswordPolicy struct {
	MinLength   uint32 `json:"min_length"`
	MaxAgeSecs  uint32 `json:"max_age_secs"` // TimeqForever = never
	MinAgeSecs  uint32 `json:"min_age_secs"`
	ForceLogoff uint32 `json:"force_logoff"`
	History     uint32 `json:"history"`
}

// LockoutPolicy is USER_MODALS_INFO_3.
type LockoutPolicy struct {
	DurationSecs uint32 `json:"duration_secs"`
	WindowSecs   uint32 `json:"window_secs"`
	Threshold    uint32 `json:"threshold"`
}

func netErr(op string, r uintptr) error {
	if r == 0 {
		return nil
	}
	return fmt.Errorf("%s: NET_API_STATUS %d", op, r)
}

// ReadPasswordPolicy calls NetUserModalsGet level 0 on this machine.
func ReadPasswordPolicy() (PasswordPolicy, error) {
	var buf *PasswordPolicy
	r, _, _ := procNetUserModalsGet.Call(0, 0, uintptr(unsafe.Pointer(&buf)))
	if err := netErr("NetUserModalsGet(0)", r); err != nil {
		return PasswordPolicy{}, err
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	return *buf, nil
}

// WritePasswordPolicy calls NetUserModalsSet level 0 (config module only).
func WritePasswordPolicy(p PasswordPolicy) error {
	r, _, _ := procNetUserModalsSet.Call(0, 0, uintptr(unsafe.Pointer(&p)), 0)
	return netErr("NetUserModalsSet(0)", r)
}

// ReadLockoutPolicy calls NetUserModalsGet level 3.
func ReadLockoutPolicy() (LockoutPolicy, error) {
	var buf *LockoutPolicy
	r, _, _ := procNetUserModalsGet.Call(0, 3, uintptr(unsafe.Pointer(&buf)))
	if err := netErr("NetUserModalsGet(3)", r); err != nil {
		return LockoutPolicy{}, err
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	return *buf, nil
}

// WriteLockoutPolicy calls NetUserModalsSet level 3 (config module only).
func WriteLockoutPolicy(p LockoutPolicy) error {
	r, _, _ := procNetUserModalsSet.Call(0, 3, uintptr(unsafe.Pointer(&p)), 0)
	return netErr("NetUserModalsSet(3)", r)
}

// userInfo20 is USER_INFO_20.
type userInfo20 struct {
	Name     *uint16
	FullName *uint16
	Comment  *uint16
	Flags    uint32
	UserID   uint32
}

const (
	ufAccountDisable = 0x0002
	filterNormal     = 0x0002
	errMoreData      = 234
)

// GuestAccount is the built-in Guest account (RID 501), found by RID so a
// renamed account is still found.
type GuestAccount struct {
	Name     string `json:"name"`
	Disabled bool   `json:"disabled"`
	Flags    uint32 `json:"-"`
}

// ReadGuest enumerates local accounts (NetUserEnum level 20) for RID 501.
func ReadGuest() (GuestAccount, error) {
	var resume uint32
	for {
		var buf *userInfo20
		var read, total uint32
		r, _, _ := procNetUserEnum.Call(0, 20, filterNormal, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF,
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if r != 0 && r != errMoreData {
			return GuestAccount{}, netErr("NetUserEnum(20)", r)
		}
		var found *GuestAccount
		if buf != nil {
			users := unsafe.Slice(buf, read)
			for _, u := range users {
				if u.UserID == 501 {
					found = &GuestAccount{Name: syscall.UTF16ToString(unsafe.Slice(u.Name, 257)),
						Disabled: u.Flags&ufAccountDisable != 0, Flags: u.Flags}
				}
			}
			procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))
		}
		if found != nil {
			return *found, nil
		}
		if r != errMoreData {
			return GuestAccount{}, errNetUnknownUserGone
		}
	}
}

// SetGuestDisabled sets or clears UF_ACCOUNTDISABLE on the Guest account
// (NetUserSetInfo level 1008; config module only).
func SetGuestDisabled(disabled bool) error {
	g, err := ReadGuest()
	if err != nil {
		return err
	}
	flags := g.Flags &^ ufAccountDisable
	if disabled {
		flags |= ufAccountDisable
	}
	name, _ := syscall.UTF16PtrFromString(g.Name)
	r, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(name)), 1008, uintptr(unsafe.Pointer(&flags)), 0)
	return netErr("NetUserSetInfo(1008)", r)
}

// ── Audit policy ──────────────────────────────────────────────────────────

// AuditSubcategory is one advanced audit policy subcategory of the fixed list.
type AuditSubcategory struct {
	Name string
	GUID syscall.GUID
}

func auditGUID(d1 uint32) syscall.GUID {
	return syscall.GUID{Data1: d1, Data2: 0x69AE, Data3: 0x11D9, Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}
}

// AuditBaseline is the fixed list of subcategories the posture check grades
// and win.audit_policy.baseline turns on (success and failure).
var AuditBaseline = []AuditSubcategory{
	{"Security System Extension", auditGUID(0x0CCE9211)},
	{"System Integrity", auditGUID(0x0CCE9212)},
	{"Logon", auditGUID(0x0CCE9215)},
	{"Logoff", auditGUID(0x0CCE9216)},
	{"Account Lockout", auditGUID(0x0CCE9217)},
	{"Special Logon", auditGUID(0x0CCE921B)},
	{"Sensitive Privilege Use", auditGUID(0x0CCE9228)},
	{"Process Creation", auditGUID(0x0CCE922B)},
	{"Audit Policy Change", auditGUID(0x0CCE922F)},
	{"Authentication Policy Change", auditGUID(0x0CCE9230)},
	{"User Account Management", auditGUID(0x0CCE9235)},
	{"Security Group Management", auditGUID(0x0CCE9237)},
}

// AuditSuccess and AuditFailure are POLICY_AUDIT_EVENT_SUCCESS / _FAILURE.
const (
	AuditSuccess = 0x1
	AuditFailure = 0x2
)

type auditPolicyInformation struct {
	Subcategory syscall.GUID
	Info        uint32
	Category    syscall.GUID
}

// enableSecurityPrivilege turns on SeSecurityPrivilege in the process token;
// the audit policy API needs it, and administrators and SYSTEM hold it
// disabled by default.
func enableSecurityPrivilege() error {
	var tok syscall.Token
	p, _ := syscall.GetCurrentProcess()
	if err := syscall.OpenProcessToken(p, syscall.TOKEN_ADJUST_PRIVILEGES|syscall.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer tok.Close()
	name, _ := syscall.UTF16PtrFromString("SeSecurityPrivilege")
	var tp struct {
		Count uint32
		LUID  [2]uint32
		Attr  uint32
	}
	if r, _, err := procLookupPrivilege.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&tp.LUID))); r == 0 {
		return fmt.Errorf("LookupPrivilegeValue: %w", err)
	}
	tp.Count, tp.Attr = 1, 0x2 // SE_PRIVILEGE_ENABLED
	r, _, err := procAdjustPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if r == 0 {
		return fmt.Errorf("AdjustTokenPrivileges: %w", err)
	}
	if errno, ok := err.(syscall.Errno); ok && errno == 1300 { // ERROR_NOT_ALL_ASSIGNED
		return errors.New("SeSecurityPrivilege is not held (not running as administrator or SYSTEM)")
	}
	return nil
}

// ReadAuditBaseline returns the auditing bits of each subcategory of
// AuditBaseline, in its order.
func ReadAuditBaseline() ([]uint32, error) {
	if err := enableSecurityPrivilege(); err != nil {
		return nil, err
	}
	guids := make([]syscall.GUID, len(AuditBaseline))
	for i, s := range AuditBaseline {
		guids[i] = s.GUID
	}
	var out *auditPolicyInformation
	r, _, err := procAuditQuerySystem.Call(uintptr(unsafe.Pointer(&guids[0])), uintptr(len(guids)), uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, fmt.Errorf("AuditQuerySystemPolicy: %w", err)
	}
	defer procAuditFree.Call(uintptr(unsafe.Pointer(out)))
	infos := unsafe.Slice(out, len(guids))
	vals := make([]uint32, len(infos))
	for i, in := range infos {
		vals[i] = in.Info & (AuditSuccess | AuditFailure)
	}
	return vals, nil
}

// WriteAuditBaseline sets each subcategory of AuditBaseline to vals[i]
// (config module only). 0 is POLICY_AUDIT_EVENT_NONE.
func WriteAuditBaseline(vals []uint32) error {
	if len(vals) != len(AuditBaseline) {
		return errors.New("audit policy: wrong number of values")
	}
	if err := enableSecurityPrivilege(); err != nil {
		return err
	}
	// Setting success or failure ADDS to what is there (seen on the Windows
	// CI VM: restoring "success" left "success and failure"). So clear each
	// subcategory (POLICY_AUDIT_EVENT_NONE) and then set exactly vals.
	set := func(info func(i int) uint32) error {
		infos := make([]auditPolicyInformation, 0, len(vals))
		for i, s := range AuditBaseline {
			if v := info(i); v != 0 {
				infos = append(infos, auditPolicyInformation{Subcategory: s.GUID, Info: v})
			}
		}
		if len(infos) == 0 {
			return nil
		}
		r, _, err := procAuditSetSystem.Call(uintptr(unsafe.Pointer(&infos[0])), uintptr(len(infos)))
		if r == 0 {
			return fmt.Errorf("AuditSetSystemPolicy: %w", err)
		}
		return nil
	}
	if err := set(func(int) uint32 { return auditNone }); err != nil {
		return err
	}
	return set(func(i int) uint32 { return vals[i] & (AuditSuccess | AuditFailure) })
}

// auditNone is POLICY_AUDIT_EVENT_NONE.
const auditNone = 0x4
