//go:build windows

package devicecontrol

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

func platformSupported() error { return nil }
func platformName() string     { return "windows" }

func newPlatformBackend() backend {
	return &setupAPI{root: syscall.HKEY_LOCAL_MACHINE, base: `SOFTWARE\Policies\Microsoft\Windows`}
}

var (
	modSetupAPI  = syscall.NewLazyDLL("setupapi.dll")
	modCfgMgr    = syscall.NewLazyDLL("cfgmgr32.dll")
	modAdvapi    = syscall.NewLazyDLL("advapi32.dll")
	modKernel32  = syscall.NewLazyDLL("kernel32.dll")
	modWtsapi32  = syscall.NewLazyDLL("wtsapi32.dll")
	procGetClass = modSetupAPI.NewProc("SetupDiGetClassDevsW")
	procEnumInfo = modSetupAPI.NewProc("SetupDiEnumDeviceInfo")
	procInstID   = modSetupAPI.NewProc("SetupDiGetDeviceInstanceIdW")
	procRegProp  = modSetupAPI.NewProc("SetupDiGetDeviceRegistryPropertyW")
	procDestroy  = modSetupAPI.NewProc("SetupDiDestroyDeviceInfoList")
	procLocate   = modCfgMgr.NewProc("CM_Locate_DevNodeW")
	procDisable  = modCfgMgr.NewProc("CM_Disable_DevNode")
	procEnable   = modCfgMgr.NewProc("CM_Enable_DevNode")
	procCreate   = modAdvapi.NewProc("RegCreateKeyExW")
	procSetValue = modAdvapi.NewProc("RegSetValueExW")
	procDelValue = modAdvapi.NewProc("RegDeleteValueW")
	procDelKey   = modAdvapi.NewProc("RegDeleteKeyW")
	procConsole  = modKernel32.NewProc("WTSGetActiveConsoleSessionId")
	procWTSQuery = modWtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFree  = modWtsapi32.NewProc("WTSFreeMemory")
)

const (
	digcfPresent    = 0x2
	digcfAllClasses = 0x4
	spdrpDeviceDesc = 0x0
	spdrpHardwareID = 0x1
	spdrpCompatIDs  = 0x2
	spdrpClassGUID  = 0x8
	spdrpFriendly   = 0xC
	cmLocateNormal  = 0x0
	cmLocatePhantom = 0x1
	cmDisableUINot  = 0x4
	cmDisablePers   = 0x8
	regCreatedNew   = 1
	wtsUserName     = 5
)

type spDevinfoData struct {
	cbSize    uint32
	ClassGUID [16]byte
	DevInst   uint32
	Reserved  uintptr
}

// setupAPI is the Windows backend (user mode, syscall only): SetupAPI for
// inventory, cfgmgr32 to disable and enable device nodes, and the
// documented device-installation and removable-storage policy values.
type setupAPI struct {
	root syscall.Handle
	base string
}

func (w *setupAPI) Name() string { return "setupapi" }

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func multiSZ(buf []uint16) []string {
	var out []string
	start := 0
	for i, c := range buf {
		if c == 0 {
			if i == start {
				break
			}
			out = append(out, string(utf16.Decode(buf[start:i])))
			start = i + 1
		}
	}
	return out
}

func (w *setupAPI) prop(set uintptr, data *spDevinfoData, prop uint32) []uint16 {
	var req uint32
	buf := make([]uint16, 512)
	for tries := 0; tries < 3; tries++ {
		var regType uint32
		r, _, _ := procRegProp.Call(set, uintptr(unsafe.Pointer(data)), uintptr(prop), uintptr(unsafe.Pointer(&regType)),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), uintptr(unsafe.Pointer(&req)))
		if r != 0 {
			return buf
		}
		if req == 0 || int(req) <= len(buf)*2 || req > 1<<20 {
			return nil
		}
		buf = make([]uint16, req/2+1)
	}
	return nil
}

func firstSZ(buf []uint16) string {
	if v := multiSZ(buf); len(v) > 0 {
		return v[0]
	}
	return ""
}

func (w *setupAPI) List(context.Context) ([]Device, error) {
	if err := procGetClass.Find(); err != nil {
		return nil, err
	}
	set, _, e := procGetClass.Call(0, 0, 0, digcfPresent|digcfAllClasses)
	if set == 0 || set == ^uintptr(0) {
		return nil, fmt.Errorf("SetupDiGetClassDevsW: %v", e)
	}
	defer procDestroy.Call(set)
	var out []Device
	for i := uint32(0); i < 100000; i++ {
		data := spDevinfoData{}
		data.cbSize = uint32(unsafe.Sizeof(data))
		r, _, _ := procEnumInfo.Call(set, uintptr(i), uintptr(unsafe.Pointer(&data)))
		if r == 0 {
			break
		}
		idBuf := make([]uint16, 512)
		var req uint32
		if r, _, _ := procInstID.Call(set, uintptr(unsafe.Pointer(&data)), uintptr(unsafe.Pointer(&idBuf[0])), uintptr(len(idBuf)),
			uintptr(unsafe.Pointer(&req))); r == 0 {
			continue
		}
		id := syscall.UTF16ToString(idBuf)
		if !hasPrefixFold(id, `USB\`) && !hasPrefixFold(id, `BTHENUM\`) && !hasPrefixFold(id, `SCSI\`) && !hasPrefixFold(id, `IDE\`) {
			continue
		}
		n := winNode{InstanceID: id, HardwareIDs: multiSZ(w.prop(set, &data, spdrpHardwareID)),
			CompatIDs: multiSZ(w.prop(set, &data, spdrpCompatIDs)), ClassGUID: strings.ToLower(firstSZ(w.prop(set, &data, spdrpClassGUID)))}
		n.Name = firstSZ(w.prop(set, &data, spdrpFriendly))
		if n.Name == "" {
			n.Name = firstSZ(w.prop(set, &data, spdrpDeviceDesc))
		}
		if d, ok := winDevice(n); ok {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Key < out[b].Key })
	return out, nil
}

func locate(instanceID string, flags uintptr) (uint32, error) {
	var inst uint32
	r, _, _ := procLocate.Call(uintptr(unsafe.Pointer(&inst)), uintptr(unsafe.Pointer(utf16Ptr(instanceID))), flags)
	if r != 0 {
		return 0, fmt.Errorf("CM_Locate_DevNodeW %s: CONFIGRET 0x%x", instanceID, r)
	}
	return inst, nil
}

func (w *setupAPI) Enforce(_ context.Context, d Device, action, _ string, rec *Record) (string, error) {
	rec.init()
	switch action {
	case ActBlock:
		inst, err := locate(d.Key, cmLocateNormal)
		if err != nil {
			return "devnode", err
		}
		if r, _, _ := procDisable.Call(uintptr(inst), cmDisableUINot|cmDisablePers); r != 0 {
			return "devnode", fmt.Errorf("CM_Disable_DevNode: CONFIGRET 0x%x", r)
		}
		rec.Disabled[d.Key] = "devnode"
		return "CM_Disable_DevNode", nil
	case ActReadOnly:
		// The removable-storage policy (ApplyGlobal) makes the class
		// read-only; restart the node so a disk already mounted gets it.
		if inst, err := locate(d.Key, cmLocateNormal); err == nil {
			if r, _, _ := procDisable.Call(uintptr(inst), cmDisableUINot); r == 0 {
				procEnable.Call(uintptr(inst), 0)
			}
		}
		rec.ReadOnly[d.Key] = "policy:Deny_Write"
		return "removable storage Deny_Write", nil
	}
	return "", fmt.Errorf("unknown action %q", action)
}

func (w *setupAPI) Release(_ context.Context, key string, rec *Record) error {
	rec.init()
	if _, ok := rec.ReadOnly[key]; ok {
		delete(rec.ReadOnly, key)
		return nil
	}
	if _, ok := rec.Disabled[key]; !ok {
		return nil
	}
	inst, err := locate(key, cmLocateNormal)
	if err != nil {
		if inst, err = locate(key, cmLocatePhantom); err != nil {
			return err // not attached: retried when it is
		}
	}
	if r, _, _ := procEnable.Call(uintptr(inst), 0); r != 0 {
		return fmt.Errorf("CM_Enable_DevNode: CONFIGRET 0x%x", r)
	}
	delete(rec.Disabled, key)
	return nil
}

// ── registry policy values ─────────────────────────────────────────────────

func (w *setupAPI) full(key string) string { return w.base + `\` + key }

func (w *setupAPI) createKey(key string) (syscall.Handle, bool, error) {
	var h syscall.Handle
	var disp uint32
	r, _, _ := procCreate.Call(uintptr(w.root), uintptr(unsafe.Pointer(utf16Ptr(w.full(key)))), 0, 0, 0,
		uintptr(syscall.KEY_READ|syscall.KEY_WRITE), 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disp)))
	if r != 0 {
		return 0, false, fmt.Errorf("RegCreateKeyExW %s: %v", key, syscall.Errno(r))
	}
	return h, disp == regCreatedNew, nil
}

func valueExists(h syscall.Handle, name string) bool {
	var typ, size uint32
	return syscall.RegQueryValueEx(h, utf16Ptr(name), nil, &typ, nil, &size) == nil
}

func setValue(h syscall.Handle, v regValue) error {
	var r uintptr
	if v.IsStr {
		u := utf16.Encode([]rune(v.Str + "\x00"))
		r, _, _ = procSetValue.Call(uintptr(h), uintptr(unsafe.Pointer(utf16Ptr(v.Name))), 0, syscall.REG_SZ,
			uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)*2))
	} else {
		d := v.DWord
		r, _, _ = procSetValue.Call(uintptr(h), uintptr(unsafe.Pointer(utf16Ptr(v.Name))), 0, syscall.REG_DWORD,
			uintptr(unsafe.Pointer(&d)), 4)
	}
	if r != 0 {
		return fmt.Errorf("RegSetValueExW %s: %v", v.Name, syscall.Errno(r))
	}
	return nil
}

func recSplit(e string) (key, name string) {
	i := strings.LastIndex(e, "|")
	if i < 0 {
		return e, ""
	}
	return e[:i], e[i+1:]
}

func (w *setupAPI) deleteValue(key, name string) error {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(w.root, utf16Ptr(w.full(key)), 0, syscall.KEY_WRITE, &h); err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		return err
	}
	defer syscall.RegCloseKey(h)
	r, _, _ := procDelValue.Call(uintptr(h), uintptr(unsafe.Pointer(utf16Ptr(name))))
	if r != 0 && syscall.Errno(r) != syscall.ERROR_FILE_NOT_FOUND {
		return fmt.Errorf("RegDeleteValueW %s\\%s: %v", key, name, syscall.Errno(r))
	}
	return nil
}

// ApplyGlobal writes the plan's values, removes values it wrote before that
// the plan no longer has, and never overwrites a value it did not write
// (Group Policy or MDM got there first: reported, left alone).
func (w *setupAPI) ApplyGlobal(_ context.Context, g Global, rec *Record) error {
	plan := windowsPolicyPlan(g)
	want := map[string]bool{}
	for _, v := range plan {
		want[v.Key+"|"+v.Name] = true
	}
	ours := map[string]bool{}
	for _, e := range rec.Registry {
		ours[e] = true
	}
	var keep []string
	for _, e := range rec.Registry {
		if k, n := recSplit(e); n != "" && !want[e] {
			if err := w.deleteValue(k, n); err != nil {
				keep = append(keep, e)
			}
			continue
		}
		keep = append(keep, e)
	}
	rec.Registry = keep
	var conflicts []string
	for _, v := range plan {
		e := v.Key + "|" + v.Name
		h, created, err := w.createKey(v.Key)
		if err != nil {
			return err
		}
		if created && !ours[v.Key+"|"] {
			rec.Registry = append(rec.Registry, v.Key+"|")
			ours[v.Key+"|"] = true
		}
		if valueExists(h, v.Name) && !ours[e] {
			conflicts = append(conflicts, v.Key+`\`+v.Name)
			syscall.RegCloseKey(h)
			continue
		}
		err = setValue(h, v)
		syscall.RegCloseKey(h)
		if err != nil {
			return err
		}
		if !ours[e] {
			rec.Registry = append(rec.Registry, e)
			ours[e] = true
		}
	}
	w.pruneKeys(rec, want)
	if len(conflicts) > 0 {
		return fmt.Errorf("left alone, already set by another policy source: %s", strings.Join(conflicts, ", "))
	}
	return nil
}

// pruneKeys deletes keys the module created whose values are all gone.
func (w *setupAPI) pruneKeys(rec *Record, want map[string]bool) {
	var keys []string
	for _, e := range rec.Registry {
		if k, n := recSplit(e); n == "" {
			used := false
			for w2 := range want {
				if strings.HasPrefix(w2, k+"|") || strings.HasPrefix(w2, k+`\`) {
					used = true
				}
			}
			if !used {
				keys = append(keys, k)
			}
		}
	}
	sort.Slice(keys, func(a, b int) bool { return len(keys[a]) > len(keys[b]) }) // deepest first
	gone := map[string]bool{}
	for _, k := range keys {
		r, _, _ := procDelKey.Call(uintptr(w.root), uintptr(unsafe.Pointer(utf16Ptr(w.full(k)))))
		if r == 0 || syscall.Errno(r) == syscall.ERROR_FILE_NOT_FOUND {
			gone[k+"|"] = true
		}
	}
	var keep []string
	for _, e := range rec.Registry {
		if !gone[e] {
			keep = append(keep, e)
		}
	}
	rec.Registry = keep
}

func (w *setupAPI) RemoveGlobal(_ context.Context, rec *Record) error {
	var keep []string
	var firstErr error
	for _, e := range rec.Registry {
		if k, n := recSplit(e); n != "" {
			if err := w.deleteValue(k, n); err != nil {
				keep = append(keep, e)
				if firstErr == nil {
					firstErr = err
				}
			}
			continue
		}
		keep = append(keep, e)
	}
	rec.Registry = keep
	w.pruneKeys(rec, map[string]bool{})
	return firstErr
}

// ConsoleUser is the user of the active console session.
func (w *setupAPI) ConsoleUser() string {
	if procConsole.Find() != nil || procWTSQuery.Find() != nil {
		return ""
	}
	sess, _, _ := procConsole.Call()
	if uint32(sess) == 0xFFFFFFFF {
		return ""
	}
	var buf *uint16
	var n uint32
	if r, _, _ := procWTSQuery.Call(0, sess, wtsUserName, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n))); r == 0 || buf == nil {
		return ""
	}
	defer procWTSFree.Call(uintptr(unsafe.Pointer(buf)))
	chars := unsafe.Slice(buf, n/2)
	return syscall.UTF16ToString(chars)
}
