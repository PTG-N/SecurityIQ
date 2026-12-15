//go:build windows

package devicecontrol

import (
	"context"
	"fmt"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The registry writer against a throwaway key under HKCU (never the real
// policy keys): writes the plan, removes what it no longer needs, leaves a
// value it did not write alone, and removes everything it created.
func TestWindowsRegistryPolicyWriter(t *testing.T) {
	base := fmt.Sprintf(`Software\SecurityIQTest\devicecontrol-%d`, time.Now().UnixNano())
	w := &setupAPI{root: syscall.HKEY_CURRENT_USER, base: base}
	t.Cleanup(func() {
		for _, k := range []string{keyRestrictions + `\DenyDeviceIDs`, keyRestrictions + `\AllowInstanceIDs`, keyRestrictions + `\DeniedPolicy`,
			keyRestrictions, `DeviceInstall`, keyRemovable + `\` + guidCDRS, keyRemovable, ""} {
			procDelKey.Call(uintptr(w.root), uintptr(unsafe.Pointer(utf16Ptr(w.full(k)))))
		}
	})
	rec := &Record{}
	g := Global{ClassActions: map[string]string{ClassMassStorage: ActBlock, ClassCDDVD: ActReadOnly}, AllowIDs: []string{"0951:1666:AA11"}, NotifyText: "Blocked"}
	if err := w.ApplyGlobal(context.Background(), g, rec); err != nil {
		t.Fatal(err)
	}
	read := func(key, name string) bool {
		var h syscall.Handle
		if syscall.RegOpenKeyEx(w.root, utf16Ptr(w.full(key)), 0, syscall.KEY_READ, &h) != nil {
			return false
		}
		defer syscall.RegCloseKey(h)
		return valueExists(h, name)
	}
	for _, kv := range [][2]string{{keyRestrictions, "DenyDeviceIDs"}, {keyRestrictions + `\DenyDeviceIDs`, "1"}, {keyRestrictions + `\AllowInstanceIDs`, "1"},
		{keyRestrictions + `\DeniedPolicy`, "DetailText"}, {keyRemovable + `\` + guidCDRS, "Deny_Write"}} {
		if !read(kv[0], kv[1]) {
			t.Errorf("%s\\%s not written", kv[0], kv[1])
		}
	}
	// A value set by someone else is left alone and reported.
	h, _, err := w.createKey(keyRemovable + `\` + guidRemovableRS)
	if err != nil {
		t.Fatal(err)
	}
	_ = setValue(h, regValue{Name: "Deny_Write", DWord: 1})
	syscall.RegCloseKey(h)
	g2 := Global{ClassActions: map[string]string{ClassMassStorage: ActReadOnly}}
	if err := w.ApplyGlobal(context.Background(), g2, rec); err == nil {
		t.Error("a foreign value was not reported")
	}
	if read(keyRestrictions, "DenyDeviceIDs") {
		t.Error("a value no longer in the plan was kept")
	}
	if err := w.RemoveGlobal(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if !read(keyRemovable+`\`+guidRemovableRS, "Deny_Write") {
		t.Error("RemoveGlobal deleted a value it did not write")
	}
	if len(rec.Registry) != 0 && !(len(rec.Registry) == 1 && rec.Registry[0] == keyRemovable+"|") {
		t.Errorf("record after remove: %v", rec.Registry)
	}
}

// SetupAPI enumeration works on a real Windows host (read-only).
func TestWindowsListDevices(t *testing.T) {
	w := newPlatformBackend()
	devs, err := w.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		if err := (eventsCheck{}).valid(d); err != nil {
			t.Errorf("%s: %v", d.Key, err)
		}
	}
	t.Logf("%d devices; console user %q", len(devs), w.ConsoleUser())
}
