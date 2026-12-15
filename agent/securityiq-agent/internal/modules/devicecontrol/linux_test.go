//go:build linux

package devicecontrol

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSysfs builds a sysfs tree: a USB stick (1-1, mass storage, sdb with
// sdb1 mounted at /media/x), a keyboard+storage combo (1-2), a keyboard
// (1-3), a USB disk holding / (1-4) and a Bluetooth adapter (1-5).
func fakeSysfs(t *testing.T) (*sysfs, string) {
	t.Helper()
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	usb := filepath.Join(sys, "bus", "usb", "devices")
	devs := filepath.Join(sys, "devices", "pci0000:00", "usb1")
	w := func(p, v string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dev := func(name, vid, pid, serial, class string, ifs ...string) {
		d := filepath.Join(devs, name)
		w(filepath.Join(d, "idVendor"), vid)
		w(filepath.Join(d, "idProduct"), pid)
		if serial != "" {
			w(filepath.Join(d, "serial"), serial)
		}
		w(filepath.Join(d, "bDeviceClass"), class)
		w(filepath.Join(d, "devnum"), "7")
		w(filepath.Join(d, "product"), "Thing "+name)
		w(filepath.Join(d, "authorized"), "1")
		_ = os.MkdirAll(usb, 0o755)
		_ = os.Symlink(d, filepath.Join(usb, name))
		for i, ic := range ifs {
			parts := strings.Split(ic, "/")
			in := name + ":1." + string(rune('0'+i))
			id := filepath.Join(d, in)
			w(filepath.Join(id, "bInterfaceClass"), parts[0])
			w(filepath.Join(id, "bInterfaceSubClass"), parts[1])
			w(filepath.Join(id, "bInterfaceProtocol"), parts[2])
			w(filepath.Join(id, "authorized"), "1")
			_ = os.Symlink(id, filepath.Join(usb, in))
		}
	}
	w(filepath.Join(devs, "authorized_default"), "1")
	_ = os.MkdirAll(usb, 0o755)
	_ = os.Symlink(devs, filepath.Join(usb, "usb1"))
	dev("1-1", "0781", "5581", "4C530001", "00", "08/06/50")
	dev("1-2", "1234", "0001", "", "00", "03/01/01", "08/06/50")
	dev("1-3", "046D", "C31C", "", "00", "03/01/01")
	dev("1-4", "0bda", "9210", "X", "00", "08/06/50")
	dev("1-5", "8087", "0026", "", "e0", "e0/01/01")
	block := func(disk, under string, parts ...string) {
		b := filepath.Join(sys, "block", disk)
		target := filepath.Join(devs, under, under+":1.0", "host0", "target0", "0:0:0:0")
		_ = os.MkdirAll(target, 0o755)
		_ = os.MkdirAll(b, 0o755)
		_ = os.Symlink(target, filepath.Join(b, "device"))
		for _, p := range parts {
			w(filepath.Join(b, p, "partition"), "1")
		}
	}
	block("sdb", "1-1", "sdb1")
	block("sdc", "1-4", "sdc1")
	mi := filepath.Join(root, "mountinfo")
	w(mi, strings.Join([]string{
		"22 1 8:33 / / rw,relatime shared:1 - ext4 /dev/sdc1 rw",
		`40 22 8:17 / /media/my\040stick rw,nosuid - vfat /dev/sdb1 rw`,
	}, "\n"))
	s := newSysfs(sys, mi, "/dev", filepath.Join(root, "utmp"))
	return s, usb
}

func TestSysfsInventory(t *testing.T) {
	s, _ := fakeSysfs(t)
	devs, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Device{}
	for _, d := range devs {
		by[strings.TrimPrefix(d.InstanceID, "usb:")] = d
	}
	if len(by) != 5 {
		t.Fatalf("devices: %+v", devs)
	}
	if d := by["1-1"]; d.Class != ClassMassStorage || d.VendorID != "0781" || d.Serial != "4C530001" || d.MountPoint != "/media/my stick" || d.Protected || d.HasHID {
		t.Errorf("stick %+v", d)
	}
	if d := by["1-2"]; d.Class != ClassMassStorage || !d.HasHID || !d.InterfaceLevel {
		t.Errorf("combo %+v", d)
	}
	if d := by["1-3"]; d.Class != ClassHID || d.VendorID != "046d" || d.ProductID != "c31c" {
		t.Errorf("keyboard %+v", d)
	}
	if d := by["1-4"]; !d.Protected || !strings.Contains(d.ProtectReason, "system disk") {
		t.Errorf("root disk not protected: %+v", d)
	}
	if d := by["1-5"]; d.Class != ClassBluetooth || !d.Protected {
		t.Errorf("bluetooth adapter %+v", d)
	}
	for _, d := range devs {
		if err := (&eventsCheck{}).valid(d); err != nil {
			t.Errorf("%s: %v", d.Key, err)
		}
	}
}

func TestSysfsBlockOnlyTheStorageInterface(t *testing.T) {
	s, usb := fakeSysfs(t)
	devs, _ := s.List(context.Background())
	var combo, stick Device
	for _, d := range devs {
		switch d.InstanceID {
		case "usb:1-2":
			combo = d
		case "usb:1-1":
			stick = d
		}
	}
	rec := &Record{}
	if _, err := s.Enforce(context.Background(), combo, ActBlock, "", rec); err != nil {
		t.Fatal(err)
	}
	if readTrim(filepath.Join(usb, "1-2:1.1", "authorized")) != "0" || readTrim(filepath.Join(usb, "1-2:1.0", "authorized")) != "1" ||
		readTrim(filepath.Join(usb, "1-2", "authorized")) != "1" {
		t.Fatal("combo: wrong authorized files written (keyboard function must stay)")
	}
	if _, err := s.Enforce(context.Background(), stick, ActBlock, "", rec); err != nil {
		t.Fatal(err)
	}
	if readTrim(filepath.Join(usb, "1-1", "authorized")) != "0" {
		t.Fatal("stick: device not deauthorised")
	}
	for _, k := range []string{combo.Key, stick.Key} {
		if err := s.Release(context.Background(), k, rec); err != nil {
			t.Fatal(err)
		}
	}
	if readTrim(filepath.Join(usb, "1-2:1.1", "authorized")) != "1" || readTrim(filepath.Join(usb, "1-1", "authorized")) != "1" || !rec.empty() {
		t.Fatalf("release incomplete: %+v", rec)
	}
}

func TestSysfsReadOnly(t *testing.T) {
	s, _ := fakeSysfs(t)
	var ro, remounted []string
	s.setReadOnly = func(p string, on bool) error {
		if on {
			ro = append(ro, p)
		}
		return nil
	}
	s.remount = func(src, target string, on bool) error {
		if on {
			remounted = append(remounted, target)
		}
		return nil
	}
	devs, _ := s.List(context.Background())
	var stick Device
	for _, d := range devs {
		if d.InstanceID == "usb:1-1" {
			stick = d
		}
	}
	rec := &Record{}
	if _, err := s.Enforce(context.Background(), stick, ActReadOnly, "", rec); err != nil {
		t.Fatal(err)
	}
	if strings.Join(ro, ",") != "/dev/sdb,/dev/sdb1" || strings.Join(remounted, ",") != "/media/my stick" {
		t.Fatalf("ro %v remount %v", ro, remounted)
	}
	if err := s.Release(context.Background(), stick.Key, rec); err != nil || !rec.empty() {
		t.Fatalf("release %v %+v", err, rec)
	}
}

func TestSysfsStrictMode(t *testing.T) {
	s, usb := fakeSysfs(t)
	rec := &Record{}
	if err := s.ApplyGlobal(context.Background(), Global{Strict: true}, rec); err != nil {
		t.Fatal(err)
	}
	if readTrim(filepath.Join(usb, "usb1", "authorized_default")) != "0" || len(rec.StrictRoots) != 1 {
		t.Fatal("strict mode not applied")
	}
	s.OnStop(rec)
	if readTrim(filepath.Join(usb, "usb1", "authorized_default")) != "1" || len(rec.StrictRoots) != 0 {
		t.Fatal("stop did not restore authorized_default")
	}
	_ = s.ApplyGlobal(context.Background(), Global{Strict: true}, rec)
	if err := s.RemoveGlobal(context.Background(), rec); err != nil || readTrim(filepath.Join(usb, "usb1", "authorized_default")) != "1" {
		t.Fatal("remove did not restore authorized_default")
	}
}

func TestParseUtmp(t *testing.T) {
	rec := func(typ uint16, line, user string) []byte {
		b := make([]byte, utmpSize)
		binary.LittleEndian.PutUint16(b[0:2], typ)
		copy(b[8:40], line)
		copy(b[44:76], user)
		return b
	}
	raw := append(append(append(rec(7, "pts/0", "remote"), rec(8, ":0", "dead")...), rec(7, "tty2", "bob")...), rec(7, ":0", "alice")...)
	if u := parseUtmp(raw); u != "alice" {
		t.Fatalf("got %q", u)
	}
	if u := parseUtmp(rec(7, "pts/1", "carol")); u != "carol" {
		t.Fatalf("got %q", u)
	}
}
