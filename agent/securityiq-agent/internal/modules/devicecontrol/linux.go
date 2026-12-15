//go:build linux

package devicecontrol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

func platformSupported() error { return nil }
func platformName() string     { return "linux" }

func newPlatformBackend() backend {
	return newSysfs("/sys", "/proc/self/mountinfo", "/dev", "/var/run/utmp")
}

// sysfs is the Linux backend: USB sysfs for inventory and the `authorized`
// interface for blocking, BLKROSET plus a read-only remount for read_only.
type sysfs struct {
	sys, mountinfo, dev, utmp string
	// setReadOnly and remount are the device-changing syscalls; variables so
	// tests can observe them without root.
	setReadOnly func(devPath string, ro bool) error
	remount     func(source, target string, ro bool) error
	// protectedMounts: a disk with any of these mounted is never blocked.
	protectedMounts []string
	strict          bool
}

func newSysfs(sys, mountinfo, dev, utmp string) *sysfs {
	s := &sysfs{sys: sys, mountinfo: mountinfo, dev: dev, utmp: utmp, setReadOnly: blkSetRO, remount: remountFS,
		protectedMounts: []string{"/", "/boot", "/boot/efi", "/usr", "/var", "/opt"}}
	if exe, err := os.Executable(); err == nil {
		s.protectedMounts = append(s.protectedMounts, filepath.Dir(exe))
	}
	return s
}

func (s *sysfs) Name() string { return "sysfs" }

func (s *sysfs) usbDir() string { return filepath.Join(s.sys, "bus", "usb", "devices") }

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readHex8(path string) uint8 {
	v, err := strconv.ParseUint(readTrim(path), 16, 8)
	if err != nil {
		return 0
	}
	return uint8(v)
}

type mountEntry struct{ source, target string }

func (s *sysfs) mounts() []mountEntry {
	f, err := os.Open(s.mountinfo)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []mountEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		// id parent major:minor root target opts [optional...] - fstype source superopts
		fields := strings.Fields(sc.Text())
		sep := -1
		for i, x := range fields {
			if x == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || len(fields) < 5 || sep+2 >= len(fields) {
			continue
		}
		out = append(out, mountEntry{source: unescapeMount(fields[sep+2]), target: unescapeMount(fields[4])})
	}
	return out
}

// unescapeMount decodes mountinfo's octal escapes (\040 for a space).
func unescapeMount(v string) string {
	if !strings.Contains(v, `\`) {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+3 < len(v) {
			if n, err := strconv.ParseUint(v[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// disksOf returns the block devices (disk and partitions) under a USB
// device's real sysfs path, and whether one is an optical drive.
func (s *sysfs) disksOf(devReal string) (disks []string, optical bool) {
	entries, _ := os.ReadDir(filepath.Join(s.sys, "block"))
	for _, e := range entries {
		real, err := filepath.EvalSymlinks(filepath.Join(s.sys, "block", e.Name(), "device"))
		if err != nil || !strings.HasPrefix(real, devReal+string(os.PathSeparator)) {
			continue
		}
		disks = append(disks, e.Name())
		if strings.HasPrefix(e.Name(), "sr") {
			optical = true
		}
		parts, _ := os.ReadDir(filepath.Join(s.sys, "block", e.Name()))
		for _, p := range parts {
			if strings.HasPrefix(p.Name(), e.Name()) && readTrim(filepath.Join(s.sys, "block", e.Name(), p.Name(), "partition")) != "" {
				disks = append(disks, p.Name())
			}
		}
	}
	sort.Strings(disks)
	return disks, optical
}

func (s *sysfs) List(context.Context) ([]Device, error) {
	entries, err := os.ReadDir(s.usbDir())
	if err != nil {
		return nil, fmt.Errorf("usb sysfs: %w", err)
	}
	mounts := s.mounts()
	var out []Device
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "usb") || strings.Contains(name, ":") {
			continue // root hubs and interfaces
		}
		dir := filepath.Join(s.usbDir(), name)
		vid := strings.ToLower(readTrim(filepath.Join(dir, "idVendor")))
		if vid == "" {
			continue
		}
		var ifs []usbInterface
		for _, ie := range entries {
			if strings.HasPrefix(ie.Name(), name+":") {
				idir := filepath.Join(s.usbDir(), ie.Name())
				ifs = append(ifs, usbInterface{Name: ie.Name(), Class: readHex8(filepath.Join(idir, "bInterfaceClass")),
					SubClass: readHex8(filepath.Join(idir, "bInterfaceSubClass")), Protocol: readHex8(filepath.Join(idir, "bInterfaceProtocol")),
					Label: readTrim(filepath.Join(idir, "interface"))})
			}
		}
		sort.Slice(ifs, func(a, b int) bool { return ifs[a].Name < ifs[b].Name })
		class, hasHID, _ := classify(readHex8(filepath.Join(dir, "bDeviceClass")), ifs)
		d := Device{
			Key:        name + "#" + readTrim(filepath.Join(dir, "devnum")),
			VendorID:   vid,
			ProductID:  strings.ToLower(readTrim(filepath.Join(dir, "idProduct"))),
			Serial:     readTrim(filepath.Join(dir, "serial")),
			Class:      class,
			Bus:        "usb",
			Name:       strings.TrimSpace(readTrim(filepath.Join(dir, "manufacturer")) + " " + readTrim(filepath.Join(dir, "product"))),
			InstanceID: "usb:" + name,
			HasHID:     hasHID,
			// Every function is its own sysfs interface with an `authorized` file.
			InterfaceLevel: len(ifs) > 0,
			PendingAuth:    s.strict && readTrim(filepath.Join(dir, "authorized")) == "0",
		}
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			disks, optical := s.disksOf(real)
			if optical && d.Class == ClassMassStorage {
				d.Class = ClassCDDVD
			}
			for _, disk := range disks {
				for _, m := range mounts {
					if m.source != filepath.Join(s.dev, disk) {
						continue
					}
					if d.MountPoint == "" {
						d.MountPoint = m.target
					}
					for _, p := range s.protectedMounts {
						if m.target == p || (p != "/" && strings.HasPrefix(m.target, p+"/")) {
							d.Protected, d.ProtectReason = true, "system disk ("+m.target+" is mounted from it)"
						}
					}
				}
			}
		}
		if d.Class == ClassBluetooth {
			// The adapter also carries Bluetooth keyboards and mice; file
			// transfer (OBEX) is not detectable here. Monitor only.
			d.Protected, d.ProtectReason = true, "bluetooth_adapter_monitor_only"
		}
		out = append(out, d)
	}
	return out, nil
}

func writeAuthorized(path, v string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(v)
	return err
}

// interfacesToBlock lists the sysfs `authorized` files to write for d.
func (s *sysfs) interfacesToBlock(d Device) []string {
	name := strings.TrimPrefix(d.InstanceID, "usb:")
	entries, _ := os.ReadDir(s.usbDir())
	var paths []string
	all := true
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), name+":") {
			continue
		}
		idir := filepath.Join(s.usbDir(), e.Name())
		c := interfaceClass(usbInterface{Class: readHex8(filepath.Join(idir, "bInterfaceClass")), SubClass: readHex8(filepath.Join(idir, "bInterfaceSubClass")),
			Protocol: readHex8(filepath.Join(idir, "bInterfaceProtocol")), Label: readTrim(filepath.Join(idir, "interface"))})
		if c == d.Class || (d.Class == ClassCDDVD && c == ClassMassStorage) {
			paths = append(paths, filepath.Join(idir, "authorized"))
		} else {
			all = false
		}
	}
	if len(paths) == 0 || (all && !d.HasHID) {
		return []string{filepath.Join(s.usbDir(), name, "authorized")}
	}
	sort.Strings(paths)
	return paths
}

func (s *sysfs) Enforce(_ context.Context, d Device, action, _ string, rec *Record) (string, error) {
	rec.init()
	switch action {
	case ActBlock:
		paths := s.interfacesToBlock(d)
		var done []string
		for _, p := range paths {
			if err := writeAuthorized(p, "0"); err != nil {
				for _, q := range done {
					_ = writeAuthorized(q, "1")
				}
				return "authorized", err
			}
			done = append(done, p)
		}
		rec.Disabled[d.Key] = "authorized:" + strings.Join(paths, ",")
		if d.PendingAuth {
			// Strict mode: the device itself is unauthorised; authorise it so
			// its other (allowed) functions work, the blocked ones stay off.
			if dev := filepath.Join(s.usbDir(), strings.TrimPrefix(d.InstanceID, "usb:"), "authorized"); len(paths) > 0 && paths[0] != dev {
				_ = writeAuthorized(dev, "1")
			}
		}
		return "authorized", nil
	case ActReadOnly:
		real, err := filepath.EvalSymlinks(filepath.Join(s.usbDir(), strings.TrimPrefix(d.InstanceID, "usb:")))
		if err != nil {
			return "blkroset", err
		}
		disks, _ := s.disksOf(real)
		if len(disks) == 0 {
			return "blkroset", errNotReady
		}
		for _, disk := range disks {
			if err := s.setReadOnly(filepath.Join(s.dev, disk), true); err != nil {
				return "blkroset", err
			}
		}
		var remounted []string
		for _, m := range s.mounts() {
			for _, disk := range disks {
				if m.source == filepath.Join(s.dev, disk) {
					if err := s.remount(m.source, m.target, true); err != nil {
						return "blkroset+remount", err
					}
					remounted = append(remounted, m.target)
				}
			}
		}
		rec.ReadOnly[d.Key] = "blkroset:" + strings.Join(disks, ",") + ";remount:" + strings.Join(remounted, ",")
		return "blkroset+remount", nil
	}
	return "", fmt.Errorf("unknown action %q", action)
}

func (s *sysfs) Release(_ context.Context, key string, rec *Record) error {
	rec.init()
	if v, ok := rec.Disabled[key]; ok {
		for _, p := range strings.Split(strings.TrimPrefix(v, "authorized:"), ",") {
			if p == "" {
				continue
			}
			if err := writeAuthorized(p, "1"); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		delete(rec.Disabled, key)
		return nil
	}
	if v, ok := rec.ReadOnly[key]; ok {
		parts := strings.SplitN(v, ";remount:", 2)
		for _, disk := range strings.Split(strings.TrimPrefix(parts[0], "blkroset:"), ",") {
			if disk == "" {
				continue
			}
			if err := s.setReadOnly(filepath.Join(s.dev, disk), false); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if len(parts) == 2 {
			current := map[string]string{}
			for _, m := range s.mounts() {
				current[m.target] = m.source
			}
			for _, t := range strings.Split(parts[1], ",") {
				if src, ok := current[t]; ok && t != "" {
					_ = s.remount(src, t, false)
				}
			}
		}
		delete(rec.ReadOnly, key)
		return nil
	}
	// Strict mode: authorise an allowed device the kernel held back.
	name := strings.SplitN(key, "#", 2)[0]
	p := filepath.Join(s.usbDir(), name, "authorized")
	if readTrim(p) == "0" {
		return writeAuthorized(p, "1")
	}
	return nil
}

func (s *sysfs) roots() []string {
	entries, _ := os.ReadDir(s.usbDir())
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "usb") {
			out = append(out, filepath.Join(s.usbDir(), e.Name(), "authorized_default"))
		}
	}
	sort.Strings(out)
	return out
}

func (s *sysfs) ApplyGlobal(ctx context.Context, g Global, rec *Record) error {
	if !g.Strict {
		s.strict = false
		return s.RemoveGlobal(ctx, rec)
	}
	s.strict = true
	have := map[string]bool{}
	for _, r := range rec.StrictRoots {
		have[r] = true
	}
	for _, r := range s.roots() {
		if err := writeAuthorized(r, "0"); err != nil {
			return err
		}
		if !have[r] {
			rec.StrictRoots = append(rec.StrictRoots, r)
		}
	}
	return nil
}

func (s *sysfs) RemoveGlobal(_ context.Context, rec *Record) error {
	var firstErr error
	for _, r := range rec.StrictRoots {
		if err := writeAuthorized(r, "1"); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		rec.StrictRoots = nil
	}
	s.strict = false
	return firstErr
}

// OnStop restores authorized_default so new keyboards work while the agent
// is down (fail safe); Start re-applies strict mode.
func (s *sysfs) OnStop(rec *Record) {
	for _, r := range rec.StrictRoots {
		_ = writeAuthorized(r, "1")
	}
	rec.StrictRoots = nil
}

// ConsoleUser reads the utmp USER_PROCESS entries and prefers a graphical
// seat (":0") over a text console.
func (s *sysfs) ConsoleUser() string {
	raw, err := os.ReadFile(s.utmp)
	if err != nil {
		return ""
	}
	return parseUtmp(raw)
}

const utmpSize = 384

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func parseUtmp(raw []byte) string {
	best, bestRank := "", 0
	for off := 0; off+utmpSize <= len(raw); off += utmpSize {
		r := raw[off : off+utmpSize]
		if binary.LittleEndian.Uint16(r[0:2]) != 7 { // USER_PROCESS
			continue
		}
		line, user := cstr(r[8:40]), cstr(r[44:76])
		if user == "" {
			continue
		}
		rank := 1
		switch {
		case strings.HasPrefix(line, ":") || strings.HasPrefix(line, "seat"):
			rank = 3
		case strings.HasPrefix(line, "tty"):
			rank = 2
		}
		if rank > bestRank {
			best, bestRank = user, rank
		}
	}
	return best
}

const blkROSet = 0x125D // BLKROSET

func blkSetRO(devPath string, ro bool) error {
	f, err := os.OpenFile(devPath, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	v := int32(0)
	if ro {
		v = 1
	}
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkROSet, uintptr(unsafe.Pointer(&v))); e != 0 {
		return e
	}
	return nil
}

func remountFS(source, target string, ro bool) error {
	flags := uintptr(syscall.MS_REMOUNT)
	if ro {
		flags |= syscall.MS_RDONLY
	}
	return syscall.Mount(source, target, "", flags, "")
}
