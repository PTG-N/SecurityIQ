//go:build darwin

package devicecontrol

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func platformSupported() error { return nil }
func platformName() string     { return "macos" }

func newPlatformBackend() backend { return &iokit{} }

// iokit is the macOS backend: monitoring through ioreg and diskutil, and
// eject or read-only remount of a mounted disk AFTER it mounted. There is
// no pre-mount block without an Endpoint Security system extension
// (DEVICE-CONTROL.md section 1); other classes cannot be blocked.
type iokit struct {
	disks map[string]macDisk
}

func (k *iokit) Name() string { return "iokit" }

// run executes one of two fixed system tools with arguments built here
// (rule 1): /usr/sbin/ioreg with constant arguments, and /usr/sbin/diskutil
// with a verb from a fixed set and a disk identifier from diskutil's own
// output, checked against ^disk[0-9]+(s[0-9]+)?$.
func run(ctx context.Context, bin string, args ...string) ([]byte, error) {
	switch bin {
	case "/usr/sbin/ioreg":
		if strings.Join(args, " ") != "-a -r -c IOUSBHostDevice -l" {
			return nil, errors.New("ioreg: arguments not allowed")
		}
	case "/usr/sbin/diskutil":
		if len(args) == 3 && args[0] == "list" && args[1] == "-plist" && args[2] == "external" {
			break
		}
		ok := len(args) >= 2
		if ok {
			switch strings.Join(args[:len(args)-1], " ") {
			case "eject", "unmountDisk", "mountDisk", "mount readOnly":
			default:
				ok = false
			}
			id := args[len(args)-1]
			ok = ok && (diskIDRe.MatchString(id) || partIDRe.MatchString(id))
		}
		if !ok {
			return nil, errors.New("diskutil: arguments not allowed")
		}
	default:
		return nil, errors.New("binary not allowed")
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w", filepath.Base(bin), strings.Join(args, " "), err)
	}
	return out, nil
}

func (k *iokit) List(ctx context.Context) ([]Device, error) {
	dl, err := run(ctx, "/usr/sbin/diskutil", "list", "-plist", "external")
	disks := map[string]macDisk{}
	if err == nil {
		if parsed, perr := parseDiskutilList(dl); perr == nil {
			disks = parsed
		}
	}
	k.disks = disks
	io, err := run(ctx, "/usr/sbin/ioreg", "-a", "-r", "-c", "IOUSBHostDevice", "-l")
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(io))) == 0 {
		return nil, nil // no USB devices
	}
	return parseIoregUSB(io, disks)
}

func (k *iokit) ApplyGlobal(context.Context, Global, *Record) error { return nil }
func (k *iokit) RemoveGlobal(context.Context, *Record) error        { return nil }

func (k *iokit) Enforce(ctx context.Context, d Device, action, _ string, rec *Record) (string, error) {
	rec.init()
	if d.Class != ClassMassStorage && d.Class != ClassCDDVD {
		return "none", errUnsupported
	}
	disk := macDiskOf(d)
	if disk == "" {
		return "diskutil", errNotReady // not mounted yet: the disk appears in a moment
	}
	switch action {
	case ActBlock:
		if _, err := run(ctx, "/usr/sbin/diskutil", "eject", disk); err != nil {
			return "diskutil eject", err
		}
		rec.Disabled[d.Key] = "eject:" + disk
		return "diskutil eject (after mount)", nil
	case ActReadOnly:
		if _, err := run(ctx, "/usr/sbin/diskutil", "unmountDisk", disk); err != nil {
			return "diskutil", err
		}
		var mounted []string
		for _, p := range k.disks[disk].Partitions {
			if _, err := run(ctx, "/usr/sbin/diskutil", "mount", "readOnly", p); err == nil {
				mounted = append(mounted, p)
			}
		}
		rec.ReadOnly[d.Key] = "readonly:" + disk + ":" + strings.Join(mounted, ",")
		return "diskutil mount readOnly (after mount)", nil
	}
	return "", fmt.Errorf("unknown action %q", action)
}

func (k *iokit) Release(ctx context.Context, key string, rec *Record) error {
	rec.init()
	var disk string
	if v, ok := rec.Disabled[key]; ok {
		disk = strings.TrimPrefix(v, "eject:")
		delete(rec.Disabled, key)
	} else if v, ok := rec.ReadOnly[key]; ok {
		disk = strings.SplitN(strings.TrimPrefix(v, "readonly:"), ":", 2)[0]
		delete(rec.ReadOnly, key)
		if diskIDRe.MatchString(disk) {
			_, _ = run(ctx, "/usr/sbin/diskutil", "unmountDisk", disk)
		}
	}
	if diskIDRe.MatchString(disk) {
		// An ejected disk is gone until replugged; a failure here is normal.
		_, _ = run(ctx, "/usr/sbin/diskutil", "mountDisk", disk)
	}
	return nil
}

// ConsoleUser: the owner of /dev/console, named by the home folder in
// /Users that the same uid owns (no cgo directory lookup needed).
func (k *iokit) ConsoleUser() string {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return ""
	}
	entries, _ := os.ReadDir("/Users")
	for _, e := range entries {
		if hi, err := os.Stat(filepath.Join("/Users", e.Name())); err == nil {
			if hs, ok := hi.Sys().(*syscall.Stat_t); ok && hs.Uid == st.Uid && e.IsDir() {
				return e.Name()
			}
		}
	}
	return fmt.Sprintf("uid:%d", st.Uid)
}
