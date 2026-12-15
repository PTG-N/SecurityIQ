package devicecontrol

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var diskIDRe = regexp.MustCompile(`^disk[0-9]+$`)
var partIDRe = regexp.MustCompile(`^disk[0-9]+s[0-9]+$`)

// macDisk is one external whole disk from `diskutil list -plist external`.
type macDisk struct {
	ID         string
	Partitions []string
	Mounts     []string
}

// parseDiskutilList reads `diskutil list -plist external`.
func parseDiskutilList(data []byte) (map[string]macDisk, error) {
	v, err := parsePlist(data)
	if err != nil {
		return nil, err
	}
	root, ok := v.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("diskutil: unexpected plist")
	}
	out := map[string]macDisk{}
	arr, _ := root["AllDisksAndPartitions"].([]interface{})
	for _, x := range arr {
		dm, ok := x.(map[string]interface{})
		if !ok {
			continue
		}
		id := pStr(dm, "DeviceIdentifier")
		if !diskIDRe.MatchString(id) {
			continue
		}
		d := macDisk{ID: id}
		if mp := pStr(dm, "MountPoint"); mp != "" {
			d.Mounts = append(d.Mounts, mp)
		}
		for _, key := range []string{"Partitions", "APFSVolumes"} {
			parts, _ := dm[key].([]interface{})
			for _, p := range parts {
				pm, ok := p.(map[string]interface{})
				if !ok {
					continue
				}
				if pid := pStr(pm, "DeviceIdentifier"); partIDRe.MatchString(pid) {
					d.Partitions = append(d.Partitions, pid)
				}
				if mp := pStr(pm, "MountPoint"); mp != "" {
					d.Mounts = append(d.Mounts, mp)
				}
			}
		}
		out[id] = d
	}
	return out, nil
}

// parseIoregUSB reads `ioreg -a -r -c IOUSBHostDevice -l` and the external
// disks, and returns one Device per USB device.
func parseIoregUSB(data []byte, disks map[string]macDisk) ([]Device, error) {
	v, err := parsePlist(data)
	if err != nil {
		return nil, err
	}
	arr, ok := v.([]interface{})
	if !ok {
		if m, isMap := v.(map[string]interface{}); isMap {
			arr = []interface{}{m}
		} else {
			return nil, fmt.Errorf("ioreg: unexpected plist")
		}
	}
	var out []Device
	for _, x := range arr {
		m, ok := x.(map[string]interface{})
		if !ok {
			continue
		}
		vid, okV := pInt(m, "idVendor")
		pid, _ := pInt(m, "idProduct")
		if !okV {
			continue
		}
		devClass, _ := pInt(m, "bDeviceClass")
		var ifs []usbInterface
		var bsd []string
		var walk func(n map[string]interface{}, depth int)
		walk = func(n map[string]interface{}, depth int) {
			if depth > 32 {
				return
			}
			for _, c := range pChildren(n) {
				if ic, ok := pInt(c, "bInterfaceClass"); ok {
					sc, _ := pInt(c, "bInterfaceSubClass")
					pr, _ := pInt(c, "bInterfaceProtocol")
					ifs = append(ifs, usbInterface{Name: pStr(c, "IORegistryEntryName"), Class: uint8(ic), SubClass: uint8(sc), Protocol: uint8(pr),
						Label: pStr(c, "kUSBString", "USB Interface Name")})
				}
				if b := pStr(c, "BSD Name"); diskIDRe.MatchString(b) {
					bsd = append(bsd, b)
				}
				walk(c, depth+1)
			}
		}
		walk(m, 0)
		class, hasHID, _ := classify(uint8(devClass), ifs)
		loc, _ := pInt(m, "locationID")
		sess, _ := pInt(m, "sessionID")
		d := Device{
			Key:        fmt.Sprintf("%x#%d", loc, sess),
			VendorID:   fmt.Sprintf("%04x", vid&0xffff),
			ProductID:  fmt.Sprintf("%04x", pid&0xffff),
			Serial:     pStr(m, "USB Serial Number", "kUSBSerialNumberString"),
			Class:      class,
			Bus:        "usb",
			Name:       strings.TrimSpace(pStr(m, "USB Vendor Name", "kUSBVendorString") + " " + pStr(m, "USB Product Name", "kUSBProductString")),
			InstanceID: fmt.Sprintf("iokit:%x", loc),
			HasHID:     hasHID,
		}
		sort.Strings(bsd)
		for _, b := range bsd {
			if dk, ok := disks[b]; ok {
				d.InstanceID += ";" + b
				if len(dk.Mounts) > 0 && d.MountPoint == "" {
					d.MountPoint = dk.Mounts[0]
				}
				for _, mp := range dk.Mounts {
					if mp == "/" || strings.HasPrefix(mp, "/System") {
						d.Protected, d.ProtectReason = true, "system disk ("+mp+")"
					}
				}
			}
		}
		if d.Class == ClassBluetooth {
			d.Protected, d.ProtectReason = true, "bluetooth_adapter_monitor_only"
		}
		out = append(out, d)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Key < out[b].Key })
	return out, nil
}

// macDiskOf returns the whole-disk id recorded in a Device's InstanceID.
func macDiskOf(d Device) string {
	parts := strings.Split(d.InstanceID, ";")
	for _, p := range parts[1:] {
		if diskIDRe.MatchString(p) {
			return p
		}
	}
	return ""
}
