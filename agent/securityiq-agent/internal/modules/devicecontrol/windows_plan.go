package devicecontrol

import (
	"sort"
	"strconv"
	"strings"
)

// Windows setup class GUIDs (lowercase).
const (
	guidCDROM       = "{4d36e965-e325-11ce-bfc1-08002be10318}"
	guidRemovableRS = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" // removable disks (removable storage access policy)
	guidCDRS        = "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}" // CD and DVD (removable storage access policy)
	obexPushUUID    = "{00001105-0000-1000-8000-00805f9b34fb}"
	obexFileUUID    = "{00001106-0000-1000-8000-00805f9b34fb}"
)

// winNode is one device node from SetupAPI.
type winNode struct {
	InstanceID  string
	HardwareIDs []string
	CompatIDs   []string
	ClassGUID   string
	Name        string
}

func hasPrefixFold(s, p string) bool { return len(s) >= len(p) && strings.EqualFold(s[:len(p)], p) }

// parseUSBInstance reads VID, PID, MI and serial from a USB instance id
// such as USB\VID_0781&PID_5581\4C530001 or USB\VID_046D&PID_C52B&MI_01\7&2a&0&1.
func parseUSBInstance(id string) (vid, pid string, iface bool, serial string) {
	parts := strings.SplitN(id, `\`, 3)
	if len(parts) < 2 || !strings.EqualFold(parts[0], "USB") {
		return "", "", false, ""
	}
	for _, f := range strings.Split(parts[1], "&") {
		switch {
		case hasPrefixFold(f, "VID_") && len(f) == 8:
			vid = strings.ToLower(f[4:])
		case hasPrefixFold(f, "PID_") && len(f) == 8:
			pid = strings.ToLower(f[4:])
		case hasPrefixFold(f, "MI_"):
			iface = true
		}
	}
	if lowerHex4(vid) == "" || lowerHex4(pid) == "" {
		vid, pid = "", ""
	}
	// Windows invents "7&2a1b3c&0&1"-style ids when the device has no serial.
	if len(parts) == 3 && !iface && !strings.Contains(parts[2], "&") {
		serial = parts[2]
	}
	return vid, pid, iface, serial
}

// usbClassFromCompat reads USB\Class_XX&SubClass_YY&Prot_ZZ compatible ids.
func usbClassFromCompat(ids []string) (usbInterface, bool) {
	best := usbInterface{}
	found := false
	for _, id := range ids {
		u := strings.ToUpper(id)
		if strings.Contains(u, `MS_COMP_MTP`) {
			return usbInterface{Class: 0xff, Label: "MTP"}, true
		}
		if !strings.HasPrefix(u, `USB\CLASS_`) {
			continue
		}
		var cur usbInterface
		for _, f := range strings.Split(u[len(`USB\`):], "&") {
			if v, ok := strings.CutPrefix(f, "CLASS_"); ok {
				n, _ := strconv.ParseUint(v, 16, 8)
				cur.Class = uint8(n)
			} else if v, ok := strings.CutPrefix(f, "SUBCLASS_"); ok {
				n, _ := strconv.ParseUint(v, 16, 8)
				cur.SubClass = uint8(n)
			} else if v, ok := strings.CutPrefix(f, "PROT_"); ok {
				n, _ := strconv.ParseUint(v, 16, 8)
				cur.Protocol = uint8(n)
			}
		}
		// The most specific id (with subclass and protocol) comes first.
		if !found {
			best, found = cur, true
		}
	}
	return best, found
}

// winDevice turns a node into a Device, or false when it is not one
// device control reports (system nodes, composite parents, root hubs).
func winDevice(n winNode) (Device, bool) {
	id := n.InstanceID
	d := Device{Key: id, InstanceID: id, Name: n.Name}
	switch {
	case hasPrefixFold(id, `USB\`):
		if hasPrefixFold(id, `USB\ROOT_HUB`) {
			return Device{}, false
		}
		for _, c := range n.CompatIDs {
			if strings.EqualFold(c, `USB\COMPOSITE`) {
				return Device{}, false // its MI_xx children are reported instead
			}
		}
		vid, pid, iface, serial := parseUSBInstance(id)
		d.VendorID, d.ProductID, d.Serial, d.Bus = vid, pid, serial, "usb"
		ui, ok := usbClassFromCompat(n.CompatIDs)
		if !ok {
			ui, ok = usbClassFromCompat(n.HardwareIDs)
		}
		if !ok {
			d.Class = ClassOther
		} else {
			d.Class = interfaceClass(ui)
		}
		d.HasHID = d.Class == ClassHID || d.Class == ClassHub
		// Disabling an MI_xx node turns off that function only.
		d.InterfaceLevel = iface
		if d.Class == ClassBluetooth {
			// The adapter carries Bluetooth keyboards and mice; file transfer
			// is controlled through the OBEX service nodes below.
			d.Protected, d.ProtectReason = true, "bluetooth_adapter (OBEX file transfer is controlled separately)"
		}
		return d, true
	case hasPrefixFold(id, `BTHENUM\`):
		u := strings.ToLower(id)
		if strings.Contains(u, obexPushUUID) || strings.Contains(u, obexFileUUID) {
			d.Class, d.Bus = ClassBluetooth, "bluetooth"
			if strings.Contains(u, obexFileUUID) {
				d.Name = strings.TrimSpace(d.Name + " (OBEX file transfer)")
			} else {
				d.Name = strings.TrimSpace(d.Name + " (OBEX object push)")
			}
			return d, true
		}
		return Device{}, false
	case strings.EqualFold(n.ClassGUID, guidCDROM):
		d.Class, d.Bus = ClassCDDVD, "sata"
		if hasPrefixFold(id, `SCSI\`) {
			d.Bus = "scsi"
		}
		if hasPrefixFold(id, `USBSTOR\`) {
			return Device{}, false // its USB parent is reported and disabled
		}
		return d, true
	}
	return Device{}, false
}

// installDenyIDs are the compatible and hardware ids the device-installation
// restriction may deny, per class. Never a HID, keyboard, mouse, hub, USB
// controller or disk-drive id (TestWindowsDenyIDsNeverTouchProtected).
var installDenyIDs = map[string][]string{
	ClassMassStorage: {`USB\Class_08&SubClass_06`, `USB\Class_08&SubClass_04`},
	ClassCDDVD:       {`USB\Class_08&SubClass_02`, `USB\Class_08&SubClass_05`},
	ClassMTP:         {`USB\Class_06`, `USB\MS_COMP_MTP`},
	ClassBluetooth:   {`BTHENUM\` + obexPushUUID, `BTHENUM\` + obexFileUUID},
	ClassPrinter:     {`USB\Class_07`},
	ClassAudio:       {`USB\Class_01`},
	ClassVideo:       {`USB\Class_0E`},
	ClassSmartCard:   {`USB\Class_0B`},
	ClassNetwork:     {`USB\Class_02`, `USB\Class_0A`},
}

// regValue is one policy value the Windows backend writes. Key is relative
// to the policy base (SOFTWARE\Policies\Microsoft\Windows).
type regValue struct {
	Key   string
	Name  string
	DWord uint32
	Str   string
	IsStr bool
}

// usbAllowID renders an allow id as Windows device or instance ids.
func usbAllowID(id string) (deviceID, instanceID string) {
	parts := strings.Split(id, ":")
	if len(parts) < 2 {
		return "", ""
	}
	dev := `USB\VID_` + strings.ToUpper(parts[0]) + `&PID_` + strings.ToUpper(parts[1])
	if len(parts) == 3 {
		return "", dev + `\` + parts[2]
	}
	return dev, ""
}

const (
	keyRestrictions = `DeviceInstall\Restrictions`
	keyRemovable    = `RemovableStorageDevices`
)

// windowsPolicyPlan is every registry value an applied state needs.
func windowsPolicyPlan(g Global) []regValue {
	var out []regValue
	classes := make([]string, 0, len(g.ClassActions))
	for c := range g.ClassActions {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	var deny []string
	for _, c := range classes {
		if g.ClassActions[c] == ActBlock {
			deny = append(deny, installDenyIDs[c]...)
		}
	}
	if len(deny) > 0 {
		out = append(out, regValue{Key: keyRestrictions, Name: "DenyDeviceIDs", DWord: 1},
			regValue{Key: keyRestrictions, Name: "DenyDeviceIDsRetroactive", DWord: 0},
			regValue{Key: keyRestrictions, Name: "AllowDenyLayered", DWord: 1})
		for i, id := range deny {
			out = append(out, regValue{Key: keyRestrictions + `\DenyDeviceIDs`, Name: strconv.Itoa(i + 1), Str: id, IsStr: true})
		}
		var devIDs, instIDs []string
		for _, a := range g.AllowIDs {
			d, in := usbAllowID(a)
			if d != "" {
				devIDs = append(devIDs, d)
			}
			if in != "" {
				instIDs = append(instIDs, in)
			}
		}
		if len(devIDs) > 0 {
			out = append(out, regValue{Key: keyRestrictions, Name: "AllowDeviceIDs", DWord: 1})
			for i, id := range devIDs {
				out = append(out, regValue{Key: keyRestrictions + `\AllowDeviceIDs`, Name: strconv.Itoa(i + 1), Str: id, IsStr: true})
			}
		}
		if len(instIDs) > 0 {
			out = append(out, regValue{Key: keyRestrictions, Name: "AllowInstanceIDs", DWord: 1})
			for i, id := range instIDs {
				out = append(out, regValue{Key: keyRestrictions + `\AllowInstanceIDs`, Name: strconv.Itoa(i + 1), Str: id, IsStr: true})
			}
		}
		if g.NotifyText != "" {
			simple := g.NotifyText
			if r := []rune(simple); len(r) > 63 {
				simple = string(r[:63])
			}
			out = append(out, regValue{Key: keyRestrictions + `\DeniedPolicy`, Name: "SimpleText", Str: simple, IsStr: true},
				regValue{Key: keyRestrictions + `\DeniedPolicy`, Name: "DetailText", Str: g.NotifyText, IsStr: true})
		}
	}
	switch g.ClassActions[ClassMassStorage] {
	case ActReadOnly:
		out = append(out, regValue{Key: keyRemovable + `\` + guidRemovableRS, Name: "Deny_Write", DWord: 1})
	}
	switch g.ClassActions[ClassCDDVD] {
	case ActReadOnly:
		out = append(out, regValue{Key: keyRemovable + `\` + guidCDRS, Name: "Deny_Write", DWord: 1})
	case ActBlock:
		out = append(out, regValue{Key: keyRemovable + `\` + guidCDRS, Name: "Deny_Read", DWord: 1},
			regValue{Key: keyRemovable + `\` + guidCDRS, Name: "Deny_Write", DWord: 1})
	}
	return out
}
