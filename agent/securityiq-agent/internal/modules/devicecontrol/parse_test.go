package devicecontrol

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

type eventsCheck struct{}

// valid runs the event contract on a device payload.
func (eventsCheck) valid(d Device) error {
	e := events.Event{ID: "x", Type: events.DeviceBlocked, Severity: events.SevInfo, OccurredAt: timeNowForTest(), DeviceID: "D", Module: Name, Device: d.payload()}
	return e.Validate()
}

func TestClassify(t *testing.T) {
	cases := []struct {
		dc   uint8
		ifs  []usbInterface
		want string
		hid  bool
	}{
		{0, []usbInterface{{Class: 8, SubClass: 6}}, ClassMassStorage, false},
		{0, []usbInterface{{Class: 8, SubClass: 2}}, ClassCDDVD, false},
		{0, []usbInterface{{Class: 6, SubClass: 1, Protocol: 1}}, ClassMTP, false},
		{0, []usbInterface{{Class: 0xff, Label: "MTP"}}, ClassMTP, false},
		{0, []usbInterface{{Class: 3}, {Class: 8, SubClass: 6}}, ClassMassStorage, true},
		{0, []usbInterface{{Class: 3}}, ClassHID, true},
		{9, nil, ClassHub, true},
		{0xe0, []usbInterface{{Class: 0xe0, SubClass: 1, Protocol: 1}}, ClassBluetooth, false},
		{0, []usbInterface{{Class: 2}, {Class: 0x0a}}, ClassNetwork, false},
		{0, []usbInterface{{Class: 1}, {Class: 3}}, ClassAudio, true},
		{0, nil, ClassOther, false},
	}
	for i, c := range cases {
		got, hid, _ := classify(c.dc, c.ifs)
		if got != c.want || hid != c.hid {
			t.Errorf("%d: got %s/%v want %s/%v", i, got, hid, c.want, c.hid)
		}
	}
}

func TestWindowsNodes(t *testing.T) {
	cases := []struct {
		n    winNode
		ok   bool
		want Device
	}{
		{winNode{InstanceID: `USB\VID_0781&PID_5581\4C530001`, CompatIDs: []string{`USB\Class_08&SubClass_06&Prot_50`, `USB\Class_08&SubClass_06`, `USB\Class_08`}, Name: "USB Mass Storage Device"},
			true, Device{VendorID: "0781", ProductID: "5581", Serial: "4C530001", Class: ClassMassStorage}},
		{winNode{InstanceID: `USB\VID_046D&PID_C52B&MI_01\7&2A1B&0&0001`, CompatIDs: []string{`USB\Class_03&SubClass_01&Prot_02`}},
			true, Device{VendorID: "046d", ProductID: "c52b", Class: ClassHID, InterfaceLevel: true}},
		{winNode{InstanceID: `USB\VID_1234&PID_0001&MI_01\7&2A1B&0&0002`, CompatIDs: []string{`USB\Class_08&SubClass_06&Prot_50`}},
			true, Device{VendorID: "1234", ProductID: "0001", Class: ClassMassStorage, InterfaceLevel: true}},
		{winNode{InstanceID: `USB\VID_18D1&PID_4EE1\0123456789ABCDEF`, CompatIDs: []string{`USB\MS_COMP_MTP`, `USB\Class_FF`}},
			true, Device{VendorID: "18d1", ProductID: "4ee1", Serial: "0123456789ABCDEF", Class: ClassMTP}},
		{winNode{InstanceID: `USB\VID_046D&PID_C52B\5&3&0&1`, CompatIDs: []string{`USB\COMPOSITE`}}, false, Device{}},
		{winNode{InstanceID: `USB\ROOT_HUB30\4&1&0&0`}, false, Device{}},
		{winNode{InstanceID: `BTHENUM\{00001105-0000-1000-8000-00805F9B34FB}_LOCALMFG&0002\7&1&0&000000000000_00000000`, Name: "Phone"},
			true, Device{Class: ClassBluetooth}},
		{winNode{InstanceID: `BTHENUM\{00001124-0000-1000-8000-00805F9B34FB}_VID&0002046D\8&1`}, false, Device{}},
		{winNode{InstanceID: `SCSI\CDROM&VEN_HL-DT-ST\4&1&0&000000`, ClassGUID: guidCDROM}, true, Device{Class: ClassCDDVD}},
		{winNode{InstanceID: `ACPI\PNP0303\4&1`}, false, Device{}},
	}
	for i, c := range cases {
		d, ok := winDevice(c.n)
		if ok != c.ok {
			t.Errorf("%d %s: ok %v", i, c.n.InstanceID, ok)
			continue
		}
		if !ok {
			continue
		}
		if d.VendorID != c.want.VendorID || d.ProductID != c.want.ProductID || d.Serial != c.want.Serial || d.Class != c.want.Class || d.InterfaceLevel != c.want.InterfaceLevel {
			t.Errorf("%d %s: got %+v", i, c.n.InstanceID, d)
		}
		if err := (eventsCheck{}).valid(d); err != nil {
			t.Errorf("%d: %v", i, err)
		}
	}
}

// The installation restriction never denies a keyboard, mouse, HID, hub,
// USB controller or disk-drive id, whatever the policy.
func TestWindowsDenyIDsNeverTouchProtected(t *testing.T) {
	all := Global{ClassActions: map[string]string{}}
	for c := range installDenyIDs {
		all.ClassActions[c] = ActBlock
	}
	all.ClassActions[ClassHID], all.ClassActions[ClassHub] = ActBlock, ActBlock // impossible from policy; still harmless
	for _, v := range windowsPolicyPlan(all) {
		u := strings.ToUpper(v.Str)
		for _, banned := range []string{`CLASS_03`, `CLASS_09`, `{4D36E96B`, `{4D36E96F`, `{745A17A0`, `{36FC9E60`, `{4D36E967`, `ROOT_HUB`} {
			if strings.Contains(u, banned) {
				t.Errorf("plan denies protected id %s", v.Str)
			}
		}
		if v.Name == "DenyDeviceClasses" || v.Name == "DenyDeviceClassesRetroactive" {
			t.Errorf("plan uses %s", v.Name)
		}
	}
}

func TestWindowsPolicyPlan(t *testing.T) {
	g := Global{ClassActions: map[string]string{ClassMassStorage: ActBlock, ClassCDDVD: ActReadOnly}, AllowIDs: []string{"0781:5581", "0951:1666:AA11"},
		NotifyText: strings.Repeat("Blocked by policy. ", 5)}
	got := map[string]string{}
	for _, v := range windowsPolicyPlan(g) {
		val := fmt.Sprint(v.DWord)
		if v.IsStr {
			val = v.Str
		}
		got[v.Key+`\`+v.Name] = val
	}
	want := map[string]string{
		`DeviceInstall\Restrictions\DenyDeviceIDs`:            "1",
		`DeviceInstall\Restrictions\AllowDenyLayered`:         "1",
		`DeviceInstall\Restrictions\DenyDeviceIDs\1`:          `USB\Class_08&SubClass_06`,
		`DeviceInstall\Restrictions\AllowDeviceIDs\1`:         `USB\VID_0781&PID_5581`,
		`DeviceInstall\Restrictions\AllowInstanceIDs\1`:       `USB\VID_0951&PID_1666\AA11`,
		`RemovableStorageDevices\` + guidCDRS + `\Deny_Write`: "1",
		`DeviceInstall\Restrictions\DeniedPolicy\DetailText`:  g.NotifyText,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if s := got[`DeviceInstall\Restrictions\DeniedPolicy\SimpleText`]; len([]rune(s)) > 63 {
		t.Errorf("SimpleText too long: %d", len(s))
	}
	if _, ok := got[`RemovableStorageDevices\`+guidRemovableRS+`\Deny_Read`]; ok {
		t.Error("mass storage block must not use the class-wide Deny_Read (allow-listed disks would break)")
	}
	if len(windowsPolicyPlan(Global{ClassActions: map[string]string{}})) != 0 {
		t.Error("empty state writes values")
	}
}

const ioregFixture = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
	<dict>
		<key>IORegistryEntryName</key><string>Ultra</string>
		<key>idVendor</key><integer>1921</integer>
		<key>idProduct</key><integer>21889</integer>
		<key>USB Serial Number</key><string>4C530001</string>
		<key>USB Product Name</key><string>Ultra</string>
		<key>USB Vendor Name</key><string>SanDisk</string>
		<key>bDeviceClass</key><integer>0</integer>
		<key>locationID</key><integer>336592896</integer>
		<key>sessionID</key><integer>123456</integer>
		<key>IORegistryEntryChildren</key>
		<array>
			<dict>
				<key>IORegistryEntryName</key><string>IOUSBHostInterface@0</string>
				<key>bInterfaceClass</key><integer>8</integer>
				<key>bInterfaceSubClass</key><integer>6</integer>
				<key>bInterfaceProtocol</key><integer>80</integer>
				<key>IORegistryEntryChildren</key>
				<array><dict><key>BSD Name</key><string>disk4</string><key>Removable</key><true/></dict></array>
			</dict>
		</array>
	</dict>
	<dict>
		<key>idVendor</key><integer>1133</integer>
		<key>idProduct</key><integer>49948</integer>
		<key>bDeviceClass</key><integer>0</integer>
		<key>locationID</key><integer>337641472</integer>
		<key>IORegistryEntryChildren</key>
		<array><dict><key>bInterfaceClass</key><integer>3</integer><key>bInterfaceSubClass</key><integer>1</integer><key>bInterfaceProtocol</key><integer>1</integer></dict></array>
	</dict>
</array>
</plist>`

const diskutilFixture = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>AllDisksAndPartitions</key>
	<array>
		<dict>
			<key>DeviceIdentifier</key><string>disk4</string>
			<key>Partitions</key>
			<array><dict><key>DeviceIdentifier</key><string>disk4s1</string><key>MountPoint</key><string>/Volumes/ULTRA</string></dict></array>
		</dict>
		<dict><key>DeviceIdentifier</key><string>disk5; rm -rf /</string></dict>
	</array>
</dict>
</plist>`

func TestMacOSParsers(t *testing.T) {
	disks, err := parseDiskutilList([]byte(diskutilFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(disks) != 1 || disks["disk4"].Mounts[0] != "/Volumes/ULTRA" || disks["disk4"].Partitions[0] != "disk4s1" {
		t.Fatalf("disks %+v", disks)
	}
	devs, err := parseIoregUSB([]byte(ioregFixture), disks)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 2 {
		t.Fatalf("devs %+v", devs)
	}
	st := devs[0]
	if st.VendorID != "0781" || st.ProductID != "5581" || st.Class != ClassMassStorage || st.Serial != "4C530001" || st.MountPoint != "/Volumes/ULTRA" || macDiskOf(st) != "disk4" {
		t.Errorf("stick %+v", st)
	}
	if kb := devs[1]; kb.Class != ClassHID || !kb.HasHID || kb.VendorID != "046d" {
		t.Errorf("keyboard %+v", kb)
	}
	for _, d := range devs {
		if err := (eventsCheck{}).valid(d); err != nil {
			t.Error(err)
		}
	}
	if _, err := parsePlist([]byte(`<plist><dict><key>a</key>`)); err == nil {
		t.Error("truncated plist accepted")
	}
}

func TestDeviceKeyIDs(t *testing.T) {
	if m, e := deviceKeyIDs("0781", "5581", "4C530001"); m != "0781:5581" || e != "0781:5581:4C530001" {
		t.Fatal(m, e)
	}
	if _, e := deviceKeyIDs("0781", "5581", "has space"); e != "" {
		t.Fatal("unusable serial produced an exact id")
	}
	if m, _ := deviceKeyIDs("", "5581", ""); m != "" {
		t.Fatal("missing vid produced an id")
	}
}

func timeNowForTest() time.Time { return time.Now() }
