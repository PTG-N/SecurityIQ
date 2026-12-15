package devicecontrol

import "strings"

// usbInterface is one USB interface (class codes from the descriptors).
type usbInterface struct {
	Name     string // sysfs interface name or Windows MI_xx
	Class    uint8
	SubClass uint8
	Protocol uint8
	Label    string // interface string ("MTP")
}

// interfaceClass maps a USB interface to a device class.
func interfaceClass(i usbInterface) string {
	switch i.Class {
	case 0x08:
		if i.SubClass == 0x02 || i.SubClass == 0x05 {
			return ClassCDDVD
		}
		return ClassMassStorage
	case 0x06:
		return ClassMTP
	case 0xff:
		if strings.Contains(strings.ToUpper(i.Label), "MTP") {
			return ClassMTP
		}
		return ClassOther
	case 0x07:
		return ClassPrinter
	case 0x01:
		return ClassAudio
	case 0x0e:
		return ClassVideo
	case 0x0b:
		return ClassSmartCard
	case 0x02, 0x0a:
		return ClassNetwork
	case 0xe0:
		if i.SubClass == 0x01 && i.Protocol == 0x01 {
			return ClassBluetooth
		}
		return ClassNetwork
	case 0x03:
		return ClassHID
	case 0x09:
		return ClassHub
	}
	return ClassOther
}

// classRank orders classes when a composite device has several: the most
// data-capable function names the device.
var classRank = map[string]int{
	ClassMassStorage: 10, ClassCDDVD: 9, ClassMTP: 8, ClassBluetooth: 7, ClassNetwork: 6, ClassSmartCard: 5,
	ClassPrinter: 4, ClassVideo: 3, ClassAudio: 2, ClassOther: 1, ClassHID: 0, ClassHub: 0,
}

// classify returns the device class, whether a HID or hub function is
// present, and the interfaces of the chosen class.
func classify(deviceClass uint8, ifs []usbInterface) (string, bool, []usbInterface) {
	hasHID := deviceClass == 0x09 || deviceClass == 0x03
	best, bestRank := "", -1
	byClass := map[string][]usbInterface{}
	for _, i := range ifs {
		c := interfaceClass(i)
		byClass[c] = append(byClass[c], i)
		if c == ClassHID || c == ClassHub {
			hasHID = true
		}
		if r := classRank[c]; r > bestRank {
			best, bestRank = c, r
		}
	}
	if best == "" {
		switch deviceClass {
		case 0x09:
			return ClassHub, true, nil
		case 0x03:
			return ClassHID, true, nil
		}
		return ClassOther, hasHID, nil
	}
	if (best == ClassHID || best == ClassHub) && len(ifs) > 0 {
		return best, true, byClass[best]
	}
	return best, hasHID, byClass[best]
}
