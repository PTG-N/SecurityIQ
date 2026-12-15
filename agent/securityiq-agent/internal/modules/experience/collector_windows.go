//go:build windows

package experience

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

// Windows collector: Win32 calls through syscall only (standard library;
// no process is started). Every call is a read.

func sysDLL(name string) *syscall.LazyDLL {
	dir := os.Getenv("SystemRoot")
	if dir == "" {
		dir = `C:\Windows`
	}
	return syscall.NewLazyDLL(dir + `\System32\` + name)
}

var (
	kernel32 = sysDLL("kernel32.dll")
	wevtapi  = sysDLL("wevtapi.dll")
	iphlpapi = sysDLL("iphlpapi.dll")
	wlanapi  = sysDLL("wlanapi.dll")

	procGetSystemTimes        = kernel32.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx  = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetDiskFreeSpaceExW   = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetSystemPowerStatus  = kernel32.NewProc("GetSystemPowerStatus")
	procEvtQuery              = wevtapi.NewProc("EvtQuery")
	procEvtNext               = wevtapi.NewProc("EvtNext")
	procEvtRender             = wevtapi.NewProc("EvtRender")
	procEvtClose              = wevtapi.NewProc("EvtClose")
	procGetBestRoute          = iphlpapi.NewProc("GetBestRoute")
	procGetNetworkParams      = iphlpapi.NewProc("GetNetworkParams")
	procIcmpCreateFile        = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho          = iphlpapi.NewProc("IcmpSendEcho")
	procIcmpCloseHandle       = iphlpapi.NewProc("IcmpCloseHandle")
	procWlanOpenHandle        = wlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle       = wlanapi.NewProc("WlanCloseHandle")
	procWlanEnumInterfaces    = wlanapi.NewProc("WlanEnumInterfaces")
	procWlanQueryInterface    = wlanapi.NewProc("WlanQueryInterface")
	procWlanFreeMemory        = wlanapi.NewProc("WlanFreeMemory")
	ioctlDiskPerformance      = uint32(0x70020)
	evtQueryChannelPath       = uintptr(0x1)
	evtQueryReverseDirection  = uintptr(0x200)
	evtRenderEventXML         = uintptr(1)
	errInsufficientBuffer     = syscall.Errno(122)
	errBufferOverflow         = uintptr(111)
	wlanOpcodeCurrentConn     = uintptr(7)
	wlanStateConnected        = uint32(1)
	wlanInterfaceInfoSize     = 532
	wlanSignalQualityOffset   = 576
	wlanRxRateOffset          = 580
	maxEventsPerQuery         = 500
	winCrashQueryWindowMargin = 2 * time.Minute
)

type windowsCollector struct {
	prevBusy, prevTotal uint64
	lastCrashRecord     uint64
}

func newCollector() collector { return &windowsCollector{} }

type filetime struct{ Low, High uint32 }

func (f filetime) u64() uint64 { return uint64(f.High)<<32 | uint64(f.Low) }

func (c *windowsCollector) CPUPercent() (float64, string, bool) {
	var idle, kern, user filetime
	r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kern)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return 0, "", false
	}
	total := kern.u64() + user.u64() // kernel time includes idle
	busy := total - idle.u64()
	pb, pt := c.prevBusy, c.prevTotal
	c.prevBusy, c.prevTotal = busy, total
	if pt == 0 || total <= pt || busy < pb {
		return 0, "", false
	}
	return 100 * float64(busy-pb) / float64(total-pt), "GetSystemTimes", true
}

type memoryStatusEx struct {
	Length, MemoryLoad                     uint32
	TotalPhys, AvailPhys                   uint64
	TotalPageFile, AvailPageFile           uint64
	TotalVirtual, AvailVirtual, AvailExtVi uint64
}

func (c *windowsCollector) Memory() (float64, uint64, bool) {
	m := memoryStatusEx{Length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m)))
	if r == 0 || m.TotalPhys == 0 {
		return 0, 0, false
	}
	return 100 * float64(m.TotalPhys-m.AvailPhys) / float64(m.TotalPhys), m.TotalPhys / (1 << 20), true
}

func systemDrive() string {
	d := os.Getenv("SystemDrive")
	if len(d) != 2 || d[1] != ':' {
		d = "C:"
	}
	return d + `\`
}

func (c *windowsCollector) Disk() (float64, uint64, bool) {
	p, err := syscall.UTF16PtrFromString(systemDrive())
	if err != nil {
		return 0, 0, false
	}
	var avail, total, free uint64
	r, _, _ := procGetDiskFreeSpaceExW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&avail)),
		uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&free)))
	if r == 0 || total == 0 {
		return 0, 0, false
	}
	return 100 * float64(total-free) / float64(total), avail / (1 << 20), true
}

// DiskQueue: QueueDepth of physical drive 0 (IOCTL_DISK_PERFORMANCE, a
// query; the handle is opened with no read or write access).
func (c *windowsCollector) DiskQueue() (float64, bool) {
	p, _ := syscall.UTF16PtrFromString(`\\.\PhysicalDrive0`)
	h, err := syscall.CreateFile(p, 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, false
	}
	defer syscall.CloseHandle(h)
	var buf [88]byte
	var n uint32
	if err := syscall.DeviceIoControl(h, ioctlDiskPerformance, nil, 0, &buf[0], uint32(len(buf)), &n, nil); err != nil || n < 52 {
		return 0, false
	}
	return float64(binary.LittleEndian.Uint32(buf[48:])), true
}

type systemPowerStatus struct {
	ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag uint8
	BatteryLifeTime, BatteryFullLifeTime                            uint32
}

func (c *windowsCollector) Battery() (batteryInfo, bool) {
	var s systemPowerStatus
	r, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&s)))
	if r == 0 || s.BatteryFlag == 128 || s.BatteryFlag == 255 {
		return batteryInfo{}, false // no system battery, or unknown
	}
	b := batteryInfo{}
	if s.BatteryLifePercent <= 100 {
		b.ChargePct, b.HasCharge = float64(s.BatteryLifePercent), true
	}
	if s.ACLineStatus <= 1 {
		b.OnAC, b.HasACState = s.ACLineStatus == 1, true
	}
	return b, true
}

// queryEvents runs an event-log query (newest first) and returns up to
// max rendered events as XML.
func queryEvents(channel, xpath string, max int) ([]string, error) {
	if err := procEvtQuery.Find(); err != nil {
		return nil, err
	}
	ch, _ := syscall.UTF16PtrFromString(channel)
	q, _ := syscall.UTF16PtrFromString(xpath)
	h, _, e := procEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|evtQueryReverseDirection)
	if h == 0 {
		return nil, fmt.Errorf("EvtQuery(%s): %v", channel, e)
	}
	defer procEvtClose.Call(h)
	var out []string
	buf := make([]uint16, 8192)
	var hs [16]uintptr
	for len(out) < max {
		var got uint32
		r, _, _ := procEvtNext.Call(h, uintptr(len(hs)), uintptr(unsafe.Pointer(&hs[0])), 1000, 0, uintptr(unsafe.Pointer(&got)))
		if r == 0 || got == 0 {
			break
		}
		for i := uint32(0); i < got && int(i) < len(hs); i++ {
			if x, ok := renderXML(hs[i], &buf); ok && len(out) < max {
				out = append(out, x)
			}
			procEvtClose.Call(hs[i])
		}
	}
	return out, nil
}

func renderXML(h uintptr, buf *[]uint16) (string, bool) {
	for tries := 0; tries < 3; tries++ {
		var used, props uint32
		r, _, e := procEvtRender.Call(0, h, evtRenderEventXML, uintptr(len(*buf)*2), uintptr(unsafe.Pointer(&(*buf)[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			n := int(used / 2)
			if n > len(*buf) {
				n = len(*buf)
			}
			return syscall.UTF16ToString((*buf)[:n]), true
		}
		if e != errInsufficientBuffer || used/2 > 1<<20 {
			return "", false
		}
		*buf = make([]uint16, used/2+16)
	}
	return "", false
}

// Boot: the newest event 100 of Diagnostics-Performance in the last 30 days.
func (c *windowsCollector) Boot() (bootInfo, bool) {
	xs, err := queryEvents("Microsoft-Windows-Diagnostics-Performance/Operational",
		"*[System[(EventID=100) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]", 1)
	if err != nil || len(xs) == 0 {
		return bootInfo{}, false
	}
	return winBoot(xs[0])
}

func (c *windowsCollector) Crashes(since, until time.Time) ([]crashRecord, bool) {
	window := time.Since(since) + winCrashQueryWindowMargin
	if window > 24*time.Hour {
		window = 24 * time.Hour
	}
	xpath := fmt.Sprintf("*[System[Provider[@Name='Application Error' or @Name='Application Hang'] and (EventID=1000 or EventID=1002) and TimeCreated[timediff(@SystemTime) <= %d]]]",
		window.Milliseconds())
	xs, err := queryEvents("Application", xpath, maxEventsPerQuery)
	if err != nil {
		return nil, false
	}
	var out []crashRecord
	newest := c.lastCrashRecord
	for _, x := range xs {
		r, rec, ok := winCrash(x)
		if !ok || rec <= c.lastCrashRecord || !r.At.After(since) || r.At.After(until) {
			continue
		}
		if rec > newest {
			newest = rec
		}
		out = append(out, r)
	}
	c.lastCrashRecord = newest
	return out, true
}

func ipv4LE(ip net.IP) uint32 { return binary.LittleEndian.Uint32(ip.To4()) }

func (c *windowsCollector) Network() netInfo {
	n := netInfo{Kind: "none"}
	var row [56]byte
	if r, _, _ := procGetBestRoute.Call(uintptr(ipv4LE(net.IPv4(8, 8, 8, 8))), 0, uintptr(unsafe.Pointer(&row[0]))); r == 0 {
		hop := net.IP(append([]byte(nil), row[12:16]...))
		if !hop.Equal(net.IPv4zero.To4()) {
			n.Gateway, n.Kind = hop, "wired"
		}
	}
	if sig, rate, ok := wlanCurrent(); ok {
		n.Kind = "wifi"
		n.WifiSignal, n.HasSignal = sig, true
		n.LinkMbps, n.HasLink = rate, true
		n.Unavailable = append(n.Unavailable, "wifi_rssi_dbm")
	} else if n.Kind == "wired" {
		n.Unavailable = append(n.Unavailable, "link_mbps")
	}
	n.DNSServers = dnsServers()
	return n
}

// wlanCurrent returns the signal quality (%) and receive rate (Mbps) of the
// first connected WLAN interface. The profile name and SSID in the same
// structure are never read.
func wlanCurrent() (float64, float64, bool) {
	if err := procWlanOpenHandle.Find(); err != nil {
		return 0, 0, false // no WLAN service (servers, VMs)
	}
	var ver uint32
	var h uintptr
	if r, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&ver)), uintptr(unsafe.Pointer(&h))); r != 0 {
		return 0, 0, false
	}
	defer procWlanCloseHandle.Call(h, 0)
	var list unsafe.Pointer
	if r, _, _ := procWlanEnumInterfaces.Call(h, 0, uintptr(unsafe.Pointer(&list))); r != 0 || list == nil {
		return 0, 0, false
	}
	defer procWlanFreeMemory.Call(uintptr(list))
	count := *(*uint32)(list)
	for i := 0; i < int(count) && i < 16; i++ {
		item := unsafe.Add(list, 8+i*wlanInterfaceInfoSize)
		if *(*uint32)(unsafe.Add(item, 528)) != wlanStateConnected {
			continue
		}
		guid := item // the GUID is the first 16 bytes
		var size uint32
		var data unsafe.Pointer
		r, _, _ := procWlanQueryInterface.Call(h, uintptr(guid), wlanOpcodeCurrentConn, 0,
			uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data)), 0)
		if r != 0 || data == nil {
			continue
		}
		var sig, rx uint32
		if size >= uint32(wlanRxRateOffset+4) {
			sig = *(*uint32)(unsafe.Add(data, wlanSignalQualityOffset))
			rx = *(*uint32)(unsafe.Add(data, wlanRxRateOffset))
		}
		procWlanFreeMemory.Call(uintptr(data))
		if size >= uint32(wlanRxRateOffset+4) {
			return float64(sig), float64(rx) / 1000, true
		}
	}
	return 0, 0, false
}

// dnsServers reads FIXED_INFO.DnsServerList (GetNetworkParams).
func dnsServers() []string {
	var size uint32
	if r, _, _ := procGetNetworkParams.Call(0, uintptr(unsafe.Pointer(&size))); r != errBufferOverflow || size == 0 || size > 1<<16 {
		return nil
	}
	buf := make([]byte, size)
	if r, _, _ := procGetNetworkParams.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r != 0 {
		return nil
	}
	ptr := int(unsafe.Sizeof(uintptr(0)))
	off := (264+ptr-1)/ptr*ptr + ptr // after HostName, DomainName and CurrentDnsServer
	base := uintptr(unsafe.Pointer(&buf[0]))
	var out []string
	for i := 0; i < 8 && off >= 0 && off+ptr+16 <= len(buf); i++ {
		raw := buf[off+ptr : off+ptr+16]
		end := 0
		for end < len(raw) && raw[end] != 0 {
			end++
		}
		if ip := net.ParseIP(string(raw[:end])); ip != nil && !ip.IsUnspecified() {
			out = append(out, net.JoinHostPort(ip.String(), "53"))
		}
		var next uintptr
		if ptr == 8 {
			next = uintptr(binary.LittleEndian.Uint64(buf[off:]))
		} else {
			next = uintptr(binary.LittleEndian.Uint32(buf[off:]))
		}
		if next == 0 || next < base || next >= base+uintptr(len(buf)) {
			break
		}
		off = int(next - base)
	}
	return out
}

// Ping uses IcmpSendEcho (no raw socket, no privilege needed).
func (c *windowsCollector) Ping(ctx context.Context, n netInfo, count int, timeout time.Duration) (pingStats, bool) {
	var st pingStats
	if n.Gateway == nil || n.Gateway.To4() == nil {
		return st, false
	}
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		return st, false
	}
	defer procIcmpCloseHandle.Call(h)
	payload := []byte("SIQDEM01")
	reply := make([]byte, 256)
	for i := 0; i < count && ctx.Err() == nil; i++ {
		st.Sent++
		r, _, _ := procIcmpSendEcho.Call(h, uintptr(ipv4LE(n.Gateway)), uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
			0, uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout.Milliseconds()))
		if r == 0 {
			continue
		}
		if binary.LittleEndian.Uint32(reply[4:]) != 0 { // IP_SUCCESS
			continue
		}
		st.Received++
		st.SumMs += float64(binary.LittleEndian.Uint32(reply[8:]))
	}
	return st, true
}

func (c *windowsCollector) OSBuild() string {
	var k syscall.Handle
	p, _ := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`)
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, p, 0, syscall.KEY_READ, &k); err != nil {
		return ""
	}
	defer syscall.RegCloseKey(k)
	build := regString(k, "CurrentBuild")
	if build == "" {
		return ""
	}
	if ubr, ok := regDword(k, "UBR"); ok {
		return "10.0." + build + "." + strconv.FormatUint(uint64(ubr), 10)
	}
	return "10.0." + build
}

func regString(k syscall.Handle, name string) string {
	n, _ := syscall.UTF16PtrFromString(name)
	var typ, size uint32
	buf := make([]uint16, 64)
	size = uint32(len(buf) * 2)
	if err := syscall.RegQueryValueEx(k, n, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size); err != nil || typ != syscall.REG_SZ {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func regDword(k syscall.Handle, name string) (uint32, bool) {
	n, _ := syscall.UTF16PtrFromString(name)
	var typ, v uint32
	size := uint32(4)
	if err := syscall.RegQueryValueEx(k, n, nil, &typ, (*byte)(unsafe.Pointer(&v)), &size); err != nil || typ != syscall.REG_DWORD {
		return 0, false
	}
	return v, true
}
