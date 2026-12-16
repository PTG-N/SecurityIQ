//go:build darwin

package experience

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// macOS collector: sysctl, statfs, the routing table and directory
// listings only (no cgo, no IOKit, no process started). Battery, disk
// queue, boot duration and Wi-Fi are not collected (EXPERIENCE.md
// section 9).
type darwinCollector struct{}

func newCollector() collector { return darwinCollector{} }

func (darwinCollector) CPUPercent() (float64, string, bool) {
	raw, err := syscall.Sysctl("vm.loadavg")
	if err != nil {
		return 0, "", false
	}
	l, ok := darwinLoadavg([]byte(raw))
	if !ok {
		return 0, "", false
	}
	pct := 100 * l / float64(runtime.NumCPU())
	if pct > 100 {
		pct = 100
	}
	return pct, "loadavg", true
}

func sysctlUint64(name string) (uint64, bool) {
	raw, err := syscall.Sysctl(name)
	if err != nil || len(raw) == 0 || len(raw) > 8 {
		return 0, false
	}
	b := make([]byte, 8)
	copy(b, raw)
	return binary.LittleEndian.Uint64(b), true
}

func (darwinCollector) Memory() (float64, uint64, bool) {
	level, err := syscall.SysctlUint32("kern.memorystatus_level")
	total, ok := sysctlUint64("hw.memsize")
	if err != nil || !ok || level > 100 || total == 0 {
		return 0, 0, false
	}
	return float64(100 - level), total / (1 << 20), true
}

func (darwinCollector) Disk() (float64, uint64, bool) {
	p := "/System/Volumes/Data"
	if _, err := os.Stat(p); err != nil {
		p = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil || st.Blocks == 0 {
		return 0, 0, false
	}
	used := st.Blocks - st.Bfree
	denom := used + st.Bavail
	if denom == 0 {
		return 0, 0, false
	}
	return 100 * float64(used) / float64(denom), st.Bavail * uint64(st.Bsize) / (1 << 20), true
}

func (darwinCollector) DiskQueue() (float64, bool)   { return 0, false }
func (darwinCollector) Battery() (batteryInfo, bool) { return batteryInfo{}, false }
func (darwinCollector) Boot() (bootInfo, bool)       { return bootInfo{}, false }
func (darwinCollector) Ping(ctx context.Context, n netInfo, count int, timeout time.Duration) (pingStats, bool) {
	if n.Gateway == nil {
		return pingStats{}, false
	}
	return ping(ctx, n.Gateway, count, timeout)
}

// Crashes lists DiagnosticReports file names only (EXPERIENCE.md 1.3).
func (darwinCollector) Crashes(since, until time.Time) ([]crashRecord, bool) {
	dirs := []string{"/Library/Logs/DiagnosticReports"}
	if homes, err := os.ReadDir("/Users"); err == nil {
		for _, h := range homes {
			if h.IsDir() && h.Name() != "Shared" {
				dirs = append(dirs, filepath.Join("/Users", h.Name(), "Library/Logs/DiagnosticReports"))
			}
		}
	}
	var out []crashRecord
	readable := false
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		readable = true
		for _, e := range entries {
			app, hang, ok := diagReportApp(e.Name())
			if !ok || e.IsDir() {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			if t := info.ModTime(); t.After(since) && !t.After(until) {
				out = append(out, crashRecord{App: app, Hang: hang, At: t})
			}
		}
	}
	return out, readable
}

func (darwinCollector) Network() netInfo {
	n := netInfo{Kind: "unknown", Unavailable: []string{"wifi_signal_pct", "link_mbps"}}
	if gw := darwinGateway(); gw != nil {
		n.Gateway = gw
	} else {
		n.Kind = "none"
	}
	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		n.DNSServers = parseResolvConf(data)
	}
	return n
}

// darwinGateway finds the IPv4 default route in the routing table dump.
func darwinGateway() net.IP {
	rib, err := syscall.RouteRIB(syscall.NET_RT_DUMP, 0)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseRoutingMessage(rib)
	if err != nil {
		return nil
	}
	for _, m := range msgs {
		rm, ok := m.(*syscall.RouteMessage)
		if !ok || rm.Header.Flags&syscall.RTF_UP == 0 || rm.Header.Flags&syscall.RTF_GATEWAY == 0 {
			continue
		}
		sas, err := syscall.ParseRoutingSockaddr(rm)
		if err != nil || len(sas) < 2 {
			continue
		}
		dst, ok1 := sas[0].(*syscall.SockaddrInet4)
		gw, ok2 := sas[1].(*syscall.SockaddrInet4)
		if ok1 && ok2 && dst.Addr == [4]byte{} {
			return net.IPv4(gw.Addr[0], gw.Addr[1], gw.Addr[2], gw.Addr[3]).To4()
		}
	}
	return nil
}

func (darwinCollector) OSBuild() string {
	v, err := syscall.Sysctl("kern.osproductversion")
	if err != nil {
		return ""
	}
	if b, err := syscall.Sysctl("kern.osversion"); err == nil && b != "" {
		return "macOS " + v + " (" + b + ")"
	}
	return "macOS " + v
}
