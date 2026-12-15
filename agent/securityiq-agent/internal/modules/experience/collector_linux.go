//go:build linux

package experience

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// userHZ is the kernel's USER_HZ (clock ticks in /proc/<pid>/stat), 100 on
// every mainstream Linux architecture; reading it needs sysconf (cgo).
const userHZ = 100

// linuxCollector reads /proc and /sys. root is "" in production; tests
// point it at a fixture tree.
type linuxCollector struct {
	root string

	prevBusy, prevTotal uint64
	prevWeighted        uint64
	prevAt              time.Time
	disks               map[string]bool
}

func newCollector() collector { return &linuxCollector{} }

func (c *linuxCollector) read(p string) ([]byte, error) {
	return os.ReadFile(filepath.Join(c.root, p))
}

func (c *linuxCollector) CPUPercent() (float64, string, bool) {
	data, err := c.read("/proc/stat")
	if err != nil {
		return 0, "", false
	}
	busy, total, ok := parseProcStatCPU(data)
	if !ok {
		return 0, "", false
	}
	pb, pt := c.prevBusy, c.prevTotal
	c.prevBusy, c.prevTotal = busy, total
	if pt == 0 || total <= pt || busy < pb {
		return 0, "", false
	}
	return 100 * float64(busy-pb) / float64(total-pt), "proc_stat", true
}

func (c *linuxCollector) Memory() (float64, uint64, bool) {
	data, err := c.read("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	return parseMeminfo(data)
}

func (c *linuxCollector) Disk() (float64, uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(filepath.Join(c.root, "/"), &st); err != nil || st.Blocks == 0 {
		return 0, 0, false
	}
	bs := uint64(st.Bsize)
	used := st.Blocks - st.Bfree
	// As df: used ÷ (used + available to unprivileged users).
	denom := used + st.Bavail
	if denom == 0 {
		return 0, 0, false
	}
	return 100 * float64(used) / float64(denom), st.Bavail * bs / (1 << 20), true
}

func (c *linuxCollector) DiskQueue() (float64, bool) {
	if c.disks == nil {
		c.disks = map[string]bool{}
		entries, _ := os.ReadDir(filepath.Join(c.root, "/sys/block"))
		for _, e := range entries {
			if wholeDiskName(e.Name()) {
				c.disks[e.Name()] = true
			}
		}
	}
	data, err := c.read("/proc/diskstats")
	if err != nil {
		return 0, false
	}
	w, ok := parseDiskstatsWeighted(data, c.disks)
	if !ok {
		return 0, false
	}
	now := time.Now()
	pw, pa := c.prevWeighted, c.prevAt
	c.prevWeighted, c.prevAt = w, now
	if pa.IsZero() || w < pw {
		return 0, false
	}
	el := now.Sub(pa).Milliseconds()
	if el <= 0 {
		return 0, false
	}
	return float64(w-pw) / float64(el), true
}

func (c *linuxCollector) readTrim(p string) string {
	b, err := c.read(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (c *linuxCollector) Battery() (batteryInfo, bool) {
	var b batteryInfo
	base := "/sys/class/power_supply"
	entries, err := os.ReadDir(filepath.Join(c.root, base))
	if err != nil {
		return b, false
	}
	found := false
	num := func(p string) (float64, bool) {
		v, err := strconv.ParseFloat(c.readTrim(p), 64)
		return v, err == nil
	}
	for _, e := range entries {
		dir := base + "/" + e.Name()
		switch c.readTrim(dir + "/type") {
		case "Mains":
			if v := c.readTrim(dir + "/online"); v != "" {
				b.OnAC, b.HasACState = v == "1", true
			}
		case "Battery":
			if found || c.readTrim(dir+"/present") == "0" {
				continue
			}
			found = true
			if v, ok := num(dir + "/capacity"); ok {
				b.ChargePct, b.HasCharge = v, true
			}
			full, ok1 := num(dir + "/energy_full")
			design, ok2 := num(dir + "/energy_full_design")
			if !ok1 || !ok2 {
				full, ok1 = num(dir + "/charge_full")
				design, ok2 = num(dir + "/charge_full_design")
			}
			if ok1 && ok2 && design > 0 {
				b.HealthPct, b.HasHealth, b.HealthSource = 100*full/design, true, "sysfs"
				if b.HealthPct > 100 {
					b.HealthPct = 100
				}
			}
			if v, ok := num(dir + "/cycle_count"); ok && v > 0 {
				b.CycleCount, b.HasCycles = int(v), true
			}
		}
	}
	return b, found
}

// Boot: from kernel start to the first login service (display manager,
// else getty), from /proc/<pid>/stat start times. Walks /proc; the module
// calls it once per boot.
func (c *linuxCollector) Boot() (bootInfo, bool) {
	id := c.readTrim("/proc/sys/kernel/random/boot_id")
	up := strings.Fields(c.readTrim("/proc/uptime"))
	if id == "" || len(up) == 0 {
		return bootInfo{}, false
	}
	uptime, err := strconv.ParseFloat(up[0], 64)
	if err != nil {
		return bootInfo{}, false
	}
	entries, err := os.ReadDir(filepath.Join(c.root, "/proc"))
	if err != nil {
		return bootInfo{}, false
	}
	bestRank, var0 := 0, uint64(0)
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		data, err := c.read("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		comm, start, ok := parsePidStat(data)
		if !ok {
			continue
		}
		r := loginServiceRank(comm)
		if r == 0 || r < bestRank {
			continue
		}
		if r > bestRank || start < var0 {
			bestRank, var0 = r, start
		}
	}
	if bestRank == 0 {
		return bootInfo{}, false
	}
	at := time.Now().Add(-time.Duration(uptime * float64(time.Second))).UTC().Truncate(time.Second)
	return bootInfo{ID: id, At: at, BootMs: float64(var0) * 1000 / userHZ}, true
}

// Crashes lists crash report file names only (EXPERIENCE.md section 1.3);
// files are never opened.
func (c *linuxCollector) Crashes(since, until time.Time) ([]crashRecord, bool) {
	var out []crashRecord
	readable := false
	scan := func(dir string, app func(string) (string, bool)) {
		entries, err := os.ReadDir(filepath.Join(c.root, dir))
		if err != nil {
			return
		}
		readable = true
		for _, e := range entries {
			name, ok := app(e.Name())
			if !ok || e.IsDir() {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			if t := info.ModTime(); t.After(since) && !t.After(until) {
				out = append(out, crashRecord{App: name, At: t})
			}
		}
	}
	scan("/var/lib/systemd/coredump", coredumpApp)
	scan("/var/crash", apportApp)
	return out, readable
}

func (c *linuxCollector) Network() netInfo {
	n := netInfo{Kind: "none"}
	if data, err := c.read("/proc/net/route"); err == nil {
		iface, gw := parseRoute(data)
		if gw != nil {
			n.Gateway = gw
			n.Kind = "wired"
			wireless := false
			if _, err := os.Stat(filepath.Join(c.root, "/sys/class/net", iface, "wireless")); err == nil {
				wireless = true
			}
			if data, err := c.read("/proc/net/wireless"); err == nil {
				if pct, dbm, ok := parseWireless(data, iface); ok {
					wireless = true
					n.WifiSignal, n.HasSignal = pct, true
					n.WifiRSSI, n.HasRSSI = dbm, true
				}
			}
			if wireless {
				n.Kind = "wifi"
				n.Unavailable = append(n.Unavailable, "link_mbps")
			} else if v, err := strconv.ParseFloat(c.readTrim("/sys/class/net/"+iface+"/speed"), 64); err == nil && v > 0 {
				n.LinkMbps, n.HasLink = v, true
			}
		}
	}
	if data, err := c.read("/etc/resolv.conf"); err == nil {
		n.DNSServers = parseResolvConf(data)
	}
	return n
}

func (c *linuxCollector) Ping(ctx context.Context, n netInfo, count int, timeout time.Duration) (pingStats, bool) {
	if n.Gateway == nil {
		return pingStats{}, false
	}
	return ping(ctx, n.Gateway, count, timeout)
}

func (c *linuxCollector) OSBuild() string {
	data, err := c.read("/etc/os-release")
	if err != nil {
		return ""
	}
	return parseOSRelease(data)
}
