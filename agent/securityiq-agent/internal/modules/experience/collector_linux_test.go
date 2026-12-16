//go:build linux

package experience

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The Linux collector against a fixture tree: battery, boot, crashes and
// network come only from the files listed in EXPERIENCE.md.
func TestLinuxCollectorFixture(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"/sys/class/power_supply/BAT0/type":               "Battery\n",
		"/sys/class/power_supply/BAT0/present":            "1\n",
		"/sys/class/power_supply/BAT0/capacity":           "64\n",
		"/sys/class/power_supply/BAT0/energy_full":        "42000000\n",
		"/sys/class/power_supply/BAT0/energy_full_design": "56000000\n",
		"/sys/class/power_supply/BAT0/cycle_count":        "311\n",
		"/sys/class/power_supply/AC/type":                 "Mains\n",
		"/sys/class/power_supply/AC/online":               "0\n",
		"/proc/sys/kernel/random/boot_id":                 "5f0e7a1c-0000-4000-8000-000000000001\n",
		"/proc/uptime":                                    "3600.00 7000.00\n",
		"/proc/1/stat":                                    "1 (systemd) S 0 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 50 1 1 1\n",
		"/proc/700/stat":                                  "700 (agetty) S 1 700 700 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 2900 1 1 1\n",
		"/proc/650/stat":                                  "650 (gdm3) S 1 650 650 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 2400 1 1 1\n",
		"/proc/net/route":                                 "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nwlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n",
		"/proc/net/wireless":                              "x\ny\n wlp2s0: 0000   49.  -61.  -256 0 0 0 0 0 0\n",
		"/sys/class/net/wlp2s0/wireless/.keep":            "",
		"/etc/resolv.conf":                                "nameserver 192.168.1.1\n",
		"/etc/os-release":                                 "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		"/var/crash/_usr_bin_gedit.1000.crash":            "secret memory contents",
		"/var/lib/systemd/coredump/core.firefox.1000.2f6d4a1c0e5b4b0f9c1d2e3f4a5b6c7d.4321.1702632000000000.zst": "x",
	})
	c := &linuxCollector{root: root}
	b, ok := c.Battery()
	if !ok || b.ChargePct != 64 || !near(b.HealthPct, 75) || b.CycleCount != 311 || !b.HasACState || b.OnAC {
		t.Fatalf("battery %+v %v", b, ok)
	}
	boot, ok := c.Boot()
	if !ok || boot.BootMs != 24000 || boot.ID == "" || boot.HasLogon {
		t.Fatalf("boot %+v %v (display manager at tick 2400 = 24 s wins over agetty)", boot, ok)
	}
	since := time.Now().Add(-time.Minute)
	recs, ok := c.Crashes(since, time.Now().Add(time.Second))
	if !ok || len(recs) != 2 {
		t.Fatalf("crashes %+v %v", recs, ok)
	}
	names := map[string]bool{recs[0].App: true, recs[1].App: true}
	if !names["gedit"] || !names["firefox"] {
		t.Fatalf("crash names %v", names)
	}
	if recs, _ := c.Crashes(time.Now().Add(time.Minute), time.Now().Add(2*time.Minute)); len(recs) != 0 {
		t.Fatal("old reports counted again")
	}
	n := c.Network()
	if n.Kind != "wifi" || gatewaySubnet(n.Gateway) != "192.168.1.0/24" || !n.HasSignal || !near(n.WifiSignal, 70) || n.WifiRSSI != -61 ||
		len(n.DNSServers) != 1 || n.DNSServers[0] != "192.168.1.1:53" {
		t.Fatalf("network %+v", n)
	}
	if c.OSBuild() != "ubuntu 24.04" {
		t.Fatalf("os build %q", c.OSBuild())
	}
}

// The real collector on this machine: whatever it measures must be sane.
func TestLinuxCollectorLive(t *testing.T) {
	c := &linuxCollector{}
	c.CPUPercent()
	c.DiskQueue()
	time.Sleep(50 * time.Millisecond)
	if pct, _, ok := c.CPUPercent(); ok && (pct < 0 || pct > 100) {
		t.Fatalf("cpu %v", pct)
	}
	if pct, total, ok := c.Memory(); !ok || pct <= 0 || pct > 100 || total == 0 {
		t.Fatalf("memory %v %v %v", pct, total, ok)
	}
	if pct, _, ok := c.Disk(); !ok || pct < 0 || pct > 100 {
		t.Fatalf("disk %v %v", pct, ok)
	}
	if q, ok := c.DiskQueue(); ok && q < 0 {
		t.Fatalf("queue %v", q)
	}
	n := c.Network()
	if n.Gateway != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, ok := c.Ping(ctx, n, 1, time.Second)
		t.Logf("gateway %v ping %+v raw socket %v", n.Gateway, st, ok)
	}
}
