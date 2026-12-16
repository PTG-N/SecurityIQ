//go:build windows || darwin

package experience

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// TestCollectorLive runs the real Windows or macOS collector on the CI
// runner (read-only calls) and logs what it measured, so the evidence of a
// run on that OS is in the job log. It fails only on impossible values or
// when a reading every runner has (CPU, memory, disk) is missing.
func TestCollectorLive(t *testing.T) {
	c := newCollector()
	c.CPUPercent()
	c.DiskQueue()
	time.Sleep(200 * time.Millisecond)
	out := map[string]interface{}{}
	pct, src, ok := c.CPUPercent()
	out["cpu"] = map[string]interface{}{"pct": pct, "source": src, "ok": ok}
	if !ok || pct < 0 || pct > 100 {
		t.Errorf("cpu %v %s %v", pct, src, ok)
	}
	mem, total, ok := c.Memory()
	out["memory"] = map[string]interface{}{"used_pct": mem, "total_mb": total, "ok": ok}
	if !ok || mem <= 0 || mem > 100 || total == 0 {
		t.Errorf("memory %v %v %v", mem, total, ok)
	}
	disk, free, ok := c.Disk()
	out["disk"] = map[string]interface{}{"used_pct": disk, "free_mb": free, "ok": ok}
	if !ok || disk < 0 || disk > 100 {
		t.Errorf("disk %v %v", disk, ok)
	}
	q, ok := c.DiskQueue()
	out["disk_queue"] = map[string]interface{}{"q": q, "ok": ok}
	b, ok := c.Battery()
	out["battery"] = map[string]interface{}{"info": b, "present": ok}
	boot, ok := c.Boot()
	out["boot"] = map[string]interface{}{"info": boot, "ok": ok}
	recs, ok := c.Crashes(time.Now().Add(-24*time.Hour), time.Now())
	apps := map[string]int{}
	for _, r := range recs {
		apps[r.App]++
	}
	out["crashes_24h"] = map[string]interface{}{"count": len(recs), "apps": apps, "readable": ok}
	n := c.Network()
	out["network"] = map[string]interface{}{"kind": n.Kind, "gateway_subnet": gatewaySubnet(n.Gateway), "dns_servers": len(n.DNSServers),
		"wifi_signal": n.WifiSignal, "link_mbps": n.LinkMbps, "unavailable": n.Unavailable}
	if n.Gateway != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		st, ok := c.Ping(ctx, n, 3, time.Second)
		cancel()
		out["gateway_ping"] = map[string]interface{}{"sent": st.Sent, "received": st.Received, "avg_ms": st.avg(), "ok": ok}
	}
	out["os_build"] = c.OSBuild()
	if out["os_build"] == "" {
		t.Error("no OS build")
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	t.Logf("live collector readings:\n%s", raw)
}
