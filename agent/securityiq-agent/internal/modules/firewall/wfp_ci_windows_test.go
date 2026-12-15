//go:build windows && (amd64 || arm64)

package firewall

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// TestWFPEnforcerOnDisposableRunner applies real WFP filters, so it runs
// only on a GitHub-hosted runner (a disposable VM), never on a developer
// machine or a managed device. It blocks outbound TCP 80 to example.com's
// addresses, proves the connection fails, detects a deleted filter as
// drift, removes the rule set and proves the connection works again.
func TestWFPEnforcerOnDisposableRunner(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("changes WFP: runs only on a GitHub-hosted (disposable) runner")
	}
	ips, err := net.LookupIP("example.com")
	if err != nil {
		t.Skipf("no DNS: %v", err)
	}
	var addrs []string
	var target string
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			addrs = append(addrs, `"`+v4.String()+`"`)
			target = v4.String()
		}
	}
	if target == "" {
		t.Skip("example.com has no IPv4 address")
	}
	dial := func() error {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(target, "80"), 5*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(); err != nil {
		t.Skipf("example.com:80 unreachable before the test: %v", err)
	}
	curl := os.Getenv("SystemRoot") + `\System32\curl.exe`
	p := mustPolicy(t, `{"enabled": true, "mode": "enforce", "rules": [
	  {"id": "ci-block-web", "direction": "outbound", "action": "block", "protocol": "tcp", "remote_ports": ["80"], "remote_addresses": [`+strings.Join(addrs, ",")+`]},
	  {"id": "ci-range", "direction": "outbound", "action": "block", "protocol": "udp", "remote_ports": ["40000-40010"], "remote_addresses": ["192.0.2.1"], "profiles": ["public", "private"]},
	  {"id": "ci-app", "direction": "outbound", "action": "block", "protocol": "tcp", "remote_ports": ["9"], "application": {"path": "`+strings.ReplaceAll(curl, `\`, `\\`)+`"}},
	  {"id": "ci-missing-app", "direction": "outbound", "action": "block", "application": {"path": "C:\\SecurityIQ-ci\\none.exe"}}]}`)
	enf, err := newWFPEnforcer(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	defer enf.Remove(ctx)
	eff, _ := effectiveRules("windows", p.Rules)
	skip, err := enf.Apply(ctx, applyInput{P: p, Rules: eff, CP: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:443")}})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(skip) != 1 || skip[0].ID != "ci-missing-app" {
		t.Errorf("skipped %v", skip)
	}
	if err := dial(); err == nil {
		t.Fatal("example.com:80 still reachable with the block rule in force")
	}
	if d, err := enf.Drift(ctx); err != nil || d != "" {
		t.Fatalf("drift right after apply: %q %v", d, err)
	}
	// Re-apply is idempotent (replaces the recorded filters in one transaction).
	if _, err := enf.Apply(ctx, applyInput{P: p, Rules: eff, CP: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:443")}}); err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	w := enf.(*wfpEnforcer)
	keys := w.keys()
	eng, err := openWFP()
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.DeleteFilter(keys[0]); err != nil {
		t.Fatal(err)
	}
	eng.Close()
	if d, _ := enf.Drift(ctx); !strings.Contains(d, "removed") {
		t.Errorf("deleted filter not reported as drift: %q", d)
	}
	if err := enf.Remove(ctx); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := dial(); err != nil {
		t.Fatalf("example.com:80 unreachable after remove: %v", err)
	}
	eng, _ = openWFP()
	defer eng.Close()
	for _, k := range keys {
		if ok, _ := eng.FilterExists(k); ok {
			t.Errorf("filter %s left after remove", k)
		}
	}
}
