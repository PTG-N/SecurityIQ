//go:build linux

package firewall

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestNftEnforcerInThrowawayNetns applies the real nftables enforcer and
// reads NFLOG. It changes the firewall of the network namespace it runs in,
// so it runs only when SIQ_FW_NETNS_TEST=1 and the namespace has no
// interface but loopback (run it as: sudo SIQ_FW_NETNS_TEST=1 unshare -n
// go test -run TestNftEnforcerInThrowawayNetns ./internal/modules/firewall).
func TestNftEnforcerInThrowawayNetns(t *testing.T) {
	if os.Getenv("SIQ_FW_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a throwaway network namespace (SIQ_FW_NETNS_TEST=1)")
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Name != "lo" {
			t.Fatalf("interface %s present: refusing to touch a namespace that is not throwaway", i.Name)
		}
	}
	for _, args := range [][]string{
		{"link", "add", "v0", "type", "veth", "peer", "name", "v1"}, {"addr", "add", "10.9.0.1/24", "dev", "v0"},
		{"link", "set", "v0", "up"}, {"link", "set", "v1", "up"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	p := mustPolicy(t, `{"enabled": true, "mode": "enforce", "default_inbound": "block", "rules": [
	  {"id": "no-telnet", "direction": "outbound", "action": "block", "protocol": "tcp", "remote_ports": ["23"]}]}`)
	enf, _ := newNftEnforcer(t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	eff, _ := effectiveRules("linux", p.Rules)
	if _, err := enf.Apply(ctx, applyInput{P: p, Rules: eff, CP: cp}); err != nil {
		t.Fatal(err)
	}
	got := make(chan blockEvent, 8)
	go enf.(blockLogger).RunBlockLog(ctx, func(e blockEvent) { got <- e })
	time.Sleep(300 * time.Millisecond)
	_, _ = net.DialTimeout("tcp", "10.9.0.2:23", 500*time.Millisecond)
	select {
	case e := <-got:
		if e.Prefix != "siqfw:e:no-telnet" || e.Inbound || e.DstPort != 23 || e.Dst.String() != "10.9.0.2" {
			t.Errorf("%+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no NFLOG event")
	}
	if d, err := enf.Drift(ctx); err != nil || d != "" {
		t.Fatalf("drift %q %v", d, err)
	}
	_ = exec.Command("nft", "add", "rule", "inet", NftTable, "output", "accept").Run()
	if d, _ := enf.Drift(ctx); !strings.Contains(d, "edited") {
		t.Errorf("edit not detected: %q", d)
	}
	if err := enf.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if d, _ := enf.Drift(ctx); !strings.Contains(d, "removed") {
		t.Errorf("removal not detected: %q", d)
	}
	if err := enf.Remove(ctx); err != nil {
		t.Errorf("second remove: %v", err)
	}
}
