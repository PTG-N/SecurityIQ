//go:build linux

package webfilter

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxResolvedDropIn(t *testing.T) {
	root := t.TempDir()
	oldDropIn, oldRun, oldReload := resolvedDropIn, resolvedRunDir, reloadResolved
	defer func() { resolvedDropIn, resolvedRunDir, reloadResolved = oldDropIn, oldRun, oldReload }()
	resolvedDropIn = filepath.Join(root, "etc/systemd/resolved.conf.d/90-securityiq-webfilter.conf")
	resolvedRunDir = filepath.Join(root, "run/systemd/resolve")
	reloads := 0
	reloadResolved = func(context.Context) error { reloads++; return nil }

	if _, err := applySystemDNS(context.Background(), netip.MustParseAddrPort("127.0.0.1:53"), ""); err == nil ||
		!strings.Contains(err.Error(), "systemd-resolved is not running") {
		t.Fatalf("without resolved: %v", err)
	}
	_ = os.MkdirAll(resolvedRunDir, 0o755)
	if _, err := applySystemDNS(context.Background(), netip.MustParseAddrPort("127.0.0.1:53"), ""); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(resolvedDropIn)
	if !strings.Contains(string(raw), "[Resolve]\nDNS=127.0.0.1\nDomains=~.\n") || reloads != 1 {
		t.Fatalf("drop-in:\n%s (reloads %d)", raw, reloads)
	}
	if got := resolvedConf(netip.MustParseAddrPort("127.0.0.1:5353")); !strings.Contains(got, "DNS=127.0.0.1:5353\n") {
		t.Fatalf("non-default port: %s", got)
	}
	if _, err := removeSystemDNS(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(resolvedDropIn); !os.IsNotExist(err) || reloads != 2 {
		t.Fatalf("drop-in still there or no reload (%d)", reloads)
	}
	if d, err := removeSystemDNS(context.Background(), ""); err != nil || !strings.Contains(d, "no SecurityIQ") {
		t.Fatalf("second remove: %q %v", d, err)
	}
}
