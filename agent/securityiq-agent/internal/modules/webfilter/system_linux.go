//go:build linux

package webfilter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Paths the Linux DNS setting uses (variables for tests with a temporary
// root).
var (
	resolvedDropIn = "/etc/systemd/resolved.conf.d/90-securityiq-webfilter.conf"
	resolvedRunDir = "/run/systemd/resolve"
	systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}
	// reloadResolved runs systemctl with fixed arguments (rule 1).
	reloadResolved = func(ctx context.Context) error {
		for _, p := range systemctlPaths {
			if _, err := os.Stat(p); err != nil {
				continue
			}
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, p, "try-reload-or-restart", "systemd-resolved.service").CombinedOutput()
			if err != nil {
				return fmt.Errorf("systemctl try-reload-or-restart systemd-resolved: %v: %s", err, out)
			}
			return nil
		}
		return errors.New("systemctl not found")
	}
)

// resolvedConf is the drop-in APPLY_DNS_FILTER writes.
func resolvedConf(listen netip.AddrPort) string {
	server := listen.Addr().String()
	if listen.Port() != 53 {
		server = listen.String() // systemd 246+: address:port
	}
	return "# Written by the SecurityIQ agent (webfilter, APPLY_DNS_FILTER).\n" +
		"# REMOVE_DNS_FILTER deletes this file. Do not edit.\n" +
		"[Resolve]\nDNS=" + server + "\nDomains=~.\n"
}

// applySystemDNS points systemd-resolved at the webfilter resolver for
// every domain. Without systemd-resolved it fails: /etc/resolv.conf
// belongs to the DHCP client and is not rewritten.
func applySystemDNS(ctx context.Context, listen netip.AddrPort, _ string) (string, error) {
	if fi, err := os.Stat(resolvedRunDir); err != nil || !fi.IsDir() {
		return "", errors.New("systemd-resolved is not running; point the resolver at " + listen.String() + " by configuration management")
	}
	if err := os.MkdirAll(filepath.Dir(resolvedDropIn), 0o755); err != nil {
		return "", err
	}
	tmp := resolvedDropIn + ".tmp"
	if err := os.WriteFile(tmp, []byte(resolvedConf(listen)), 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, resolvedDropIn); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := reloadResolved(ctx); err != nil {
		return "", err
	}
	return "systemd-resolved now sends every domain (~.) to " + listen.String() + " (" + resolvedDropIn + ")", nil
}

func removeSystemDNS(ctx context.Context, _ string) (string, error) {
	err := os.Remove(resolvedDropIn)
	if errors.Is(err, os.ErrNotExist) {
		return "no SecurityIQ DNS setting was in place", nil
	}
	if err != nil {
		return "", err
	}
	if fi, serr := os.Stat(resolvedRunDir); serr == nil && fi.IsDir() {
		if err := reloadResolved(ctx); err != nil {
			return "", err
		}
	}
	return "removed " + resolvedDropIn + "; systemd-resolved uses its links' servers again", nil
}
