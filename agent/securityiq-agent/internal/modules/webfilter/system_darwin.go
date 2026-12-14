//go:build darwin

package webfilter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const networksetup = "/usr/sbin/networksetup"

// runNetworksetup runs networksetup with arguments built here (rule 1:
// the service names come from networksetup's own output, never from the
// server).
var runNetworksetup = func(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, networksetup, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("networksetup %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

const savedFile = "dns-saved.json"

// applySystemDNS sets 127.0.0.1 as the DNS server of every enabled network
// service, after saving each service's previous servers in the StateDir.
func applySystemDNS(ctx context.Context, listen netip.AddrPort, stateDir string) (string, error) {
	if listen.Port() != 53 {
		return "", errors.New("macOS network services take no DNS port: the webfilter must listen on port 53")
	}
	out, err := runNetworksetup(ctx, "-listallnetworkservices")
	if err != nil {
		return "", err
	}
	services := parseServices(out)
	if len(services) == 0 {
		return "", errors.New("no enabled network service")
	}
	saved := map[string][]string{}
	path := filepath.Join(stateDir, savedFile)
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &saved) // keep the first saved values over repeated applies
	}
	for _, s := range services {
		if _, ok := saved[s]; ok {
			continue
		}
		cur, err := runNetworksetup(ctx, "-getdnsservers", s)
		if err != nil {
			return "", err
		}
		saved[s] = parseDNSServers(cur)
	}
	raw, _ := json.Marshal(saved)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	for _, s := range services {
		if _, err := runNetworksetup(ctx, "-setdnsservers", s, listen.Addr().String()); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("DNS server %s set on %d network services (%s)", listen.Addr(), len(services), strings.Join(services, ", ")), nil
}

func removeSystemDNS(ctx context.Context, stateDir string) (string, error) {
	path := filepath.Join(stateDir, savedFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "no SecurityIQ DNS setting was in place", nil
	}
	if err != nil {
		return "", err
	}
	saved := map[string][]string{}
	if err := json.Unmarshal(raw, &saved); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	for s, servers := range saved {
		args := append([]string{"-setdnsservers", s}, servers...)
		if len(servers) == 0 {
			args = append(args, "Empty")
		}
		if _, err := runNetworksetup(ctx, args...); err != nil {
			return "", err
		}
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	return fmt.Sprintf("previous DNS servers restored on %d network services", len(saved)), nil
}
