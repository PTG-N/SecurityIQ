//go:build linux

package main

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/guard"
	"github.com/securityiq/agent/internal/selfprotect"
)

// systemdGuard is guard.ServiceControl over systemctl (fixed arguments).
type systemdGuard struct{}

func (systemdGuard) run(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := runFixed(ctx, systemctlPaths, args...)
	return strings.TrimSpace(string(out)), err
}

func (s systemdGuard) Active(unit string) (bool, error) {
	out, err := s.run("is-active", unit)
	if out == "active" || out == "activating" || out == "reloading" {
		return true, nil
	}
	if out != "" {
		return false, nil // inactive, failed, deactivating: is-active exits non-zero
	}
	return false, err
}

func (s systemdGuard) Start(unit string) error {
	_, err := s.run("start", "--no-block", unit)
	return err
}

func (s systemdGuard) SystemStopping() bool {
	out, _ := s.run("is-system-running")
	return out == "stopping"
}

func guardService() guard.ServiceControl { return systemdGuard{} }

// supervised: started by systemd (it sets INVOCATION_ID for every unit).
func supervised(bool) bool { return os.Getenv("INVOCATION_ID") != "" }

func defaultAgentUnit() string    { return selfprotect.AgentUnit }
func defaultWatchdogUnit() string { return selfprotect.WatchdogUnit }
func defaultInstallDir() string   { return "" }
func defaultConfigFiles() []string {
	return nil
}
