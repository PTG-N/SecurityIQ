//go:build linux

package main

import (
	"context"
	"fmt"
	"strings"
)

const systemdUnit = "securityiq-agent.service"

var systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

type systemdControl struct{}

func newServiceControl() (serviceControl, error) { return systemdControl{}, nil }

func (systemdControl) Stop(ctx context.Context) error {
	if out, err := runFixed(ctx, systemctlPaths, "stop", systemdUnit); err != nil {
		return fmt.Errorf("systemctl stop: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (systemdControl) Start(ctx context.Context) error {
	if out, err := runFixed(ctx, systemctlPaths, "start", systemdUnit); err != nil {
		return fmt.Errorf("systemctl start: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
