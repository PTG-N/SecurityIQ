//go:build darwin

package main

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	launchdLabel = "com.securityiq.agent"
	launchdPlist = "/Library/LaunchDaemons/com.securityiq.agent.plist"
)

var launchctlPaths = []string{"/bin/launchctl"}

type launchdControl struct{}

func newServiceControl() (serviceControl, error) { return launchdControl{}, nil }

func (launchdControl) Stop(ctx context.Context) error {
	out, err := runFixed(ctx, launchctlPaths, "bootout", "system/"+launchdLabel)
	if err != nil && !strings.Contains(string(out), "No such process") && !strings.Contains(string(out), "Could not find service") {
		return fmt.Errorf("launchctl bootout: %v: %s", err, strings.TrimSpace(string(out)))
	}
	// bootout returns before the process has exited.
	for i := 0; i < 30; i++ {
		if _, err := runFixed(ctx, launchctlPaths, "print", "system/"+launchdLabel); err != nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("%s still loaded after bootout", launchdLabel)
}

func (launchdControl) Start(ctx context.Context) error {
	if out, err := runFixed(ctx, launchctlPaths, "bootstrap", "system", launchdPlist); err != nil {
		return fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
