//go:build !linux && !windows

package main

import "github.com/securityiq/agent/internal/guard"

// macOS: launchd KeepAlive restarts the agent; there is no watchdog service
// (AGENT-CONTROL-GUARDRAILS.md A.6).
func guardService() guard.ServiceControl { return nil }

func supervised(bool) bool { return false }

func defaultAgentUnit() string     { return "" }
func defaultWatchdogUnit() string  { return "" }
func defaultInstallDir() string    { return "" }
func defaultConfigFiles() []string { return nil }
