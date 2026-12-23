// Package selfprotect applies and checks the user-mode self-protection of
// the agent's installation (lane agentctl; AGENT-CONTROL-GUARDRAILS.md A):
// Windows service DACLs, recovery actions, service SIDs and folder ACLs;
// the immutable attribute on the Linux systemd units. It is used by
// `securityiq-agent harden` (run by installers and package hooks) and, read
// only, by the agent's tamper checks. The running agent never changes these
// (CLAUDE.md rule 7).
package selfprotect

// Options says what to harden. Every path is fixed by the installer.
type Options struct {
	Services    []string // Windows service names
	InstallDir  string   // Windows install folder
	ConfigFiles []string // Windows config.json
	Units       []string // Linux systemd unit files
}

// Report lists what was done and what was skipped (not installed).
type Report struct {
	Done    []string `json:"done"`
	Skipped []string `json:"skipped"`
}

// Default service and unit names.
const (
	AgentService    = "SecurityIQAgent"
	WatchdogService = "SecurityIQWatchdog"
	AgentUnit       = "securityiq-agent.service"
	WatchdogUnit    = "securityiq-agent-watchdog.service"
)

// LinuxUnitFiles are the packaged unit files made immutable on Linux.
var LinuxUnitFiles = []string{
	"/usr/lib/systemd/system/securityiq-agent.service",
	"/usr/lib/systemd/system/securityiq-agent-watchdog.service",
}

// LinuxDropInDirs are where systemd reads overrides of the two units.
var LinuxDropInDirs = []string{
	"/etc/systemd/system/securityiq-agent.service.d",
	"/run/systemd/system/securityiq-agent.service.d",
	"/usr/lib/systemd/system/securityiq-agent.service.d",
	"/etc/systemd/system/securityiq-agent-watchdog.service.d",
	"/run/systemd/system/securityiq-agent-watchdog.service.d",
	"/usr/lib/systemd/system/securityiq-agent-watchdog.service.d",
}

// PackagedDropIns are drop-ins SecurityIQ ships (packaging/README.md).
var PackagedDropIns = map[string]bool{"patch-override.conf": true}
