package respond

import (
	"fmt"
	"os"
	"strings"
)

// CheckTerminate decides, without touching the OS, whether a process may be
// terminated. It refuses kernel and system PIDs (0–4), the agent itself, and
// OS-critical processes. It is the single gate in front of every kill:
// TERMINATE_PROCESS, block-list sweeps and block-list enforcement.
func CheckTerminate(pid int64, name string, selfPID int64) error {
	if pid <= 4 {
		return fmt.Errorf("refused: pid %d is a kernel or system process", pid)
	}
	if pid == selfPID {
		return fmt.Errorf("refused: pid %d is the agent itself", pid)
	}
	if name == "" {
		return fmt.Errorf("refused: process name is required")
	}
	if IsCritical(name) {
		return fmt.Errorf("refused: %s is a protected system process", name)
	}
	return nil
}

// IsCritical reports whether name is a protected OS process name.
func IsCritical(name string) bool {
	return criticalProcessNames[strings.ToLower(strings.TrimSpace(name))]
}

// IsAgentImage reports whether name is the agent's own executable name, which
// may not be blocked either.
func IsAgentImage(name string) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	return strings.EqualFold(baseName(exe), name)
}

// baseName returns the last element of a Windows or POSIX path.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}
