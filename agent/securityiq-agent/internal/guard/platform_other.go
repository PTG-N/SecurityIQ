//go:build !windows && !linux

package guard

import (
	"fmt"
	"os"
)

const launchdPlist = "/Library/LaunchDaemons/com.securityiq.agent.plist"

// platformChecks (macOS): the launchd plist's owner and mode and the state
// folder's mode. No debugger check (AGENT-CONTROL-GUARDRAILS.md A.6).
func platformChecks(stateRoot string) []Finding {
	var out []Finding
	if st, err := os.Stat(launchdPlist); err == nil {
		mode := st.Mode().Perm()
		sum, _ := fileSHA256(launchdPlist)
		out = append(out, Finding{Kind: "service_config_changed", Key: "plist",
			Detail: map[string]interface{}{"path": launchdPlist, "mode": fmt.Sprintf("%04o", mode), "sha256": sum, "problem": mode&0o022 != 0}})
	}
	if st, err := os.Stat(stateRoot); err == nil {
		mode := st.Mode().Perm()
		out = append(out, Finding{Kind: "state_changed", Key: "statedir",
			Detail: map[string]interface{}{"path": stateRoot, "mode": fmt.Sprintf("%04o", mode), "problem": mode&0o077 != 0}})
	}
	return out
}

func debuggerAttached() (bool, string) { return false, "" }

func isDomainController() bool { return false }
