//go:build linux

package guard

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/securityiq/agent/internal/selfprotect"
)

// platformChecks: unit file hashes and immutable flags, drop-ins SecurityIQ
// did not ship, and the state folder's owner and mode.
func platformChecks(stateRoot string) []Finding {
	var out []Finding
	for _, u := range selfprotect.LinuxUnitFiles {
		sum, err := fileSHA256(u)
		if err != nil {
			continue // not installed (development, CI)
		}
		out = append(out, Finding{Kind: "service_config_changed", Key: "unit:" + u, Detail: map[string]interface{}{"path": u, "sha256": sum}})
		if imm, err := selfprotect.IsImmutable(u); err == nil {
			out = append(out, Finding{Kind: "service_config_changed", Key: "immutable:" + u,
				Detail: map[string]interface{}{"path": u, "immutable": imm, "problem": !imm}})
		}
	}
	for _, d := range selfprotect.LinuxDropInDirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if selfprotect.PackagedDropIns[e.Name()] {
				continue
			}
			p := filepath.Join(d, e.Name())
			sum, _ := fileSHA256(p)
			out = append(out, Finding{Kind: "unit_override", Key: "dropin:" + p, Detail: map[string]interface{}{"path": p, "sha256": sum, "problem": true}})
		}
	}
	if st, err := os.Stat(stateRoot); err == nil {
		mode := st.Mode().Perm()
		uid := -1
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			uid = int(s.Uid)
		}
		bad := mode&0o077 != 0 || (os.Geteuid() == 0 && uid != 0)
		out = append(out, Finding{Kind: "state_changed", Key: "statedir",
			Detail: map[string]interface{}{"path": stateRoot, "mode": fmt.Sprintf("%04o", mode), "uid": uid, "problem": bad}})
	}
	return out
}

// debuggerAttached reads TracerPid from /proc/self/status.
func debuggerAttached() (bool, string) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return false, ""
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if v, ok := strings.CutPrefix(s.Text(), "TracerPid:"); ok {
			v = strings.TrimSpace(v)
			if v != "0" && v != "" {
				return true, "ptrace attached by pid " + v
			}
			return false, ""
		}
	}
	return false, ""
}

func isDomainController() bool { return false }
