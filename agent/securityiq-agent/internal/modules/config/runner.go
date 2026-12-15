package config

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// fixedPrograms is every program the config module may start, by name, with
// its fixed absolute locations. Argument lists are built in the backends from
// constants and validated integers only (CLAUDE.md rule 1).
func fixedPrograms() map[string][]string {
	switch runtime.GOOS {
	case "windows":
		return map[string][]string{"netsh": {`C:\Windows\System32\netsh.exe`}}
	case "darwin":
		return map[string][]string{
			"socketfilterfw": {"/usr/libexec/ApplicationFirewall/socketfilterfw"},
			"spctl":          {"/usr/sbin/spctl"},
			"defaults":       {"/usr/bin/defaults"},
		}
	default:
		return map[string][]string{
			"systemctl": {"/usr/bin/systemctl", "/bin/systemctl"},
			"sshd":      {"/usr/sbin/sshd", "/sbin/sshd"},
		}
	}
}

// programPath resolves a name to its first existing fixed location.
func programPath(name string) (string, error) {
	for _, p := range fixedPrograms()[name] {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not installed at its fixed location", name)
}

// runFixed runs one allow-listed program with a fixed environment and a
// timeout. It is a variable so tests can record invocations instead.
var runFixed = func(ctx context.Context, name string, args ...string) (string, error) {
	path, err := programPath(name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	if runtime.GOOS == "windows" {
		cmd.Env = []string{`SystemRoot=C:\Windows`, `PATH=C:\Windows\System32`}
	} else {
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	text := strings.TrimSpace(out.String())
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = text
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return text, fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, msg)
	}
	return text, nil
}
