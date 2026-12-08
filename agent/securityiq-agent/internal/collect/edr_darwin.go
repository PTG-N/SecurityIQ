//go:build darwin

package collect

import (
	"strconv"
	"strings"
)

func edrCollectors() []Collector {
	return []Collector{
		collector("processes", darwinProcesses),
		collector("process_tree", darwinProcessTree),
		collector("logged_in_users", darwinLoggedInUsers),
		collector("network_connections", darwinConnections),
		collector("services", darwinServices),
	}
}

// darwinProcesses samples the running process table.
//
// Command lines are captured because they are where encoded-command and
// living-off-the-land abuse is visible — but they are also where secrets get
// passed. The server classifies and hashes; the agent truncates to bound the
// blast radius of a leak.
func darwinProcesses() ([]Row, error) {
	// Only ONE variable-width field, and it is last. macOS executable paths
	// routinely contain spaces ("/Applications/Some App.app/Contents/MacOS/x"),
	// so a format with `comm` in the middle cannot be split on whitespace —
	// that produced process names like "Use" and "log". Everything after the
	// user column is the command line; argv[0] is the path.
	out, err := run("/bin/ps", "-axww", "-o", "pid=,ppid=,uid=,user=,args=")
	if err != nil && out == "" {
		return nil, err
	}
	rows := []Row{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		pid, _ := strconv.ParseFloat(f[0], 64)
		ppid, _ := strconv.ParseFloat(f[1], 64)
		uid, _ := strconv.ParseFloat(f[2], 64)

		// Recover the command line verbatim by locating the 5th field's offset
		// rather than re-joining split tokens, which would collapse whitespace.
		args := line
		for i := 0; i < 4; i++ {
			args = strings.TrimLeft(args, " \t")
			if idx := strings.IndexAny(args, " \t"); idx >= 0 {
				args = args[idx:]
			}
		}
		args = strings.TrimLeft(args, " \t")
		if len(args) > 2048 {
			args = args[:2048] + "…[truncated]"
		}

		path := args
		if idx := strings.IndexByte(path, ' '); idx >= 0 {
			path = path[:idx]
		}
		rows = append(rows, Row{
			"pid": pid, "ppid": ppid, "uid": uid, "user": f[3],
			"name": baseName(path), "path": path, "cmdline": args,
		})
	}
	return rows, nil
}

func darwinProcessTree() ([]Row, error) {
	procs, err := darwinProcesses()
	if err != nil {
		return nil, err
	}
	return buildProcessTree(procs), nil
}

func darwinLoggedInUsers() ([]Row, error) {
	out, err := run("/usr/bin/who")
	if err != nil && out == "" {
		return nil, err
	}
	rows := []Row{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		remote := ""
		if len(f) >= 5 && strings.HasPrefix(f[len(f)-1], "(") {
			remote = strings.Trim(f[len(f)-1], "()")
		}
		rows = append(rows, Row{
			"user": f[0], "tty": f[1],
			"login_time":  strings.Join(f[2:min(len(f), 5)], " "),
			"remote_host": remote,
			"type":        sessionType(f[1], remote),
		})
	}
	return rows, nil
}

// darwinConnections samples established outbound connections.
func darwinConnections() ([]Row, error) {
	out, err := run("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED")
	if err != nil && out == "" {
		return nil, ErrUnsupported{Reason: "lsof unavailable"}
	}
	rows := []Row{}
	for i, line := range strings.Split(out, "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 9 {
			continue
		}
		endpoints := f[len(f)-2]
		parts := strings.Split(endpoints, "->")
		if len(parts) != 2 {
			continue
		}
		remoteHost, remotePort := splitHostPort(parts[1])
		port, _ := strconv.ParseFloat(remotePort, 64)
		rows = append(rows, Row{
			"process": f[0], "pid": f[1], "user": f[2],
			"local": parts[0], "remote_address": remoteHost, "remote_port": port,
			"protocol": "tcp", "direction": "outbound", "state": "established",
		})
	}
	return rows, nil
}

func darwinServices() ([]Row, error) {
	out, err := run("/bin/launchctl", "list")
	if err != nil && out == "" {
		return nil, ErrUnsupported{Reason: "launchctl unavailable"}
	}
	rows := []Row{}
	for i, line := range strings.Split(out, "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		running := f[0] != "-"
		rows = append(rows, Row{
			"name": f[2], "pid": f[0], "last_exit": f[1],
			"state": map[bool]string{true: "running", false: "stopped"}[running],
		})
	}
	return rows, nil
}

func splitHostPort(s string) (string, string) {
	s = strings.TrimSpace(s)
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		return strings.Trim(s[:idx], "[]"), s[idx+1:]
	}
	return s, ""
}

func baseName(p string) string {
	if idx := strings.LastIndex(p, "/"); idx >= 0 {
		return p[idx+1:]
	}
	return p
}

func sessionType(tty, remote string) string {
	if remote != "" {
		return "remote"
	}
	if strings.HasPrefix(tty, "console") {
		return "interactive"
	}
	return "local"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
