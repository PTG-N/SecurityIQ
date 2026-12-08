//go:build linux

package collect

import (
	"os"
	"strconv"
	"strings"
)

func edrCollectors() []Collector {
	return []Collector{
		collector("processes", linuxProcesses),
		collector("process_tree", linuxProcessTree),
		collector("logged_in_users", linuxLoggedInUsers),
		collector("network_connections", linuxConnections),
		collector("services", linuxServices),
	}
}

// linuxProcesses reads /proc directly rather than shelling out to ps.
// Fewer moving parts, and it works on minimal container images.
func linuxProcesses() ([]Row, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		status, err := os.ReadFile("/proc/" + e.Name() + "/status")
		if err != nil {
			continue // process exited between listing and read
		}
		var name, ppid, uid string
		for _, line := range strings.Split(string(status), "\n") {
			switch {
			case strings.HasPrefix(line, "Name:"):
				name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
			case strings.HasPrefix(line, "PPid:"):
				ppid = strings.TrimSpace(strings.TrimPrefix(line, "PPid:"))
			case strings.HasPrefix(line, "Uid:"):
				if f := strings.Fields(line); len(f) > 1 {
					uid = f[1]
				}
			}
		}
		exe, _ := os.Readlink("/proc/" + e.Name() + "/exe")
		raw, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " "))
		if len(cmdline) > 2048 {
			cmdline = cmdline[:2048] + "…[truncated]"
		}
		ppidNum, _ := strconv.ParseFloat(ppid, 64)
		uidNum, _ := strconv.ParseFloat(uid, 64)
		rows = append(rows, Row{
			"pid": float64(pid), "ppid": ppidNum, "uid": uidNum,
			"name": name, "path": exe, "cmdline": cmdline,
		})
	}
	return rows, nil
}

func linuxProcessTree() ([]Row, error) {
	procs, err := linuxProcesses()
	if err != nil {
		return nil, err
	}
	return buildProcessTree(procs), nil
}

func linuxLoggedInUsers() ([]Row, error) {
	if !have("who") {
		return nil, ErrUnsupported{Reason: "who unavailable"}
	}
	out, _ := run("who")
	rows := []Row{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		remote := ""
		if last := f[len(f)-1]; strings.HasPrefix(last, "(") {
			remote = strings.Trim(last, "()")
		}
		rows = append(rows, Row{
			"user": f[0], "tty": f[1], "login_time": f[2],
			"remote_host": remote,
			"type":        map[bool]string{true: "remote", false: "local"}[remote != ""],
		})
	}
	return rows, nil
}

func linuxConnections() ([]Row, error) {
	if !have("ss") {
		return nil, ErrUnsupported{Reason: "ss unavailable"}
	}
	out, _ := run("ss", "-tnp", "state", "established")
	rows := []Row{}
	for i, line := range strings.Split(out, "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		host, portStr := splitHostPortLinux(f[3])
		port, _ := strconv.ParseFloat(portStr, 64)
		process := ""
		if len(f) >= 5 {
			process = f[4]
		}
		rows = append(rows, Row{
			"local": f[2], "remote_address": host, "remote_port": port,
			"protocol": "tcp", "direction": "outbound", "state": "established",
			"process": process,
		})
	}
	return rows, nil
}

func linuxServices() ([]Row, error) {
	if !have("systemctl") {
		return nil, ErrUnsupported{Reason: "systemctl unavailable"}
	}
	out, _ := run("systemctl", "list-units", "--type=service", "--no-pager", "--no-legend", "--all")
	rows := []Row{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		rows = append(rows, Row{
			"name": f[0], "load": f[1], "active": f[2],
			"state": map[bool]string{true: "running", false: "stopped"}[f[3] == "running"],
		})
	}
	return rows, nil
}

func splitHostPortLinux(s string) (string, string) {
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		return strings.Trim(s[:idx], "[]"), s[idx+1:]
	}
	return s, ""
}
