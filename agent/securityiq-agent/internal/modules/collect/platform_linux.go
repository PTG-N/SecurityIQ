//go:build linux

package collect

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The Linux collectors read /proc, /sys, /etc and /var directly. Only two
// fixed invocations exist: systemctl for service state and rpm where there is
// no dpkg database.
var (
	invSystemctlServices = approve(binSystemctl, 30*time.Second, 8<<20,
		"list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain")
	invRpmQA = approve(binRpm, 90*time.Second, 16<<20,
		"-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n")
)

// procRoot and etcRoot let tests point the collectors at fixtures.
var (
	procRoot = "/proc"
	sysRoot  = "/sys"
	etcRoot  = "/etc"
	varRoot  = "/var"
)

func platformCollectors() map[string]collectorFunc {
	return map[string]collectorFunc{
		"processes":           linuxProcesses,
		"listening_ports":     func(ctx context.Context, e *env) ([]Row, error) { return linuxSockets(ctx, e, true) },
		"network_connections": func(ctx context.Context, e *env) ([]Row, error) { return linuxSockets(ctx, e, false) },
		"logged_in_users":     linuxLoggedIn,
		"users":               linuxUsers,
		"local_admins":        linuxLocalAdmins,
		"installed_software":  linuxSoftware,
		"services":            linuxServices,
		"scheduled_tasks":     linuxScheduled,
		"startup_items":       linuxStartup,
		"kernel_modules":      linuxModules,
		"usb_devices":         linuxUSB,
		"browser_extensions":  linuxBrowserExtensions,
		"process_hashes":      linuxProcessHashes,
		"auth_log":            linuxAuthLog,
	}
}

func userNames() map[string]string {
	raw, _ := readCapped(filepath.Join(etcRoot, "passwd"), 8<<20)
	m := map[string]string{}
	for _, u := range parsePasswd(raw) {
		m[u.UID] = u.Name
	}
	return m
}

func linuxProcesses(ctx context.Context, e *env) ([]Row, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	names := userNames()
	var rows []Row
	for i, ent := range entries {
		pid, err := strconv.ParseInt(ent.Name(), 10, 64)
		if err != nil || !ent.IsDir() {
			continue
		}
		if i%128 == 0 {
			if ctx.Err() != nil {
				return rows, ctx.Err()
			}
			if !e.allow() {
				return rows, errBudget
			}
		}
		dir := filepath.Join(procRoot, ent.Name())
		status, err := readCapped(filepath.Join(dir, "status"), 64<<10)
		if err != nil {
			continue // exited
		}
		var name, ppid, uid, state string
		for _, line := range strings.Split(string(status), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch k {
			case "Name":
				name = v
			case "PPid":
				ppid = v
			case "State":
				state = v
			case "Uid":
				if f := strings.Fields(v); len(f) > 0 {
					uid = f[0]
				}
			}
		}
		exe, _ := os.Readlink(filepath.Join(dir, "exe"))
		cmd, _ := readCapped(filepath.Join(dir, "cmdline"), 32<<10)
		pp, _ := strconv.ParseInt(ppid, 10, 64)
		rows = append(rows, Row{"pid": pid, "ppid": pp, "name": name, "path": strings.TrimSuffix(exe, " (deleted)"),
			"cmdline": strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " ")),
			"uid":     uid, "user": names[uid], "state": state, "deleted": strings.HasSuffix(exe, " (deleted)")})
		if e.limit > 0 && len(rows) >= e.limit {
			break
		}
	}
	return rows, nil
}

// socketOwners maps socket inodes to pids by reading /proc/<pid>/fd links.
func socketOwners(ctx context.Context, e *env, want map[string]bool) map[string]int64 {
	out := map[string]int64{}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return out
	}
	for i, ent := range entries {
		pid, err := strconv.ParseInt(ent.Name(), 10, 64)
		if err != nil {
			continue
		}
		if i%64 == 0 && (ctx.Err() != nil || !e.allow()) {
			return out
		}
		fdDir := filepath.Join(procRoot, ent.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			l, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			ino := strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")
			if want[ino] {
				out[ino] = pid
			}
		}
		if len(out) == len(want) {
			break
		}
	}
	return out
}

func linuxSockets(ctx context.Context, e *env, listening bool) ([]Row, error) {
	var all []procNetEntry
	read := 0
	for _, p := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := readCapped(filepath.Join(procRoot, "net", p), 64<<20)
		if err != nil {
			continue
		}
		read++
		all = append(all, parseProcNet(data, p)...)
	}
	if read == 0 {
		return nil, errors.New("cannot read /proc/net")
	}
	var keep []procNetEntry
	for _, s := range all {
		isListen := s.State == "listen" || s.State == "bound"
		if listening == isListen {
			keep = append(keep, s)
		}
	}
	want := map[string]bool{}
	for _, s := range keep {
		if s.Inode != "0" {
			want[s.Inode] = true
		}
	}
	owners := socketOwners(ctx, e, want)
	names := userNames()
	var rows []Row
	for _, s := range keep {
		proto := strings.TrimSuffix(s.Protocol, "6")
		r := Row{"protocol": proto, "state": s.State, "uid": s.UID, "user": names[s.UID], "family": family(s.Protocol)}
		if pid, ok := owners[s.Inode]; ok {
			r["pid"] = pid
			if comm, err := readCapped(filepath.Join(procRoot, strconv.FormatInt(pid, 10), "comm"), 256); err == nil {
				r["process"] = strings.TrimSpace(string(comm))
			}
		}
		if listening {
			r["address"], r["port"] = s.LocalAddr, s.LocalPort
		} else {
			r["local_address"], r["local_port"] = s.LocalAddr, s.LocalPort
			r["remote_address"], r["remote_port"] = s.RemoteAddr, s.RemotePort
		}
		rows = append(rows, r)
	}
	return rows, nil
}

func family(p string) string {
	if strings.HasSuffix(p, "6") {
		return "ipv6"
	}
	return "ipv4"
}

func linuxLoggedIn(ctx context.Context, e *env) ([]Row, error) {
	for _, p := range []string{"/run/utmp", filepath.Join(varRoot, "run", "utmp")} {
		data, err := readCapped(p, 4<<20)
		if err == nil {
			return parseUtmp(data), nil
		}
	}
	return nil, errors.New("no utmp file")
}

func linuxUsers(ctx context.Context, e *env) ([]Row, error) {
	raw, err := readCapped(filepath.Join(etcRoot, "passwd"), 8<<20)
	if err != nil {
		return nil, err
	}
	var rows []Row
	for _, u := range parsePasswd(raw) {
		uid, _ := strconv.ParseInt(u.UID, 10, 64)
		login := !strings.HasSuffix(u.Shell, "nologin") && !strings.HasSuffix(u.Shell, "/false")
		rows = append(rows, Row{"username": u.Name, "uid": u.UID, "gid": u.GID, "description": u.Gecos,
			"home": u.Home, "shell": u.Shell, "login_shell": login, "system": uid > 0 && uid < 1000})
	}
	return rows, nil
}

func linuxLocalAdmins(ctx context.Context, e *env) ([]Row, error) {
	pw, err := readCapped(filepath.Join(etcRoot, "passwd"), 8<<20)
	if err != nil {
		return nil, err
	}
	gr, err := readCapped(filepath.Join(etcRoot, "group"), 8<<20)
	if err != nil {
		return nil, err
	}
	rows := localAdminsFrom(pw, gr)
	// sudoers drop-ins are reported by name only: their content is policy,
	// not membership, and may be large.
	if ents, err := os.ReadDir(filepath.Join(etcRoot, "sudoers.d")); err == nil {
		for _, s := range ents {
			if s.Type().IsRegular() && !strings.HasPrefix(s.Name(), ".") && !strings.HasSuffix(s.Name(), "~") {
				rows = append(rows, Row{"username": "", "group": "sudoers.d/" + s.Name(), "source": "sudoers_dropin"})
			}
		}
	}
	return rows, nil
}

func linuxSoftware(ctx context.Context, e *env) ([]Row, error) {
	if data, err := readCapped(filepath.Join(varRoot, "lib", "dpkg", "status"), 128<<20); err == nil {
		return parseDpkgStatus(data, e.limit), nil
	}
	out, err := e.runner.Run(ctx, invRpmQA)
	if err != nil {
		return nil, err
	}
	return parseRpmQA(out), nil
}

func linuxServices(ctx context.Context, e *env) ([]Row, error) {
	out, err := e.runner.Run(ctx, invSystemctlServices)
	if err != nil {
		return nil, err
	}
	var rows []Row
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		rows = append(rows, Row{"name": f[0], "load": f[1], "state": f[2], "sub_state": f[3],
			"description": strings.Join(f[4:], " "), "source": "systemd"})
	}
	return rows, nil
}

func readDirSorted(dir string) []os.DirEntry {
	ents, _ := os.ReadDir(dir)
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	return ents
}

func linuxScheduled(ctx context.Context, e *env) ([]Row, error) {
	var rows []Row
	if data, err := readCapped(filepath.Join(etcRoot, "crontab"), 1<<20); err == nil {
		rows = append(rows, parseCron(data, filepath.Join(etcRoot, "crontab"), "", true)...)
	}
	for _, ent := range readDirSorted(filepath.Join(etcRoot, "cron.d")) {
		p := filepath.Join(etcRoot, "cron.d", ent.Name())
		if data, err := readCapped(p, 1<<20); err == nil && ent.Type().IsRegular() {
			rows = append(rows, parseCron(data, p, "", true)...)
		}
	}
	for _, spool := range []string{filepath.Join(varRoot, "spool", "cron", "crontabs"), filepath.Join(varRoot, "spool", "cron")} {
		for _, ent := range readDirSorted(spool) {
			p := filepath.Join(spool, ent.Name())
			if !ent.Type().IsRegular() {
				continue
			}
			if data, err := readCapped(p, 1<<20); err == nil {
				rows = append(rows, parseCron(data, p, ent.Name(), false)...)
			}
		}
	}
	for _, period := range []string{"cron.hourly", "cron.daily", "cron.weekly", "cron.monthly"} {
		for _, ent := range readDirSorted(filepath.Join(etcRoot, period)) {
			if strings.HasPrefix(ent.Name(), ".") {
				continue
			}
			p := filepath.Join(etcRoot, period, ent.Name())
			rows = append(rows, Row{"source": "cron", "name": p, "schedule": strings.TrimPrefix(period, "cron."), "user": "root", "path": p})
		}
	}
	for _, r := range systemdWants(func(n string) bool { return strings.HasSuffix(n, ".timer") }) {
		r["source"] = "systemd_timer"
		rows = append(rows, r)
	}
	return rows, nil
}

// systemdWants lists units enabled through *.wants symlinks.
func systemdWants(match func(string) bool) []Row {
	var rows []Row
	base := filepath.Join(etcRoot, "systemd", "system")
	for _, d := range readDirSorted(base) {
		if !d.IsDir() || !strings.HasSuffix(d.Name(), ".wants") {
			continue
		}
		for _, u := range readDirSorted(filepath.Join(base, d.Name())) {
			if !match(u.Name()) {
				continue
			}
			target, _ := os.Readlink(filepath.Join(base, d.Name(), u.Name()))
			rows = append(rows, Row{"name": u.Name(), "wanted_by": strings.TrimSuffix(d.Name(), ".wants"), "path": target})
		}
	}
	return rows
}

func linuxStartup(ctx context.Context, e *env) ([]Row, error) {
	var rows []Row
	for _, r := range systemdWants(func(n string) bool { return !strings.HasSuffix(n, ".timer") }) {
		r["source"] = "systemd_wants"
		rows = append(rows, r)
	}
	autostart := []homeDir{{User: "", Path: filepath.Join(etcRoot, "xdg", "autostart")}}
	for _, h := range linuxHomes() {
		autostart = append(autostart, homeDir{User: h.User, Path: filepath.Join(h.Path, ".config", "autostart")})
	}
	for _, d := range autostart {
		for _, ent := range readDirSorted(d.Path) {
			if !strings.HasSuffix(ent.Name(), ".desktop") {
				continue
			}
			p := filepath.Join(d.Path, ent.Name())
			data, err := readCapped(p, 256<<10)
			if err != nil {
				continue
			}
			name, exec, hidden := parseDesktop(data)
			rows = append(rows, Row{"source": "xdg_autostart", "name": p, "display_name": name, "command": exec,
				"user": d.User, "enabled": !hidden, "path": p})
		}
	}
	if fi, err := os.Stat(filepath.Join(etcRoot, "rc.local")); err == nil && fi.Mode().IsRegular() {
		rows = append(rows, Row{"source": "rc_local", "name": "rc.local", "path": filepath.Join(etcRoot, "rc.local"),
			"enabled": fi.Mode().Perm()&0o111 != 0})
	}
	for _, ent := range readDirSorted(filepath.Join(etcRoot, "init.d")) {
		if ent.Type().IsRegular() && !strings.HasPrefix(ent.Name(), ".") && ent.Name() != "README" {
			rows = append(rows, Row{"source": "init_d", "name": ent.Name(), "path": filepath.Join(etcRoot, "init.d", ent.Name())})
		}
	}
	return rows, nil
}

func linuxModules(ctx context.Context, e *env) ([]Row, error) {
	data, err := readCapped(filepath.Join(procRoot, "modules"), 8<<20)
	if err != nil {
		return nil, err
	}
	return parseProcModules(data), nil
}

func linuxUSB(ctx context.Context, e *env) ([]Row, error) {
	base := filepath.Join(sysRoot, "bus", "usb", "devices")
	ents, err := os.ReadDir(base)
	if err != nil {
		return nil, err
	}
	attr := func(dev, name string) string {
		b, _ := readCapped(filepath.Join(base, dev, name), 4096)
		return strings.TrimSpace(string(b))
	}
	var rows []Row
	for _, ent := range ents {
		vid := attr(ent.Name(), "idVendor")
		if vid == "" {
			continue // interfaces, not devices
		}
		rows = append(rows, Row{"name": attr(ent.Name(), "product"), "vendor_id": vid, "product_id": attr(ent.Name(), "idProduct"),
			"manufacturer": attr(ent.Name(), "manufacturer"), "serial": attr(ent.Name(), "serial"),
			"class": attr(ent.Name(), "bDeviceClass"), "location": ent.Name()})
	}
	return rows, nil
}

// linuxHomes lists root and regular users' home directories that exist.
func linuxHomes() []homeDir {
	raw, _ := readCapped(filepath.Join(etcRoot, "passwd"), 8<<20)
	var out []homeDir
	seen := map[string]bool{}
	for _, u := range parsePasswd(raw) {
		uid, err := strconv.ParseInt(u.UID, 10, 64)
		if err != nil || (uid != 0 && uid < 1000) || uid == 65534 || u.Home == "" || u.Home == "/" || seen[u.Home] {
			continue
		}
		if fi, err := os.Stat(u.Home); err == nil && fi.IsDir() {
			seen[u.Home] = true
			out = append(out, homeDir{User: u.Name, Path: u.Home})
		}
	}
	return out
}

var linuxBrowserRoots = []browserProfileRoot{
	{Browser: "chrome", Rel: ".config/google-chrome"},
	{Browser: "chromium", Rel: ".config/chromium"},
	{Browser: "edge", Rel: ".config/microsoft-edge"},
	{Browser: "brave", Rel: ".config/BraveSoftware/Brave-Browser"},
	{Browser: "firefox", Rel: ".mozilla/firefox", Firefox: true},
}

func linuxBrowserExtensions(ctx context.Context, e *env) ([]Row, error) {
	return browserExtensions(ctx, e, linuxHomes(), linuxBrowserRoots)
}

func linuxProcessHashes(ctx context.Context, e *env) ([]Row, error) {
	rows, err := linuxProcesses(ctx, e)
	if err != nil && len(rows) == 0 {
		return nil, err
	}
	return addHashes(ctx, e, rows, func(r Row) string {
		pid, _ := r["pid"].(int64)
		return filepath.Join(procRoot, strconv.FormatInt(pid, 10), "exe")
	})
}

const authTailBytes = 4 << 20

func linuxAuthLog(ctx context.Context, e *env) ([]Row, error) {
	limit := e.limit
	if limit <= 0 {
		limit = 2000
	}
	for _, p := range []string{filepath.Join(varRoot, "log", "auth.log"), filepath.Join(varRoot, "log", "secure")} {
		lines, err := tailLines(p, authTailBytes, limit)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		rows := make([]Row, 0, len(lines))
		for i, l := range lines {
			rows = append(rows, Row{"n": int64(i + 1), "line": l, "path": p})
		}
		return rows, nil
	}
	return nil, errors.New("no /var/log/auth.log or /var/log/secure (journald-only hosts keep auth logs in the journal)")
}
