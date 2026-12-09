package collect

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Parsers for the text and binary formats the collectors read. They are
// platform-neutral so every one of them is unit-tested on any build host.

// ---- /proc/net/{tcp,tcp6,udp,udp6} ------------------------------------------------

var tcpStates = map[string]string{
	"01": "established", "02": "syn_sent", "03": "syn_recv", "04": "fin_wait1", "05": "fin_wait2",
	"06": "time_wait", "07": "close", "08": "close_wait", "09": "last_ack", "0A": "listen", "0B": "closing",
}

// procNetEntry is one socket from /proc/net.
type procNetEntry struct {
	Protocol   string
	LocalAddr  string
	LocalPort  int64
	RemoteAddr string
	RemotePort int64
	State      string
	UID        string
	Inode      string
}

func parseProcNet(data []byte, proto string) []procNetEntry {
	var out []procNetEntry
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		la, lp, ok1 := decodeProcAddr(f[1])
		ra, rp, ok2 := decodeProcAddr(f[2])
		if !ok1 || !ok2 {
			continue
		}
		st := tcpStates[strings.ToUpper(f[3])]
		if strings.HasPrefix(proto, "udp") {
			st = "bound"
			if f[3] == "01" {
				st = "connected"
			}
		}
		out = append(out, procNetEntry{Protocol: proto, LocalAddr: la, LocalPort: lp, RemoteAddr: ra, RemotePort: rp,
			State: st, UID: f[7], Inode: f[9]})
	}
	return out
}

// decodeProcAddr decodes "0100007F:0016" (little-endian 32-bit words).
func decodeProcAddr(s string) (string, int64, bool) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	p, err := strconv.ParseInt(port, 16, 64)
	if err != nil {
		return "", 0, false
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, false
	}
	ip := make(net.IP, len(raw))
	for i := 0; i < len(raw); i += 4 {
		w := binary.LittleEndian.Uint32(raw[i : i+4])
		binary.BigEndian.PutUint32(ip[i:i+4], w)
	}
	return ip.String(), p, true
}

// ---- /etc/passwd and /etc/group ----------------------------------------------------

type passwdEntry struct {
	Name, UID, GID, Gecos, Home, Shell string
}

func parsePasswd(data []byte) []passwdEntry {
	var out []passwdEntry
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		out = append(out, passwdEntry{f[0], f[2], f[3], f[4], f[5], f[6]})
	}
	return out
}

type groupEntry struct {
	Name, GID string
	Members   []string
}

func parseGroup(data []byte) []groupEntry {
	var out []groupEntry
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		var mem []string
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				mem = append(mem, m)
			}
		}
		out = append(out, groupEntry{f[0], f[2], mem})
	}
	return out
}

// adminGroups are the groups that grant administrator rights on Linux.
var adminGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true, "root": true}

// localAdminsFrom lists members (explicit or by primary group) of the
// administrator groups, plus every uid-0 account.
func localAdminsFrom(passwd, group []byte) []Row {
	users := parsePasswd(passwd)
	var rows []Row
	seen := map[string]bool{}
	add := func(user, grp, via string) {
		k := user + "|" + grp
		if seen[k] {
			return
		}
		seen[k] = true
		rows = append(rows, Row{"username": user, "group": grp, "source": via})
	}
	for _, u := range users {
		if u.UID == "0" {
			add(u.Name, "uid0", "passwd")
		}
	}
	for _, g := range parseGroup(group) {
		if !adminGroups[g.Name] {
			continue
		}
		for _, m := range g.Members {
			add(m, g.Name, "group")
		}
		for _, u := range users {
			if u.GID == g.GID {
				add(u.Name, g.Name, "primary_group")
			}
		}
	}
	return rows
}

// ---- dpkg ------------------------------------------------------------------------

func parseDpkgStatus(data []byte, limit int) []Row {
	var rows []Row
	for _, para := range strings.Split(string(data), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(para, "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if ok {
				fields[k] = strings.TrimSpace(v)
			}
		}
		if fields["Package"] == "" || !strings.HasSuffix(fields["Status"], " installed") {
			continue
		}
		rows = append(rows, Row{"name": fields["Package"], "version": fields["Version"],
			"arch": fields["Architecture"], "publisher": fields["Maintainer"], "source": "dpkg"})
		if limit > 0 && len(rows) >= limit {
			break
		}
	}
	return rows
}

// parseRpmQA parses the fixed --qf of the rpm invocation (tab separated).
func parseRpmQA(out []byte) []Row {
	var rows []Row
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 4 || f[0] == "" {
			continue
		}
		vendor := f[3]
		if vendor == "(none)" {
			vendor = ""
		}
		rows = append(rows, Row{"name": f[0], "version": f[1], "arch": f[2], "publisher": vendor, "source": "rpm"})
	}
	return rows
}

// ---- cron ------------------------------------------------------------------------

// parseCron reads a crontab. System crontabs (/etc/crontab, /etc/cron.d) have
// a user column; per-user spool files do not.
func parseCron(data []byte, path, user string, system bool) []Row {
	var rows []Row
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) > 0 && strings.Contains(f[0], "=") && !strings.HasPrefix(f[0], "@") {
			continue // environment assignment
		}
		var sched, runAs, cmd string
		if strings.HasPrefix(f[0], "@") {
			sched = f[0]
			f = f[1:]
		} else {
			if len(f) < 6 {
				continue
			}
			sched = strings.Join(f[:5], " ")
			f = f[5:]
		}
		runAs = user
		if system {
			if len(f) < 2 {
				continue
			}
			runAs, f = f[0], f[1:]
		}
		if len(f) == 0 {
			continue
		}
		cmd = strings.Join(f, " ")
		rows = append(rows, Row{"source": "cron", "name": path + ": " + sched + " " + cmd,
			"schedule": sched, "user": runAs, "command": cmd, "path": path})
	}
	return rows
}

// ---- /proc/modules -----------------------------------------------------------------

func parseProcModules(data []byte) []Row {
	var rows []Row
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		size, _ := strconv.ParseInt(f[1], 10, 64)
		ref, _ := strconv.ParseInt(f[2], 10, 64)
		deps := strings.Trim(f[3], ",")
		if deps == "-" {
			deps = ""
		}
		rows = append(rows, Row{"name": f[0], "size": size, "refcount": ref, "used_by": deps, "state": f[4], "source": "proc_modules"})
	}
	return rows
}

// ---- utmp (glibc, 384-byte records on x86_64 and arm64) ---------------------------

const utmpRecord = 384

func parseUtmp(data []byte) []Row {
	var rows []Row
	cstr := func(b []byte) string {
		if i := bytes.IndexByte(b, 0); i >= 0 {
			b = b[:i]
		}
		return strings.TrimSpace(string(b))
	}
	for off := 0; off+utmpRecord <= len(data); off += utmpRecord {
		r := data[off : off+utmpRecord]
		typ := int16(binary.LittleEndian.Uint16(r[0:2]))
		if typ != 7 { // USER_PROCESS
			continue
		}
		pid := int64(int32(binary.LittleEndian.Uint32(r[4:8])))
		sec := int64(int32(binary.LittleEndian.Uint32(r[340:344])))
		rows = append(rows, Row{"user": cstr(r[44:76]), "tty": cstr(r[8:40]), "host": cstr(r[76:332]),
			"pid": pid, "login_time": sec, "type": sessionType(cstr(r[76:332]))})
	}
	return rows
}

func sessionType(host string) string {
	if host == "" || strings.HasPrefix(host, ":") {
		return "local"
	}
	return "remote"
}

// ---- PowerShell ConvertTo-Json -------------------------------------------------------

// parsePSJSON accepts the three shapes ConvertTo-Json produces: nothing, one
// object, or an array of objects. Nested values are flattened to strings.
func parsePSJSON(out []byte) ([]Row, error) {
	trim := bytes.TrimSpace(out)
	trim = bytes.TrimPrefix(trim, []byte("\xef\xbb\xbf"))
	if len(trim) == 0 {
		return nil, nil
	}
	var objs []map[string]interface{}
	if trim[0] == '[' {
		if err := json.Unmarshal(trim, &objs); err != nil {
			return nil, fmt.Errorf("parse PowerShell output: %v", err)
		}
	} else {
		var one map[string]interface{}
		if err := json.Unmarshal(trim, &one); err != nil {
			return nil, fmt.Errorf("parse PowerShell output: %v", err)
		}
		objs = []map[string]interface{}{one}
	}
	rows := make([]Row, 0, len(objs))
	for _, o := range objs {
		r := Row{}
		for k, v := range o {
			switch x := v.(type) {
			case nil:
				r[k] = ""
			case string, bool:
				r[k] = x
			case float64:
				if x == float64(int64(x)) {
					r[k] = int64(x)
				} else {
					r[k] = x
				}
			default:
				b, _ := json.Marshal(x)
				r[k] = string(b)
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}

// renameRow maps PowerShell property names onto the module's column names
// and drops everything else.
func renameRow(r Row, names map[string]string) Row {
	out := Row{}
	for from, to := range names {
		if v, ok := r[from]; ok {
			out[to] = v
		}
	}
	return out
}

// ---- wevtutil qe /f:xml ----------------------------------------------------------------

type wevtEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       string `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID string `xml:"EventRecordID"`
		Channel       string `xml:"Channel"`
		Computer      string `xml:"Computer"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// wevtFields are the EventData fields kept; the rest is dropped to keep
// bundles small and free of incidental personal data.
var wevtFields = map[string]bool{
	"TargetUserName": true, "TargetDomainName": true, "TargetUserSid": true, "SubjectUserName": true,
	"SubjectDomainName": true, "LogonType": true, "IpAddress": true, "IpPort": true, "WorkstationName": true,
	"ProcessName": true, "NewProcessName": true, "NewProcessId": true, "ParentProcessName": true,
	"CommandLine": true, "Status": true, "SubStatus": true, "FailureReason": true, "AuthenticationPackageName": true,
	"LogonProcessName": true, "param1": true, "param2": true, "param3": true, "ServiceName": true, "ImagePath": true,
}

// parseWevtXML parses the concatenated <Event> elements wevtutil prints.
func parseWevtXML(out []byte, limit int) ([]Row, error) {
	dec := xml.NewDecoder(bytes.NewReader(out))
	dec.Strict = false
	var rows []Row
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			return rows, fmt.Errorf("parse event XML: %v", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Event" {
			continue
		}
		var ev wevtEvent
		if err := dec.DecodeElement(&ev, &se); err != nil {
			return rows, fmt.Errorf("parse event XML: %v", err)
		}
		id, _ := strconv.ParseInt(strings.TrimSpace(ev.System.EventID), 10, 64)
		r := Row{"event_id": id, "time": ev.System.TimeCreated.SystemTime, "channel": ev.System.Channel,
			"provider": ev.System.Provider.Name, "computer": ev.System.Computer, "level": ev.System.Level,
			"record_id": ev.System.EventRecordID}
		for _, d := range ev.EventData.Data {
			if wevtFields[d.Name] {
				r[strings.ToLower(d.Name)] = strings.TrimSpace(d.Value)
			}
		}
		rows = append(rows, r)
		if limit > 0 && len(rows) >= limit {
			return rows, nil
		}
	}
}

// ---- macOS text formats ------------------------------------------------------------------

// parsePsAxo parses `ps -axww -o pid=,ppid=,uid=,user=,args=`.
func parsePsAxo(out []byte) []Row {
	var rows []Row
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		pid, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		ppid, _ := strconv.ParseInt(f[1], 10, 64)
		args := strings.Join(f[4:], " ")
		rows = append(rows, Row{"pid": pid, "ppid": ppid, "uid": f[2], "user": f[3], "name": baseName(f[4]), "cmdline": args})
	}
	return rows
}

// parsePsComm parses `ps -axww -o pid=,comm=` (comm is the executable path
// on macOS).
func parsePsComm(out []byte) map[int64]string {
	m := map[int64]string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		p, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		pid, err := strconv.ParseInt(p, 10, 64)
		if err == nil {
			m[pid] = strings.TrimSpace(rest)
		}
	}
	return m
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// parseLsof parses `lsof -nP -i...` output.
func parseLsof(out []byte, listening bool) []Row {
	var rows []Row
	for i, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 9 {
			continue
		}
		pid, _ := strconv.ParseInt(f[1], 10, 64)
		proto := strings.ToLower(f[7])
		name := f[8]
		state := ""
		if len(f) > 9 {
			state = strings.ToLower(strings.Trim(f[9], "()"))
		}
		local, remote, _ := strings.Cut(name, "->")
		la, lp := splitHostPort(local)
		if listening {
			if proto == "udp" {
				state = "bound"
			}
			rows = append(rows, Row{"protocol": proto, "address": la, "port": lp, "pid": pid, "process": f[0], "user": f[2], "state": state})
			continue
		}
		ra, rp := splitHostPort(remote)
		rows = append(rows, Row{"protocol": proto, "local_address": la, "local_port": lp, "remote_address": ra,
			"remote_port": rp, "pid": pid, "process": f[0], "user": f[2], "state": state})
	}
	return rows
}

func splitHostPort(s string) (string, int64) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, 0
	}
	p, _ := strconv.ParseInt(s[i+1:], 10, 64)
	return strings.Trim(s[:i], "[]"), p
}

// parseWho parses `who` output: user tty month day time (host).
func parseWho(out []byte) []Row {
	var rows []Row
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		host := ""
		if i := strings.Index(line, "("); i >= 0 {
			host = strings.Trim(line[i:], "() ")
		}
		rows = append(rows, Row{"user": f[0], "tty": f[1], "host": host, "type": sessionType(host)})
	}
	return rows
}

// parseLaunchctlList parses `launchctl list`: PID Status Label.
func parseLaunchctlList(out []byte) []Row {
	var rows []Row
	for i, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 3 {
			continue
		}
		state, pid := "stopped", int64(0)
		if f[0] != "-" {
			state = "running"
			pid, _ = strconv.ParseInt(f[0], 10, 64)
		}
		rows = append(rows, Row{"name": f[2], "state": state, "pid": pid, "last_exit": f[1], "source": "launchd"})
	}
	return rows
}

// parseDsclUsers parses `dscl . -list /Users UniqueID`.
func parseDsclUsers(out []byte) []Row {
	var rows []Row
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		rows = append(rows, Row{"username": f[0], "uid": f[1], "system": strings.HasPrefix(f[0], "_")})
	}
	return rows
}

// parseDsclMembers parses `dscl . -read /Groups/admin GroupMembership`.
func parseDsclMembers(out []byte) []string {
	s := strings.TrimSpace(string(out))
	s = strings.TrimPrefix(s, "GroupMembership:")
	return strings.Fields(s)
}

var kextRe = regexp.MustCompile(`^\s*\d+\s+\d+\s+\S+\s+\S+\s+\S+\s+(\S+)\s+\(([^)]*)\)`)

// parseKextstat parses `kextstat -l`.
func parseKextstat(out []byte) []Row {
	var rows []Row
	for _, line := range strings.Split(string(out), "\n") {
		m := kextRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		rows = append(rows, Row{"name": m[1], "version": m[2], "source": "kext"})
	}
	return rows
}

// flattenSPUSB walks `system_profiler SPUSBDataType -json`.
func flattenSPUSB(out []byte) ([]Row, error) {
	var doc map[string][]map[string]interface{}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("parse system_profiler output: %v", err)
	}
	var rows []Row
	var walk func(items []interface{})
	str := func(m map[string]interface{}, k string) string {
		s, _ := m[k].(string)
		return s
	}
	visit := func(m map[string]interface{}) {
		if str(m, "vendor_id") != "" || str(m, "product_id") != "" {
			rows = append(rows, Row{"name": str(m, "_name"), "vendor_id": str(m, "vendor_id"), "product_id": str(m, "product_id"),
				"manufacturer": str(m, "manufacturer"), "serial": str(m, "serial_num"), "location": str(m, "location_id")})
		}
		if sub, ok := m["_items"].([]interface{}); ok {
			walk(sub)
		}
	}
	walk = func(items []interface{}) {
		for _, it := range items {
			if m, ok := it.(map[string]interface{}); ok {
				visit(m)
			}
		}
	}
	for _, top := range doc {
		for _, m := range top {
			visit(m)
		}
	}
	return rows, nil
}

// ---- XML property lists -----------------------------------------------------------------

// parsePlistDict reads the top-level <dict> of an XML property list. Strings,
// numbers, dates and booleans are kept; arrays of strings are joined with
// spaces; nested dicts are reported as "dict". Binary plists are refused.
func parsePlistDict(data []byte) (map[string]string, error) {
	if bytes.HasPrefix(data, []byte("bplist")) {
		return nil, errors.New("binary property list")
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("no dict in property list")
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "dict" {
			break
		}
	}
	out := map[string]string{}
	key := ""
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "dict" {
				return out, nil
			}
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return out, err
				}
				key = s
			case "string", "integer", "real", "date", "data":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return out, err
				}
				out[key] = strings.TrimSpace(s)
			case "true", "false":
				if err := dec.Skip(); err != nil {
					return out, err
				}
				out[key] = t.Name.Local
			case "array":
				v, err := plistArray(dec)
				if err != nil {
					return out, err
				}
				out[key] = v
			case "dict":
				if err := dec.Skip(); err != nil {
					return out, err
				}
				out[key] = "dict"
			default:
				if err := dec.Skip(); err != nil {
					return out, err
				}
			}
		}
	}
}

func plistArray(dec *xml.Decoder) (string, error) {
	var parts []string
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "array" {
				return strings.Join(parts, " "), nil
			}
		case xml.StartElement:
			if t.Name.Local == "string" {
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return "", err
				}
				parts = append(parts, s)
			} else if err := dec.Skip(); err != nil {
				return "", err
			}
		}
	}
}

// ---- XDG .desktop -------------------------------------------------------------------------

func parseDesktop(data []byte) (name, exec string, hidden bool) {
	inEntry := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inEntry = line == "[Desktop Entry]"
			continue
		}
		if !inEntry {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Name":
			name = strings.TrimSpace(v)
		case "Exec":
			exec = strings.TrimSpace(v)
		case "Hidden", "X-GNOME-Autostart-enabled":
			val := strings.EqualFold(strings.TrimSpace(v), "true")
			if k == "X-GNOME-Autostart-enabled" {
				val = !val
			}
			hidden = hidden || val
		}
	}
	return name, exec, hidden
}

// ---- files ----------------------------------------------------------------------------------

// readCapped reads at most max bytes of a regular file.
func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// tailLines returns the last maxLines lines within the last maxBytes of path.
func tailLines(path string, maxBytes int64, maxLines int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	start := fi.Size() - maxBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, err
	}
	if start > 0 {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[i+1:] // drop the partial first line
		}
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil, nil
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines, nil
}

// maxHashBytes caps how much of one executable is hashed.
const maxHashBytes = 256 << 20

// hashFile returns the lowercase hex SHA-256 of a regular file no larger than
// maxHashBytes.
func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !fi.Mode().IsRegular() {
		return "", 0, errors.New("not a regular file")
	}
	if fi.Size() > maxHashBytes {
		return "", fi.Size(), fmt.Errorf("larger than %d bytes, not hashed", maxHashBytes)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashBytes)); err != nil {
		return "", fi.Size(), err
	}
	return hex.EncodeToString(h.Sum(nil)), fi.Size(), nil
}
