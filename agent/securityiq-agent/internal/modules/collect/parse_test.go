package collect

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcNet(t *testing.T) {
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0F02000A:0016 0202000A:D1C2 01 00000000:00000000 02:000A0C2B 00000000     0        0 67890 4 0000000000000000 20 4 30 10 -1
`
	got := parseProcNet([]byte(tcp), "tcp")
	if len(got) != 2 {
		t.Fatalf("%d entries", len(got))
	}
	if got[0].LocalAddr != "127.0.0.1" || got[0].LocalPort != 3306 || got[0].State != "listen" || got[0].UID != "999" || got[0].Inode != "12345" {
		t.Errorf("%+v", got[0])
	}
	if got[1].LocalAddr != "10.0.2.15" || got[1].RemoteAddr != "10.0.2.2" || got[1].RemotePort != 53698 || got[1].State != "established" {
		t.Errorf("%+v", got[1])
	}
	tcp6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1 0000000000000000 100 0 0 10 0
`
	g6 := parseProcNet([]byte(tcp6), "tcp6")
	if len(g6) != 1 || g6[0].LocalAddr != "::1" || g6[0].LocalPort != 22 {
		t.Errorf("%+v", g6)
	}
	udp := "  sl  local_address rem_address   st\n   0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 333 2\n"
	if u := parseProcNet([]byte(udp), "udp"); len(u) != 1 || u[0].State != "bound" || u[0].LocalPort != 68 {
		t.Errorf("%+v", u)
	}
}

func TestLocalAdmins(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:27:Bob:/home/bob:/bin/bash\ntoor:x:0:0::/:/bin/sh\n"
	group := "root:x:0:\nsudo:x:27:alice,carol\nusers:x:100:alice\nwheel:x:10:\n"
	rows := localAdminsFrom([]byte(passwd), []byte(group))
	got := map[string]bool{}
	for _, r := range rows {
		got[r["username"].(string)+"/"+r["group"].(string)] = true
	}
	for _, want := range []string{"root/uid0", "toor/uid0", "alice/sudo", "carol/sudo", "bob/sudo", "root/root"} {
		if !got[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if got["alice/users"] {
		t.Error("non-admin group reported")
	}
}

func TestParseDpkgAndRpm(t *testing.T) {
	status := "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.2\nMaintainer: Ubuntu\nDescription: x\n multi line\n\nPackage: removed\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.1\n"
	rows := parseDpkgStatus([]byte(status), 0)
	if len(rows) != 2 || rows[0]["name"] != "openssl" || rows[0]["version"] != "3.0.2" || rows[1]["name"] != "bash" {
		t.Fatalf("%v", rows)
	}
	if r := parseDpkgStatus([]byte(status), 1); len(r) != 1 {
		t.Fatal("limit ignored")
	}
	rpm := "bash\t5.1.8-6.el9\tx86_64\tRed Hat, Inc.\ngpg-pubkey\tabc-def\t(none)\t(none)\n"
	r2 := parseRpmQA([]byte(rpm))
	if len(r2) != 2 || r2[0]["publisher"] != "Red Hat, Inc." || r2[1]["publisher"] != "" {
		t.Fatalf("%v", r2)
	}
}

func TestParseCron(t *testing.T) {
	sys := "SHELL=/bin/sh\n# comment\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n@reboot  deploy /opt/app/start --token=s3cret\n"
	rows := parseCron([]byte(sys), "/etc/crontab", "", true)
	if len(rows) != 2 {
		t.Fatalf("%v", rows)
	}
	if rows[0]["user"] != "root" || rows[0]["schedule"] != "17 * * * *" || !strings.HasPrefix(rows[0]["command"].(string), "cd /") {
		t.Errorf("%v", rows[0])
	}
	if rows[1]["schedule"] != "@reboot" || rows[1]["user"] != "deploy" {
		t.Errorf("%v", rows[1])
	}
	// Sanitising redacts the token in the command column.
	if s := sanitise(rows[1]); strings.Contains(s["command"].(string), "s3cret") {
		t.Errorf("token not redacted: %v", s["command"])
	}
	user := parseCron([]byte("*/5 * * * * /home/a/backup.sh\n"), "/var/spool/cron/crontabs/a", "a", false)
	if len(user) != 1 || user[0]["user"] != "a" || user[0]["command"] != "/home/a/backup.sh" {
		t.Errorf("%v", user)
	}
}

func TestParseProcModules(t *testing.T) {
	rows := parseProcModules([]byte("nf_tables 274432 0 - Live 0x0000000000000000\nxt_conntrack 16384 2 nf_tables,x, Live 0x0\n"))
	if len(rows) != 2 || rows[0]["name"] != "nf_tables" || rows[0]["size"] != int64(274432) || rows[1]["used_by"] != "nf_tables,x" {
		t.Fatalf("%v", rows)
	}
}

func TestParseUtmp(t *testing.T) {
	rec := func(typ int16, user, line, host string, pid int32, sec int32) []byte {
		b := make([]byte, utmpRecord)
		binary.LittleEndian.PutUint16(b[0:], uint16(typ))
		binary.LittleEndian.PutUint32(b[4:], uint32(pid))
		copy(b[8:40], line)
		copy(b[44:76], user)
		copy(b[76:332], host)
		binary.LittleEndian.PutUint32(b[340:], uint32(sec))
		return b
	}
	data := append(rec(7, "alice", "pts/0", "10.1.2.3", 4242, 1765195200), rec(8, "dead", "pts/1", "", 1, 0)...)
	data = append(data, rec(7, "bob", "tty1", "", 99, 1765195300)...)
	rows := parseUtmp(data)
	if len(rows) != 2 {
		t.Fatalf("%v", rows)
	}
	if rows[0]["user"] != "alice" || rows[0]["tty"] != "pts/0" || rows[0]["host"] != "10.1.2.3" || rows[0]["type"] != "remote" || rows[0]["pid"] != int64(4242) {
		t.Errorf("%v", rows[0])
	}
	if rows[1]["type"] != "local" {
		t.Errorf("%v", rows[1])
	}
}

func TestParsePSJSON(t *testing.T) {
	if r, err := parsePSJSON([]byte("  \r\n")); err != nil || r != nil {
		t.Fatalf("empty: %v %v", r, err)
	}
	one, err := parsePSJSON([]byte("\xef\xbb\xbf{\"Name\":\"svc\",\"ProcessId\":4,\"Ok\":true,\"Nested\":{\"a\":1},\"Nil\":null}"))
	if err != nil || len(one) != 1 || one[0]["Name"] != "svc" || one[0]["ProcessId"] != int64(4) || one[0]["Ok"] != true || one[0]["Nested"] != `{"a":1}` {
		t.Fatalf("%v %v", one, err)
	}
	many, err := parsePSJSON([]byte(`[{"Name":"a"},{"Name":"b"}]`))
	if err != nil || len(many) != 2 {
		t.Fatalf("%v %v", many, err)
	}
	if _, err := parsePSJSON([]byte("Get-CimInstance : Access denied")); err == nil {
		t.Fatal("garbage accepted")
	}
	r := renameRow(one[0], map[string]string{"Name": "name", "Missing": "x"})
	if len(r) != 1 || r["name"] != "svc" {
		t.Fatalf("%v", r)
	}
}

const wevtSample = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{x}'/><EventID>4688</EventID><Version>2</Version><Level>0</Level><TimeCreated SystemTime='2026-12-09T10:00:00.1234567Z'/><EventRecordID>991</EventRecordID><Channel>Security</Channel><Computer>WS01.corp</Computer></System><EventData><Data Name='SubjectUserName'>alice</Data><Data Name='NewProcessName'>C:\Windows\System32\cmd.exe</Data><Data Name='CommandLine'>cmd.exe /c net user x /add --password Hunter2!</Data><Data Name='TokenElevationType'>%%1936</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><Level>0</Level><TimeCreated SystemTime='2026-12-09T09:59:00Z'/><EventRecordID>990</EventRecordID><Channel>Security</Channel><Computer>WS01.corp</Computer></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>10.9.9.9</Data><Data Name='LogonType'>3</Data></EventData></Event>`

func TestParseWevtXML(t *testing.T) {
	rows, err := parseWevtXML([]byte(wevtSample), 0)
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	if rows[0]["event_id"] != int64(4688) || rows[0]["newprocessname"] != `C:\Windows\System32\cmd.exe` || rows[0]["computer"] != "WS01.corp" {
		t.Errorf("%v", rows[0])
	}
	if _, ok := rows[0]["tokenelevationtype"]; ok {
		t.Error("unlisted field kept")
	}
	if s := sanitise(rows[0]); strings.Contains(s["commandline"].(string), "Hunter2") {
		t.Errorf("command line not redacted: %v", s["commandline"])
	}
	if rows[1]["targetusername"] != "admin" || rows[1]["ipaddress"] != "10.9.9.9" {
		t.Errorf("%v", rows[1])
	}
	if r, _ := parseWevtXML([]byte(wevtSample), 1); len(r) != 1 {
		t.Error("limit ignored")
	}
}

func TestParseMacFormats(t *testing.T) {
	ps := "    1     0     0 root             /sbin/launchd\n  412     1   501 alice            /Applications/Safari.app/Contents/MacOS/Safari -psn_0_1 --password=x\n"
	rows := parsePsAxo([]byte(ps))
	if len(rows) != 2 || rows[1]["pid"] != int64(412) || rows[1]["user"] != "alice" || rows[1]["name"] != "Safari" {
		t.Fatalf("%v", rows)
	}
	comm := parsePsComm([]byte("  1 /sbin/launchd\n412 /Applications/Safari.app/Contents/MacOS/Safari\n"))
	if comm[412] != "/Applications/Safari.app/Contents/MacOS/Safari" {
		t.Fatalf("%v", comm)
	}
	lsof := "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\nsshd      100 root    3u  IPv6 0x1      0t0  TCP *:22 (LISTEN)\nmDNSRespo 200 _mdns  7u  IPv4 0x2      0t0  UDP *:5353\n"
	l := parseLsof([]byte(lsof), true)
	if len(l) != 2 || l[0]["port"] != int64(22) || l[0]["state"] != "listen" || l[1]["protocol"] != "udp" || l[1]["state"] != "bound" {
		t.Fatalf("%v", l)
	}
	est := "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\ncurl 300 alice 5u IPv4 0x3 0t0 TCP 10.0.0.5:50000->[2606:4700::1]:443 (ESTABLISHED)\n"
	e := parseLsof([]byte(est), false)
	if len(e) != 1 || e[0]["remote_address"] != "2606:4700::1" || e[0]["remote_port"] != int64(443) || e[0]["local_port"] != int64(50000) {
		t.Fatalf("%v", e)
	}
	who := parseWho([]byte("alice    console  Dec  9 09:00\nbob      ttys001  Dec  9 09:05 (10.0.0.9)\n"))
	if len(who) != 2 || who[1]["host"] != "10.0.0.9" || who[1]["type"] != "remote" || who[0]["type"] != "local" {
		t.Fatalf("%v", who)
	}
	lc := parseLaunchctlList([]byte("PID\tStatus\tLabel\n-\t0\tcom.apple.a\n321\t0\tcom.corp.agent\n"))
	if len(lc) != 2 || lc[0]["state"] != "stopped" || lc[1]["pid"] != int64(321) {
		t.Fatalf("%v", lc)
	}
	if u := parseDsclUsers([]byte("_spotlight 89\nalice 501\n")); len(u) != 2 || u[0]["system"] != true {
		t.Fatalf("%v", u)
	}
	if m := parseDsclMembers([]byte("GroupMembership: root alice\n")); len(m) != 2 || m[1] != "alice" {
		t.Fatalf("%v", m)
	}
	k := parseKextstat([]byte("  156    0 0xffffff7f8 0x5000     0x5000     com.vendor.driver (1.2.3) 0A1B-UUID <5 4 3>\n"))
	if len(k) != 1 || k[0]["name"] != "com.vendor.driver" || k[0]["version"] != "1.2.3" {
		t.Fatalf("%v", k)
	}
	usb := `{"SPUSBDataType":[{"_name":"USB31Bus","_items":[{"_name":"Keyboard","vendor_id":"0x05ac","product_id":"0x024f","manufacturer":"Apple","serial_num":"ABC","_items":[{"_name":"Hub child","vendor_id":"0x1","product_id":"0x2"}]}]}]}`
	ur, err := flattenSPUSB([]byte(usb))
	if err != nil || len(ur) != 2 || ur[0]["name"] != "Keyboard" || ur[0]["serial"] != "ABC" {
		t.Fatalf("%v %v", ur, err)
	}
}

func TestParsePlist(t *testing.T) {
	pl := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.corp.updater</string>
  <key>ProgramArguments</key><array><string>/opt/updater</string><string>--token=abc</string><dict><key>x</key><string>y</string></dict></array>
  <key>RunAtLoad</key><true/>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>3</integer></dict>
  <key>StartInterval</key><integer>3600</integer>
  <key>Disabled</key><false/>
</dict></plist>`
	d, err := parsePlistDict([]byte(pl))
	if err != nil {
		t.Fatal(err)
	}
	if d["Label"] != "com.corp.updater" || d["ProgramArguments"] != "/opt/updater --token=abc" || d["RunAtLoad"] != "true" ||
		d["StartCalendarInterval"] != "dict" || d["StartInterval"] != "3600" || d["Disabled"] != "false" {
		t.Fatalf("%v", d)
	}
	if _, ok := d["Hour"]; ok {
		t.Fatal("nested key leaked to top level")
	}
	if _, err := parsePlistDict([]byte("bplist00....")); err == nil {
		t.Fatal("binary plist accepted")
	}
}

func TestParseDesktop(t *testing.T) {
	n, e, h := parseDesktop([]byte("[Desktop Entry]\nName=Agent\nExec=/usr/bin/agent --start\nX-GNOME-Autostart-enabled=false\n[Desktop Action x]\nExec=/bin/other\n"))
	if n != "Agent" || e != "/usr/bin/agent --start" || !h {
		t.Fatalf("%q %q %v", n, e, h)
	}
}

func TestTailLinesAndHash(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.log")
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		b.WriteString("line ")
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteString("\n")
	}
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := tailLines(p, 1<<20, 10)
	if err != nil || len(lines) != 10 || lines[9] != "line "+strings.Repeat("x", 999%7) {
		t.Fatalf("%v %v", lines, err)
	}
	small, _ := tailLines(p, 100, 1000)
	for _, l := range small {
		if !strings.HasPrefix(l, "line ") {
			t.Fatalf("partial line kept: %q", l)
		}
	}
	sum, size, err := hashFile(p)
	want := sha256.Sum256([]byte(b.String()))
	if err != nil || sum != hex.EncodeToString(want[:]) || size != int64(b.Len()) {
		t.Fatalf("%s %d %v", sum, size, err)
	}
	if _, _, err := hashFile(dir); err == nil {
		t.Fatal("hashed a directory")
	}
}

func TestBrowserExtensions(t *testing.T) {
	home := t.TempDir()
	ext := filepath.Join(home, ".config", "google-chrome", "Default", "Extensions", "abcdefghijklmnop", "1.2.0_0")
	if err := os.MkdirAll(ext, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(ext, "manifest.json"), []byte(`{"name":"Helper","version":"1.2.0","permissions":["tabs","cookies"],"host_permissions":["<all_urls>"]}`), 0o600)
	ff := filepath.Join(home, ".mozilla", "firefox", "x.default")
	_ = os.MkdirAll(ff, 0o700)
	_ = os.WriteFile(filepath.Join(ff, "extensions.json"), []byte(`{"addons":[{"id":"ublock@x","version":"1.5","type":"extension","active":true,"defaultLocale":{"name":"uBlock"}},{"id":"theme@x","type":"theme"}]}`), 0o600)
	rows, err := browserExtensions(context.Background(), &env{}, []homeDir{{User: "alice", Path: home}}, []browserProfileRoot{
		{Browser: "chrome", Rel: ".config/google-chrome"}, {Browser: "firefox", Rel: ".mozilla/firefox", Firefox: true}})
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	if rows[0]["name"] != "Helper" || rows[0]["permissions"] != "tabs cookies <all_urls>" || rows[0]["profile"] != "Default" {
		t.Errorf("%v", rows[0])
	}
	if rows[1]["id"] != "ublock@x" || rows[1]["active"] != true {
		t.Errorf("%v", rows[1])
	}
}

func TestCapRowsAndSanitise(t *testing.T) {
	rows := []Row{{"cmdline": "app --password=p@ss", "n": 3, "u": uint64(7), "nil": nil, "f": 1.5, "s": strings.Repeat("é", 3000)}}
	out, trunc := capRows(rows, 10, 1<<20)
	if trunc || len(out) != 1 {
		t.Fatal("unexpected truncation")
	}
	r := out[0]
	if strings.Contains(r["cmdline"].(string), "p@ss") || r["n"] != int64(3) || r["u"] != int64(7) {
		t.Fatalf("%v", r)
	}
	if _, ok := r["nil"]; ok {
		t.Fatal("nil kept")
	}
	if s := r["s"].(string); len(s) > maxValueChars+20 || !strings.HasSuffix(s, "…[truncated]") {
		t.Fatalf("len %d", len(s))
	}
	if _, trunc := capRows([]Row{{"a": "b"}, {"a": "c"}}, 1, 1<<20); !trunc {
		t.Fatal("row limit not reported")
	}
}
