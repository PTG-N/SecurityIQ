package experience

import (
	"context"
	"encoding/binary"
	"math"
	"net"
	"testing"
	"time"
)

func near(a, b float64) bool { return math.Abs(a-b) < 0.01 }

func TestParseProcStatAndMeminfo(t *testing.T) {
	busy, total, ok := parseProcStatCPU([]byte("cpu  100 5 50 800 40 3 2 0 7 0\ncpu0 1 2 3 4 5 6 7 8\n"))
	if !ok || total != 1000 || busy != 160 {
		t.Fatalf("cpu busy %d total %d ok %v", busy, total, ok)
	}
	if _, _, ok := parseProcStatCPU([]byte("intr 1 2 3\n")); ok {
		t.Fatal("no cpu line accepted")
	}
	pct, mb, ok := parseMeminfo([]byte("MemTotal:       16000000 kB\nMemFree:  1 kB\nMemAvailable:    4000000 kB\n"))
	if !ok || !near(pct, 75) || mb != 15625 {
		t.Fatalf("mem %v %v %v", pct, mb, ok)
	}
	if _, _, ok := parseMeminfo([]byte("MemTotal: 10 kB\n")); ok {
		t.Fatal("meminfo without MemAvailable accepted")
	}
}

func TestParseDiskstatsRouteWireless(t *testing.T) {
	ds := "   8       0 sda 100 0 0 0 0 0 0 0 2 300 1500 0 0 0 0\n   8       1 sda1 1 0 0 0 0 0 0 0 0 10 999 0 0 0 0\n 259 0 nvme0n1 1 0 0 0 0 0 0 0 0 10 500\n   7 0 loop0 1 0 0 0 0 0 0 0 0 10 7777\n"
	w, ok := parseDiskstatsWeighted([]byte(ds), map[string]bool{"sda": true, "nvme0n1": true})
	if !ok || w != 2000 {
		t.Fatalf("weighted %d %v", w, ok)
	}
	for name, whole := range map[string]bool{"sda": true, "nvme0n1": true, "loop3": false, "dm-0": false, "zram0": false, "sr0": false} {
		if wholeDiskName(name) != whole {
			t.Errorf("wholeDiskName(%s)", name)
		}
	}
	route := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"wlp2s0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t011E140A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t001E140A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	iface, gw := parseRoute([]byte(route))
	if iface != "eth0" || !gw.Equal(net.IPv4(10, 20, 30, 1)) || gatewaySubnet(gw) != "10.20.30.0/24" {
		t.Fatalf("route %s %v", iface, gw)
	}
	wl := "Inter-| sta-|   Quality        |   Discarded packets\n face | tus | link level noise |  nwid  crypt\n wlp2s0: 0000   56.  -54.  -256        0      0\n"
	pct, dbm, ok := parseWireless([]byte(wl), "wlp2s0")
	if !ok || !near(pct, 80) || dbm != -54 {
		t.Fatalf("wireless %v %v %v", pct, dbm, ok)
	}
	if _, _, ok := parseWireless([]byte(wl), "eth0"); ok {
		t.Fatal("eth0 is not wireless")
	}
	if got := parseResolvConf([]byte("# x\nnameserver 10.0.0.53\nnameserver fe80::1%eth0\nsearch corp\n")); len(got) != 2 || got[0] != "10.0.0.53:53" || got[1] != "[fe80::1]:53" {
		t.Fatalf("resolv.conf %v", got)
	}
	if got := parseOSRelease([]byte("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n")); got != "ubuntu 24.04" {
		t.Fatalf("os-release %q", got)
	}
}

func TestParsePidStatAndBootRank(t *testing.T) {
	comm, start, ok := parsePidStat([]byte("812 (gdm3) S 1 812 812 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 3 0 1834 1000 100 18446744073709551615"))
	if !ok || comm != "gdm3" || start != 1834 {
		t.Fatalf("%q %d %v", comm, start, ok)
	}
	comm, _, ok = parsePidStat([]byte("9 (Web Content) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99 1 1 1"))
	if !ok || comm != "Web Content" {
		t.Fatalf("comm with space: %q %v", comm, ok)
	}
	if loginServiceRank("sddm") <= loginServiceRank("agetty") || loginServiceRank("bash") != 0 {
		t.Fatal("rank")
	}
}

func TestCrashFileNames(t *testing.T) {
	for in, want := range map[string]string{
		"core.firefox.1000.2f6d4a1c0e5b4b0f9c1d2e3f4a5b6c7d.4321.1702632000000000.zst":  "firefox",
		"core.python3.12.1000.2f6d4a1c0e5b4b0f9c1d2e3f4a5b6c7d.99.1702632000000000.xz":  "python3.12",
		"core.Web\\x20Content.1000.2f6d4a1c0e5b4b0f9c1d2e3f4a5b6c7d.7.1702632000000000": "Web Content",
	} {
		if got, ok := coredumpApp(in); !ok || got != want {
			t.Errorf("coredumpApp(%s) = %q %v, want %q", in, got, ok, want)
		}
	}
	if _, ok := coredumpApp("notes.txt"); ok {
		t.Error("notes.txt is not a core dump")
	}
	if got, ok := apportApp("_usr_bin_gedit.1000.crash"); !ok || got != "gedit" {
		t.Errorf("apport %q %v", got, ok)
	}
	if _, ok := apportApp("_usr_bin_gedit.1000.upload"); ok {
		t.Error(".upload accepted")
	}
	for in, want := range map[string]struct {
		app  string
		hang bool
	}{
		"Safari-2026-12-14-101010.ips":                    {"Safari", false},
		"Microsoft Teams_2026-12-14-101010_MacBook.crash": {"Microsoft Teams", false},
		"Mail_2026-12-14-101010_MacBook.hang":             {"Mail", true},
		"Finder-2026-12-14-101010.spin":                   {"Finder", true},
	} {
		app, hang, ok := diagReportApp(in)
		if !ok || app != want.app || hang != want.hang {
			t.Errorf("diagReportApp(%s) = %q %v %v", in, app, hang, ok)
		}
	}
	for _, in := range []string{"JetsamEvent-2026-12-14-101010.ips", "notes.txt", "-2026-12-14-101010.ips", "Report.ips"} {
		if _, _, ok := diagReportApp(in); ok {
			t.Errorf("%s accepted", in)
		}
	}
	if got := cleanAppName(`C:\Users\alice\AppData\Local\app.exe`); got != "app.exe" {
		t.Errorf("cleanAppName %q", got)
	}
}

func TestWindowsEventXML(t *testing.T) {
	crash := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Application Error'/><EventID Qualifiers='0'>1000</EventID><TimeCreated SystemTime='2026-12-15T10:00:00.1234567Z'/><EventRecordID>4242</EventRecordID></System><EventData><Data Name='AppName'>OUTLOOK.EXE</Data><Data Name='AppPath'>C:\Program Files\Microsoft Office\OUTLOOK.EXE</Data><Data Name='ModuleName'>mso.dll</Data></EventData></Event>`
	r, rec, ok := winCrash(crash)
	if !ok || r.App != "OUTLOOK.EXE" || r.Hang || rec != 4242 || r.At.Year() != 2026 {
		t.Fatalf("crash %+v %d %v", r, rec, ok)
	}
	hang := `<Event><System><Provider Name='Application Hang'/><EventID>1002</EventID><TimeCreated SystemTime='2026-12-15T10:00:00Z'/><EventRecordID>7</EventRecordID></System><EventData><Data>teams.exe</Data><Data>1.0</Data></EventData></Event>`
	if r, _, ok := winCrash(hang); !ok || r.App != "teams.exe" || !r.Hang {
		t.Fatalf("hang %+v %v", r, ok)
	}
	if _, _, ok := winCrash(`<Event><System><Provider Name='Other'/><EventID>1000</EventID></System></Event>`); ok {
		t.Fatal("other provider accepted")
	}
	boot := `<Event><System><Provider Name='Microsoft-Windows-Diagnostics-Performance'/><EventID>100</EventID><TimeCreated SystemTime='2026-12-15T08:00:00Z'/><EventRecordID>55</EventRecordID></System><EventData><Data Name='BootTime'>61000</Data><Data Name='MainPathBootTime'>32000</Data><Data Name='BootPostBootTime'>29000</Data><Data Name='BootUserProfileProcessingTime'>4000</Data><Data Name='BootExplorerInitTime'>2500</Data></EventData></Event>`
	b, ok := winBoot(boot)
	if !ok || b.BootMs != 32000 || !b.HasLogon || b.LogonMs != 6500 || !b.HasPost || b.PostBootMs != 29000 || b.ID != "rec-55" {
		t.Fatalf("boot %+v %v", b, ok)
	}
}

func TestDarwinLoadavg(t *testing.T) {
	raw := make([]byte, 24)
	binary.LittleEndian.PutUint32(raw[0:], 3072) // 1.5 × 2048
	binary.LittleEndian.PutUint64(raw[16:], 2048)
	if l, ok := darwinLoadavg(raw[:23]); !ok || l != 1.5 {
		t.Fatalf("loadavg %v %v", l, ok)
	}
}

func TestDNSAndICMPHelpers(t *testing.T) {
	q, err := dnsQuery(0x1234, "intranet.quest.example.")
	if err != nil || len(q) != 12+len("intranet.quest.example")+2+4 || q[12] != 8 || string(q[13:21]) != "intranet" {
		t.Fatalf("query %x %v", q, err)
	}
	if _, err := dnsQuery(1, "a..b"); err == nil {
		t.Fatal("empty label accepted")
	}
	resp := append([]byte{0x12, 0x34, 0x81, 0x83}, make([]byte, 8)...)
	if !dnsAnswered(resp, 0x1234) || dnsAnswered(resp, 0x9999) {
		t.Fatal("NXDOMAIN is an answer; the id must match")
	}
	resp[3] = 0x82 // SERVFAIL
	if dnsAnswered(resp, 0x1234) {
		t.Fatal("SERVFAIL is not an answer")
	}
	e := icmpEcho(7, 3)
	if icmpChecksum(e) != 0 {
		t.Fatal("checksum does not verify")
	}
	reply := append([]byte{}, e...)
	reply[0] = 0
	if !isEchoReply(reply, 7, 3) || isEchoReply(reply, 7, 4) || isEchoReply(e, 7, 3) {
		t.Fatal("isEchoReply")
	}
	if (pingStats{Sent: 4, Received: 3, SumMs: 6}).avg() != 2 || (pingStats{Sent: 4, Received: 3}).lossPct() != 25 {
		t.Fatal("ping stats")
	}
}

func TestDNSTimeAgainstLocalServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := append([]byte{}, buf[:n]...)
			resp[2] |= 0x80
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	d, ok := dnsTime(context.Background(), pc.LocalAddr().String(), "intranet.quest.example", time.Second)
	if !ok || d < 0 { // loopback can round to 0 ms on Windows
		t.Fatalf("dnsTime %v %v", d, ok)
	}
	ln, _ := net.ListenPacket("udp", "127.0.0.1:0")
	silent := ln.LocalAddr().String()
	defer ln.Close()
	if _, ok := dnsTime(context.Background(), silent, "x.example", 100*time.Millisecond); ok {
		t.Fatal("no answer counted as ok")
	}
}

func TestCrashTableBounded(t *testing.T) {
	var ct crashTable
	for i := 0; i < 200; i++ {
		ct.add(crashRecord{App: "app" + string(rune('A'+i%100)) + string(rune('a'+i/100))})
	}
	if len(ct.byApp) > maxCrashNames+1 {
		t.Fatalf("%d names kept", len(ct.byApp))
	}
	top := ct.top()
	if len(top) != reportCrashNames+1 || top[len(top)-1]["app"] != "other" {
		t.Fatalf("top %d %v", len(top), top[len(top)-1])
	}
	sum := 0
	for _, a := range top {
		sum += a["crashes"].(int)
	}
	if sum != 200 || ct.crashes != 200 {
		t.Fatalf("counts lost: %d %d", sum, ct.crashes)
	}
}
