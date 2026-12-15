package experience

// Parsers for Linux /proc and /sys text. Platform-neutral so they are unit
// tested on every OS; collector_linux.go reads the files.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
)

// parseProcStatCPU returns cumulative busy and total jiffies from the
// aggregate "cpu" line of /proc/stat. Guest time is already in user.
func parseProcStatCPU(data []byte) (busy, total uint64, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var v [8]uint64
		for i := 1; i < len(f) && i <= 8; i++ {
			n, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil {
				return 0, 0, false
			}
			v[i-1] = n
		}
		for _, n := range v {
			total += n
		}
		idle := v[3] + v[4] // idle + iowait
		return total - idle, total, total > 0
	}
	return 0, 0, false
}

// parseMeminfo returns used % (MemTotal − MemAvailable) and MemTotal in MB.
func parseMeminfo(data []byte) (usedPct float64, totalMB uint64, ok bool) {
	var total, avail uint64
	var haveT, haveA bool
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total, haveT = n, true
		case "MemAvailable:":
			avail, haveA = n, true
		}
	}
	if !haveT || !haveA || total == 0 || avail > total {
		return 0, 0, false
	}
	return 100 * float64(total-avail) / float64(total), total / 1024, true
}

// parseDiskstatsWeighted sums "weighted milliseconds doing I/O" (field 11
// after the name) over the named whole disks.
func parseDiskstatsWeighted(data []byte, disks map[string]bool) (uint64, bool) {
	var sum uint64
	found := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 14 || !disks[f[2]] {
			continue
		}
		n, err := strconv.ParseUint(f[13], 10, 64)
		if err != nil {
			continue
		}
		sum += n
		found = true
	}
	return sum, found
}

// wholeDiskName reports whether a /sys/block entry is a real disk.
func wholeDiskName(name string) bool {
	for _, p := range []string{"loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return name != ""
}

// parseRoute returns the interface and gateway of the IPv4 default route
// from /proc/net/route (lowest metric wins).
func parseRoute(data []byte) (iface string, gw net.IP) {
	best := -1
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&0x1 == 0 || flags&0x2 == 0 { // RTF_UP, RTF_GATEWAY
			continue
		}
		g, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || g == 0 {
			continue
		}
		metric, _ := strconv.Atoi(f[6])
		if best >= 0 && metric >= best {
			continue
		}
		best = metric
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, uint32(g))
		iface, gw = f[0], ip
	}
	return iface, gw
}

// parseWireless returns link quality (% of 70) and signal level (dBm) of
// iface from /proc/net/wireless.
func parseWireless(data []byte, iface string) (pct, dbm float64, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		name, rest, found := strings.Cut(line, ":")
		if !found || strings.TrimSpace(name) != iface {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 3 {
			return 0, 0, false
		}
		q, err1 := strconv.ParseFloat(strings.TrimSuffix(f[1], "."), 64)
		l, err2 := strconv.ParseFloat(strings.TrimSuffix(f[2], "."), 64)
		if err1 != nil || err2 != nil {
			return 0, 0, false
		}
		pct = q / 70 * 100
		if pct > 100 {
			pct = 100
		}
		return pct, l, true
	}
	return 0, 0, false
}

// parseResolvConf returns the nameservers as host:53.
func parseResolvConf(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			if ip := net.ParseIP(strings.Split(f[1], "%")[0]); ip != nil {
				out = append(out, net.JoinHostPort(ip.String(), "53"))
			}
		}
	}
	return out
}

// parseOSRelease returns "ID VERSION_ID" (e.g. "ubuntu 24.04").
func parseOSRelease(data []byte) string {
	var id, ver string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			ver = v
		}
	}
	return strings.TrimSpace(id + " " + ver)
}

// parsePidStat returns comm and starttime (clock ticks since boot) from
// /proc/<pid>/stat. comm is in parentheses and may contain spaces.
func parsePidStat(data []byte) (comm string, start uint64, ok bool) {
	s := string(data)
	l, r := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if l < 0 || r < l {
		return "", 0, false
	}
	comm = s[l+1 : r]
	f := strings.Fields(s[r+1:])
	// starttime is field 22 overall; after "pid (comm)" it is index 19.
	if len(f) < 20 {
		return "", 0, false
	}
	n, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return "", 0, false
	}
	return comm, n, true
}

// loginServiceRank orders the processes whose start marks "ready for
// logon": display managers first, then text consoles. 0 = not one.
func loginServiceRank(comm string) int {
	switch comm {
	case "gdm", "gdm3", "sddm", "lightdm", "lxdm", "xdm", "greetd":
		return 2
	case "agetty", "getty", "mingetty":
		return 1
	}
	return 0
}

// coredumpApp extracts the program name from a systemd-coredump file name
// core.<comm>.<uid>.<boot id>.<pid>.<usec>[.zst|.xz|.lz4]. The uid, boot id
// and pid are dropped here and never reported.
func coredumpApp(name string) (string, bool) {
	if !strings.HasPrefix(name, "core.") {
		return "", false
	}
	n := strings.TrimPrefix(name, "core.")
	for _, ext := range []string{".zst", ".xz", ".lz4"} {
		n = strings.TrimSuffix(n, ext)
	}
	parts := strings.Split(n, ".")
	if len(parts) < 5 {
		return "", false
	}
	comm := strings.Join(parts[:len(parts)-4], ".")
	if comm == "" {
		return "", false
	}
	return unescapeSystemd(comm), true
}

// unescapeSystemd turns \x2d style escapes back into characters.
func unescapeSystemd(s string) string {
	if !strings.Contains(s, `\x`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// apportApp extracts the program name from an apport report name
// _usr_bin_gedit.1000.crash (path with '/' as '_', then the uid). Program
// names that contain '_' are cut at the last '_' (an approximation).
func apportApp(name string) (string, bool) {
	if !strings.HasSuffix(name, ".crash") {
		return "", false
	}
	n := strings.TrimSuffix(name, ".crash")
	if i := strings.LastIndexByte(n, '.'); i > 0 {
		if _, err := strconv.Atoi(n[i+1:]); err == nil {
			n = n[:i]
		}
	}
	if i := strings.LastIndexByte(n, '_'); i >= 0 {
		n = n[i+1:]
	}
	if n == "" {
		return "", false
	}
	return n, true
}
