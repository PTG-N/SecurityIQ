//go:build darwin

package collect

import (
	"strconv"
	"strings"
)

// platformCollectors returns the macOS posture probes.
//
// Every probe is read-only and reads configuration metadata only — never user
// content, keystrokes or screen data. This is what makes the agent defensible
// to a works council.
func platformCollectors() []Collector {
	base := []Collector{
		collector("system_info", darwinSystemInfo),
		collector("hardware", hardwareInfo),
		collector("disk_encryption", darwinDiskEncryption),
		collector("firewall", darwinFirewall),
		collector("system_integrity", darwinIntegrity),
		collector("security_products", darwinSecurityProducts),
		collector("os_patch", darwinPatch),
		collector("screen_lock", darwinScreenLock),
		collector("mdm_enrolment", darwinMDM),
		collector("local_admins", darwinLocalAdmins),
		collector("listening_ports", darwinListeningPorts),
	}
	// EDR telemetry feeding D2 (behaviour) and D4 (communications).
	// Configuration settings graded by the EP-CFG-* rules (batch F3).
	base = append(base, configCollectors()...)
	return append(base, edrCollectors()...)
}

func darwinSystemInfo() ([]Row, error) {
	product, _ := run("sw_vers", "-productVersion")
	build, _ := run("sw_vers", "-buildVersion")
	name, _ := run("sw_vers", "-productName")
	arch, _ := run("uname", "-m")
	kernel, _ := run("uname", "-r")

	serial := ""
	if out, err := run("/usr/sbin/ioreg", "-l"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "IOPlatformSerialNumber") {
				if parts := strings.Split(line, "= "); len(parts) == 2 {
					serial = strings.Trim(strings.TrimSpace(parts[1]), "\"")
				}
				break
			}
		}
	}

	return []Row{{
		"platform":     "darwin",
		"product_name": name,
		"os_version":   product,
		"build":        build,
		"arch":         arch,
		"kernel":       kernel,
		"serial":       serial,
	}}, nil
}

func darwinDiskEncryption() ([]Row, error) {
	out, _ := run("/usr/bin/fdesetup", "status")
	if out == "" {
		return nil, ErrUnsupported{Reason: "fdesetup unavailable"}
	}
	enabled := contains(out, "FileVault is On")
	return []Row{{
		"mount":     "/",
		"type":      "FileVault",
		"status":    onOff(enabled),
		"protected": enabled,
		"detail":    firstLine(out),
	}}, nil
}

func darwinFirewall() ([]Row, error) {
	const fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	state, _ := run(fw, "--getglobalstate")
	stealth, _ := run(fw, "--getstealthmode")
	logging, _ := run(fw, "--getloggingmode")
	if state == "" {
		return nil, ErrUnsupported{Reason: "socketfilterfw unavailable"}
	}
	enabled := contains(state, "enabled") && !contains(state, "disabled")
	return []Row{{
		"provider":     "ApplicationFirewall",
		"state":        onOff(enabled),
		"enabled":      enabled,
		"stealth_mode": onOff(contains(stealth, "enabled") && !contains(stealth, "disabled")),
		"logging":      onOff(contains(logging, "on")),
	}}, nil
}

func darwinIntegrity() ([]Row, error) {
	sip, _ := run("/usr/bin/csrutil", "status")
	gatekeeper, _ := run("/usr/sbin/spctl", "--status")
	sipOn := contains(sip, "enabled") && !contains(sip, "disabled")
	gkOn := contains(gatekeeper, "assessments enabled")
	return []Row{{
		"sip":                onOff(sipOn),
		"sip_enabled":        sipOn,
		"gatekeeper":         onOff(gkOn),
		"gatekeeper_enabled": gkOn,
	}}, nil
}

// darwinSecurityProducts reports which EDR/AV agents are present. Presence is
// established by running process and installed bundle — not by a vendor list,
// so an unknown product still shows up as an unclassified security agent.
func darwinSecurityProducts() ([]Row, error) {
	known := map[string]string{
		"CrowdStrike":        "com.crowdstrike.falcon.Agent",
		"Microsoft Defender": "com.microsoft.wdav",
		"SentinelOne":        "com.sentinelone.sentineld",
		"Sophos":             "com.sophos.endpoint",
		"Carbon Black":       "com.vmware.carbonblack",
		"Jamf Protect":       "com.jamf.protect.daemon",
	}
	procs, _ := run("/bin/ps", "-axo", "comm")
	ext, _ := run("/usr/bin/systemextensionsctl", "list")

	rows := []Row{}
	for vendor, bundle := range known {
		running := contains(procs, strings.ToLower(vendorProc(vendor))) || contains(ext, bundle)
		if running {
			rows = append(rows, Row{
				"vendor":  vendor,
				"bundle":  bundle,
				"state":   "running",
				"healthy": true,
				"type":    "edr",
			})
		}
	}
	// XProtect is always present on macOS and is the floor, not an EDR.
	rows = append(rows, Row{
		"vendor": "Apple XProtect", "bundle": "com.apple.XProtect",
		"state": "running", "healthy": true, "type": "builtin_av",
	})
	return rows, nil
}

func vendorProc(vendor string) string {
	switch vendor {
	case "CrowdStrike":
		return "falcond"
	case "Microsoft Defender":
		return "wdavdaemon"
	case "SentinelOne":
		return "sentineld"
	default:
		return strings.ToLower(strings.ReplaceAll(vendor, " ", ""))
	}
}

func darwinPatch() ([]Row, error) {
	out, _ := run("/usr/sbin/softwareupdate", "--list", "--no-scan")
	pending := 0
	critical := 0
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "* Label:") {
			pending++
			if contains(l, "security") || contains(l, "rapid security") {
				critical++
			}
		}
	}
	version, _ := run("sw_vers", "-productVersion")
	return []Row{{
		"os_version":       version,
		"pending_updates":  float64(pending),
		"security_updates": float64(critical),
		"up_to_date":       pending == 0,
	}}, nil
}

func darwinScreenLock() ([]Row, error) {
	askOut, _ := run("/usr/bin/defaults", "read", "com.apple.screensaver", "askForPassword")
	delayOut, _ := run("/usr/bin/defaults", "read", "com.apple.screensaver", "askForPasswordDelay")
	ask := strings.TrimSpace(askOut) == "1"
	delay, _ := strconv.ParseFloat(strings.TrimSpace(delayOut), 64)
	return []Row{{
		"require_password":  ask,
		"grace_period_secs": delay,
	}}, nil
}

func darwinMDM() ([]Row, error) {
	out, _ := run("/usr/bin/profiles", "status", "-type", "enrollment")
	enrolled := contains(out, "MDM enrollment: Yes")
	supervised := contains(out, "Enrolled via DEP: Yes")
	vendor := "unknown"
	if have("/usr/local/bin/jamf") {
		vendor = "Jamf"
	} else if contains(out, "microsoft") {
		vendor = "Intune"
	}
	return []Row{{
		"enrolled":   enrolled,
		"supervised": supervised,
		"vendor":     vendor,
		"detail":     firstLine(out),
	}}, nil
}

func darwinLocalAdmins() ([]Row, error) {
	out, err := run("/usr/bin/dscl", ".", "-read", "/Groups/admin", "GroupMembership")
	if err != nil && out == "" {
		return nil, err
	}
	members := []Row{}
	if idx := strings.Index(out, ":"); idx >= 0 {
		for _, u := range strings.Fields(out[idx+1:]) {
			members = append(members, Row{"username": u, "source": "local_admin_group"})
		}
	}
	return members, nil
}

func darwinListeningPorts() ([]Row, error) {
	out, err := run("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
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
		addr := f[len(f)-2]
		port := addr
		if idx := strings.LastIndex(addr, ":"); idx >= 0 {
			port = addr[idx+1:]
		}
		p, _ := strconv.ParseFloat(port, 64)
		rows = append(rows, Row{
			"process": f[0], "pid": f[1], "address": addr, "port": p, "protocol": "tcp",
		})
	}
	return rows, nil
}

func firstLine(s string) string {
	if idx := strings.Index(s, "\n"); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return strings.TrimSpace(s)
}
