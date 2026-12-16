//go:build linux

package collect

import (
	"os"
	"strconv"
	"strings"
)

func platformCollectors() []Collector {
	base := []Collector{
		collector("system_info", linuxSystemInfo),
		collector("hardware", hardwareInfo),
		collector("disk_encryption", linuxDiskEncryption),
		collector("firewall", linuxFirewall),
		collector("system_integrity", linuxIntegrity),
		collector("security_products", linuxSecurityProducts),
		collector("os_patch", linuxPatch),
		collector("screen_lock", linuxScreenLock),
		collector("mdm_enrolment", linuxMDM),
		collector("local_admins", linuxLocalAdmins),
		collector("listening_ports", linuxListeningPorts),
	}
	// EDR telemetry feeding D2 (behaviour) and D4 (communications).
	// Configuration settings graded by the EP-CFG-* rules (batch F3).
	base = append(base, configCollectors()...)
	return append(base, edrCollectors()...)
}

func linuxSystemInfo() ([]Row, error) {
	osRelease := map[string]string{}
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				osRelease[parts[0]] = strings.Trim(parts[1], `"`)
			}
		}
	}
	arch, _ := run("uname", "-m")
	kernel, _ := run("uname", "-r")
	return []Row{{
		"platform":     "linux",
		"product_name": osRelease["NAME"],
		"os_version":   osRelease["VERSION_ID"],
		"distro_id":    osRelease["ID"],
		"arch":         arch,
		"kernel":       kernel,
	}}, nil
}

func linuxDiskEncryption() ([]Row, error) {
	if !have("lsblk") {
		return nil, ErrUnsupported{Reason: "lsblk unavailable"}
	}
	out, _ := run("lsblk", "-o", "NAME,FSTYPE,MOUNTPOINT", "-nr")
	rows := []Row{}
	encrypted := false
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasPrefix(f[1], "crypto_LUKS") {
			encrypted = true
			rows = append(rows, Row{
				"mount": "/", "device": f[0], "type": "LUKS",
				"status": "on", "protected": true,
			})
		}
	}
	if !encrypted {
		rows = append(rows, Row{"mount": "/", "type": "none", "status": "off", "protected": false})
	}
	return rows, nil
}

func linuxFirewall() ([]Row, error) {
	switch {
	case have("ufw"):
		out, _ := run("ufw", "status")
		on := contains(out, "Status: active")
		return []Row{{"provider": "ufw", "state": onOff(on), "enabled": on}}, nil
	case have("firewall-cmd"):
		out, _ := run("firewall-cmd", "--state")
		on := contains(out, "running")
		return []Row{{"provider": "firewalld", "state": onOff(on), "enabled": on}}, nil
	case have("nft"):
		out, _ := run("nft", "list", "ruleset")
		on := strings.TrimSpace(out) != ""
		return []Row{{"provider": "nftables", "state": onOff(on), "enabled": on}}, nil
	default:
		return nil, ErrUnsupported{Reason: "no known firewall front-end"}
	}
}

func linuxIntegrity() ([]Row, error) {
	row := Row{}
	if have("getenforce") {
		out, _ := run("getenforce")
		row["selinux"] = strings.ToLower(strings.TrimSpace(out))
		row["mac_enforcing"] = contains(out, "enforcing")
	} else if have("aa-status") {
		// aa-status --enabled exits 0 when AppArmor is enabled, non-zero otherwise.
		_, err := run("aa-status", "--enabled")
		enabled := err == nil
		row["apparmor"] = onOff(enabled)
		row["mac_enforcing"] = enabled
	} else {
		row["mac_enforcing"] = false
	}
	secure := false
	if have("mokutil") {
		out, _ := run("mokutil", "--sb-state")
		secure = contains(out, "SecureBoot enabled")
	}
	row["secure_boot"] = onOff(secure)
	row["secure_boot_enabled"] = secure
	return []Row{row}, nil
}

func linuxSecurityProducts() ([]Row, error) {
	candidates := map[string]string{
		"Microsoft Defender": "mdatp",
		"CrowdStrike":        "falcon-sensor",
		"SentinelOne":        "sentineld",
		"Wazuh":              "wazuh-agent",
		"osquery":            "osqueryd",
		"auditd":             "auditd",
	}
	rows := []Row{}
	for vendor, unit := range candidates {
		out, _ := run("systemctl", "is-active", unit)
		if strings.TrimSpace(out) == "active" {
			kind := "edr"
			if vendor == "auditd" || vendor == "osquery" {
				kind = "telemetry"
			}
			rows = append(rows, Row{
				"vendor": vendor, "unit": unit, "state": "running",
				"healthy": true, "type": kind,
			})
		}
	}
	return rows, nil
}

func linuxPatch() ([]Row, error) {
	pending := 0
	switch {
	case have("apt-get"):
		out, _ := run("apt-get", "-s", "upgrade")
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "Inst ") {
				pending++
			}
		}
	case have("dnf"):
		out, _ := run("dnf", "-q", "check-update")
		for _, l := range strings.Split(out, "\n") {
			if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "Last metadata") {
				pending++
			}
		}
	default:
		return nil, ErrUnsupported{Reason: "no known package manager"}
	}
	return []Row{{
		"pending_updates": float64(pending),
		"up_to_date":      pending == 0,
	}}, nil
}

func linuxScreenLock() ([]Row, error) {
	if !have("gsettings") {
		return nil, ErrUnsupported{Reason: "no desktop session manager"}
	}
	lock, _ := run("gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled")
	delay, _ := run("gsettings", "get", "org.gnome.desktop.screensaver", "lock-delay")
	d, _ := strconv.ParseFloat(strings.TrimPrefix(strings.TrimSpace(delay), "uint32 "), 64)
	return []Row{{
		"require_password":  contains(lock, "true"),
		"grace_period_secs": d,
	}}, nil
}

func linuxMDM() ([]Row, error) {
	return nil, ErrUnsupported{Reason: "MDM enrolment is not a Linux concept in this fleet"}
}

func linuxLocalAdmins() ([]Row, error) {
	raw, err := os.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) == 4 && (f[0] == "sudo" || f[0] == "wheel" || f[0] == "admin") {
			for _, u := range strings.Split(f[3], ",") {
				if strings.TrimSpace(u) != "" {
					rows = append(rows, Row{"username": u, "source": f[0]})
				}
			}
		}
	}
	return rows, nil
}

func linuxListeningPorts() ([]Row, error) {
	if !have("ss") {
		return nil, ErrUnsupported{Reason: "ss unavailable"}
	}
	out, _ := run("ss", "-ltnp")
	rows := []Row{}
	for i, line := range strings.Split(out, "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		addr := f[3]
		port := addr
		if idx := strings.LastIndex(addr, ":"); idx >= 0 {
			port = addr[idx+1:]
		}
		p, _ := strconv.ParseFloat(port, 64)
		rows = append(rows, Row{"address": addr, "port": p, "protocol": "tcp"})
	}
	return rows, nil
}
