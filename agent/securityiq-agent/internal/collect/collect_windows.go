//go:build windows

package collect

import (
	"encoding/json"
	"strings"
)

func platformCollectors() []Collector {
	base := []Collector{
		collector("system_info", winSystemInfo),
		collector("disk_encryption", winDiskEncryption),
		collector("firewall", winFirewall),
		collector("system_integrity", winIntegrity),
		collector("security_products", winSecurityProducts),
		collector("os_patch", winPatch),
		collector("screen_lock", winScreenLock),
		collector("mdm_enrolment", winMDM),
		collector("local_admins", winLocalAdmins),
		collector("listening_ports", winListeningPorts),
	}
	// EDR telemetry feeding D2 (behaviour) and D4 (communications).
	return append(base, edrCollectors()...)
}

// ps runs a PowerShell expression and unmarshals its JSON output.
// ConvertTo-Json emits an object for a single result and an array for many,
// so both shapes are accepted.
func ps(expr string, out interface{}) error {
	script := expr + " | ConvertTo-Json -Compress -Depth 4"
	text, err := run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil && text == "" {
		return err
	}
	if strings.TrimSpace(text) == "" {
		return nil
	}
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		text = "[" + text + "]"
	}
	return json.Unmarshal([]byte(text), out)
}

func winSystemInfo() ([]Row, error) {
	var res []struct {
		Caption        string `json:"Caption"`
		Version        string `json:"Version"`
		BuildNumber    string `json:"BuildNumber"`
		OSArchitecture string `json:"OSArchitecture"`
	}
	if err := ps("Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture", &res); err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, r := range res {
		rows = append(rows, Row{
			"platform": "windows", "product_name": r.Caption,
			"os_version": r.Version, "build": r.BuildNumber, "arch": r.OSArchitecture,
		})
	}
	return rows, nil
}

func winDiskEncryption() ([]Row, error) {
	var res []struct {
		MountPoint       string `json:"MountPoint"`
		ProtectionStatus int    `json:"ProtectionStatus"`
		VolumeStatus     string `json:"VolumeStatus"`
	}
	if err := ps("Get-BitLockerVolume | Select-Object MountPoint,ProtectionStatus,VolumeStatus", &res); err != nil {
		return nil, ErrUnsupported{Reason: "BitLocker cmdlets unavailable"}
	}
	rows := []Row{}
	for _, r := range res {
		on := r.ProtectionStatus == 1
		rows = append(rows, Row{
			"mount": r.MountPoint, "type": "BitLocker",
			"status": onOff(on), "protected": on, "detail": r.VolumeStatus,
		})
	}
	return rows, nil
}

func winFirewall() ([]Row, error) {
	var res []struct {
		Name    string      `json:"Name"`
		Enabled interface{} `json:"Enabled"`
	}
	if err := ps("Get-NetFirewallProfile | Select-Object Name,Enabled", &res); err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, r := range res {
		on := r.Enabled == true || r.Enabled == float64(1) || r.Enabled == "True"
		rows = append(rows, Row{
			"provider": "WindowsFirewall", "profile": r.Name,
			"state": onOff(on), "enabled": on,
		})
	}
	return rows, nil
}

func winIntegrity() ([]Row, error) {
	sb, _ := run("powershell.exe", "-NoProfile", "-Command", "try { Confirm-SecureBootUEFI } catch { 'False' }")
	on := contains(sb, "true")
	return []Row{{"secure_boot": onOff(on), "secure_boot_enabled": on}}, nil
}

func winSecurityProducts() ([]Row, error) {
	rows := []Row{}
	var av []struct {
		DisplayName  string  `json:"displayName"`
		ProductState float64 `json:"productState"`
	}
	// SecurityCenter2 is the authoritative registry of registered AV products.
	_ = ps(`Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState`, &av)
	for _, p := range av {
		// Bit 12 of productState indicates real-time protection is enabled.
		state := int(p.ProductState)
		enabled := (state & 0x1000) != 0
		rows = append(rows, Row{
			"vendor": p.DisplayName, "type": "av",
			"state": onOff(enabled), "healthy": enabled,
			"product_state": p.ProductState,
		})
	}
	var def []struct {
		RealTimeProtectionEnabled bool    `json:"RealTimeProtectionEnabled"`
		AntivirusSignatureAge     float64 `json:"AntivirusSignatureAge"`
	}
	if err := ps("Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusSignatureAge", &def); err == nil {
		for _, d := range def {
			rows = append(rows, Row{
				"vendor": "Microsoft Defender", "type": "edr",
				"state": onOff(d.RealTimeProtectionEnabled), "healthy": d.RealTimeProtectionEnabled,
				"signature_age_days": d.AntivirusSignatureAge,
			})
		}
	}
	return rows, nil
}

func winPatch() ([]Row, error) {
	var res []struct {
		HotFixID    string      `json:"HotFixID"`
		InstalledOn interface{} `json:"InstalledOn"`
	}
	if err := ps("Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID,InstalledOn", &res); err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, r := range res {
		rows = append(rows, Row{"hotfix_id": r.HotFixID, "installed_on": r.InstalledOn})
	}
	return rows, nil
}

func winScreenLock() ([]Row, error) {
	out, _ := run("powershell.exe", "-NoProfile", "-Command",
		`(Get-ItemProperty 'HKCU:\Control Panel\Desktop' -Name ScreenSaverIsSecure -ErrorAction SilentlyContinue).ScreenSaverIsSecure`)
	return []Row{{"require_password": strings.TrimSpace(out) == "1"}}, nil
}

func winMDM() ([]Row, error) {
	out, _ := run("dsregcmd.exe", "/status")
	return []Row{{
		"enrolled":      contains(out, "AzureAdJoined : YES"),
		"domain_joined": contains(out, "DomainJoined : YES"),
		"vendor":        "Intune",
	}}, nil
}

func winLocalAdmins() ([]Row, error) {
	var res []struct {
		Name string `json:"Name"`
	}
	if err := ps("Get-LocalGroupMember -Group Administrators | Select-Object Name", &res); err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, r := range res {
		rows = append(rows, Row{"username": r.Name, "source": "Administrators"})
	}
	return rows, nil
}

func winListeningPorts() ([]Row, error) {
	var res []struct {
		LocalAddress  string  `json:"LocalAddress"`
		LocalPort     float64 `json:"LocalPort"`
		OwningProcess float64 `json:"OwningProcess"`
	}
	if err := ps("Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess", &res); err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, r := range res {
		rows = append(rows, Row{
			"address": r.LocalAddress, "port": r.LocalPort,
			"pid": r.OwningProcess, "protocol": "tcp",
		})
	}
	return rows, nil
}
