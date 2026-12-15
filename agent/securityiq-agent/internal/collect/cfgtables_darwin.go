//go:build darwin

package collect

import "strings"

// Configuration fact tables (batch F3): automatic updates. Firewall and
// Gatekeeper are already in the firewall and system_integrity tables.
func configCollectors() []Collector {
	return []Collector{collector("auto_updates", darwinAutoUpdates)}
}

// DarwinAutoUpdateKeys are the SoftwareUpdate preferences mac.auto_updates sets.
var DarwinAutoUpdateKeys = []string{"AutomaticCheckEnabled", "AutomaticDownload", "CriticalUpdateInstall"}

func darwinAutoUpdates() ([]Row, error) {
	row := Row{"provider": "softwareupdate"}
	all := true
	for _, k := range DarwinAutoUpdateKeys {
		out, _ := run("/usr/bin/defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", k)
		on := strings.TrimSpace(out) == "1"
		row[strings.ToLower(k)] = on
		all = all && on
	}
	row["enabled"] = all
	return []Row{row}, nil
}
