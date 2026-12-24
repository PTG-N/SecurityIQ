package ransomguard

import (
	"path/filepath"
	"strings"
)

// Shadow-copy and backup-catalogue deletion (MITRE T1490), matched on the
// image name and the words of the command line. A fixed table of word
// sequences, not an expression language: every word of a pattern must
// appear in the command line, in order, case-insensitively.
type shadowPattern struct {
	id     string
	images []string // image base names without extension
	words  []string
}

var shadowPatterns = []shadowPattern{
	{"vssadmin_delete_shadows", []string{"vssadmin"}, []string{"delete", "shadows"}},
	{"vssadmin_resize_shadowstorage", []string{"vssadmin"}, []string{"resize", "shadowstorage"}},
	{"wmic_shadowcopy_delete", []string{"wmic"}, []string{"shadowcopy", "delete"}},
	{"powershell_win32_shadowcopy_delete", []string{"powershell", "pwsh"}, []string{"win32_shadowcopy", "delete"}},
	{"powershell_win32_shadowcopy_remove", []string{"powershell", "pwsh"}, []string{"win32_shadowcopy", "remove-"}},
	{"diskshadow_delete_shadows", []string{"diskshadow"}, []string{"delete", "shadows"}},
	{"wbadmin_delete_catalog", []string{"wbadmin"}, []string{"delete", "catalog"}},
	{"wbadmin_delete_systemstatebackup", []string{"wbadmin"}, []string{"delete", "systemstatebackup"}},
	{"wbadmin_delete_backup", []string{"wbadmin"}, []string{"delete", "backup"}},
	{"bcdedit_recovery_disabled", []string{"bcdedit"}, []string{"recoveryenabled", "no"}},
	{"bcdedit_ignore_all_failures", []string{"bcdedit"}, []string{"bootstatuspolicy", "ignoreallfailures"}},
}

func imageBase(p string) string {
	b := strings.ToLower(filepath.Base(strings.ReplaceAll(p, `\`, "/")))
	return strings.TrimSuffix(b, ".exe")
}

// matchShadow returns the pattern id a process start matches, or "".
func matchShadow(name, path, cmdline string) string {
	img := imageBase(name)
	if img == "" {
		img = imageBase(path)
	}
	cl := strings.ToLower(cmdline)
	for _, p := range shadowPatterns {
		ok := false
		for _, i := range p.images {
			if img == i {
				ok = true
			}
		}
		if !ok {
			continue
		}
		at, all := 0, true
		for _, w := range p.words {
			j := strings.Index(cl[at:], w)
			if j < 0 {
				all = false
				break
			}
			at += j + len(w)
		}
		if all {
			return p.id
		}
	}
	return ""
}
