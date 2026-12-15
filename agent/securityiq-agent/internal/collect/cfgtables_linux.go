//go:build linux

package collect

import "github.com/securityiq/agent/internal/cfgfacts"

// Configuration fact tables (batch F3, docs/agent/CONFIG-ENFORCEMENT.md):
// read-only, through internal/cfgfacts, the readers the config module also
// uses. Graded by the EP-CFG-L-* posture rules.
func configCollectors() []Collector {
	root := cfgfacts.Root("/")
	return []Collector{
		collector("ssh_config", func() ([]Row, error) { return sshConfigRows(root) }),
		collector("sysctl_hardening", func() ([]Row, error) { return sysctlRows(root) }),
		collector("auto_updates", func() ([]Row, error) { return autoUpdateRows(root) }),
		collector("auditd", func() ([]Row, error) { return auditdRows(root) }),
	}
}

func sshConfigRows(root cfgfacts.Root) ([]Row, error) {
	c, err := root.ReadSSHConfig()
	if err != nil {
		return nil, err
	}
	if !c.Present {
		return nil, ErrUnsupported{Reason: "no /etc/ssh/sshd_config (OpenSSH server not installed)"}
	}
	return []Row{{
		"permit_root_login":       c.PermitRootLogin,
		"password_authentication": c.PasswordAuthentication,
		"includes_dropins":        c.IncludesDropIns,
	}}, nil
}

func sysctlRows(root cfgfacts.Root) ([]Row, error) {
	rows := []Row{}
	for _, name := range cfgfacts.SysctlNames() {
		s := cfgfacts.SysctlHardening[name]
		v, ok, err := root.ReadSysctl(s.Key)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue // key absent on this kernel: the rule's when_empty decides
		}
		rows = append(rows, Row{"name": name, "key": s.Key, "value": v, "hardened": v == s.Value})
	}
	return rows, nil
}

func autoUpdateRows(root cfgfacts.Root) ([]Row, error) {
	au, err := root.ReadAutoUpdates()
	if err != nil {
		return nil, err
	}
	if au.Provider == "" {
		return nil, ErrUnsupported{Reason: "neither unattended-upgrades nor dnf-automatic is installed"}
	}
	return []Row{{"provider": au.Provider, "enabled": au.Enabled}}, nil
}

func auditdRows(root cfgfacts.Root) ([]Row, error) {
	a := root.ReadAuditd()
	if !a.Installed {
		return nil, ErrUnsupported{Reason: "auditd is not installed"}
	}
	return []Row{{"enabled": a.Enabled, "active": a.Active}}, nil
}
