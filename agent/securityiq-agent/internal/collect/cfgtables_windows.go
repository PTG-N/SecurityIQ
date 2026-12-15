//go:build windows

package collect

import "github.com/securityiq/agent/internal/cfgfacts"

// Configuration fact tables (batch F3, docs/agent/CONFIG-ENFORCEMENT.md):
// registry, NetUserModalsGet and AuditQuerySystemPolicy reads through
// internal/cfgfacts (no PowerShell). Graded by the EP-CFG-W-* rules.
func configCollectors() []Collector {
	return []Collector{
		collector("windows_hardening", windowsHardeningRows),
		collector("defender_settings", defenderRows),
		collector("account_policy", accountPolicyRows),
		collector("audit_policy", auditPolicyRows),
	}
}

func windowsHardeningRows() ([]Row, error) {
	smb1, err := cfgfacts.ReadDWORD(cfgfacts.RegSMB1, "SMB1")
	if err != nil {
		return nil, err
	}
	ppl, err := cfgfacts.ReadDWORD(cfgfacts.RegLSA, "RunAsPPL")
	if err != nil {
		return nil, err
	}
	idle, err := cfgfacts.ReadDWORD(cfgfacts.RegSystemPol, "InactivityTimeoutSecs")
	if err != nil {
		return nil, err
	}
	nla, err := cfgfacts.ReadDWORD(cfgfacts.RegRDP, "UserAuthentication")
	if err != nil {
		return nil, err
	}
	guest, err := cfgfacts.ReadGuest()
	if err != nil {
		return nil, err
	}
	return []Row{{
		"smb1_server_disabled":    smb1.Exists && smb1.Value == 0,
		"lsa_protection":          ppl.Exists && (ppl.Value == 1 || ppl.Value == 2),
		"inactivity_timeout_secs": float64(idle.Value),
		"rdp_nla_required":        nla.Exists && nla.Value == 1,
		"guest_disabled":          guest.Disabled,
	}}, nil
}

func defenderRows() ([]Row, error) {
	present, err := cfgfacts.DefenderPresent()
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, ErrUnsupported{Reason: "Microsoft Defender is not installed or another antivirus is active"}
	}
	off, err := cfgfacts.ReadDWORD(cfgfacts.RegDefRTP, "DisableRealtimeMonitoring")
	if err != nil {
		return nil, err
	}
	return []Row{{"realtime_policy_disabled": off.Exists && off.Value == 1}}, nil
}

func accountPolicyRows() ([]Row, error) {
	pw, err := cfgfacts.ReadPasswordPolicy()
	if err != nil {
		return nil, err
	}
	lo, err := cfgfacts.ReadLockoutPolicy()
	if err != nil {
		return nil, err
	}
	maxAge := float64(0)
	if pw.MaxAgeSecs != cfgfacts.TimeqForever {
		maxAge = float64(pw.MaxAgeSecs / 86400)
	}
	return []Row{{
		"min_password_length":      float64(pw.MinLength),
		"password_history":         float64(pw.History),
		"max_password_age_days":    maxAge,
		"lockout_threshold":        float64(lo.Threshold),
		"lockout_duration_minutes": float64(lo.DurationSecs / 60),
		"lockout_window_minutes":   float64(lo.WindowSecs / 60),
	}}, nil
}

func auditPolicyRows() ([]Row, error) {
	vals, err := cfgfacts.ReadAuditBaseline()
	if err != nil {
		return nil, err
	}
	rows := []Row{}
	for i, s := range cfgfacts.AuditBaseline {
		rows = append(rows, Row{"subcategory": s.Name,
			"success": vals[i]&cfgfacts.AuditSuccess != 0, "failure": vals[i]&cfgfacts.AuditFailure != 0})
	}
	return rows, nil
}
