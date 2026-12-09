package collect

import (
	"errors"
	"strings"
)

// bitlockerReport is what the Windows disk-encryption probe returns.
type bitlockerReport struct {
	Admin     bool `json:"admin"`
	Available bool `json:"available"`
	Volumes   []struct {
		DriveLetter      string `json:"DriveLetter"`
		ProtectionStatus int    `json:"ProtectionStatus"`
	} `json:"volumes"`
}

// errNeedsAdmin is a read failure, not "unsupported": an agent that cannot
// read BitLocker has not proven the disk is unencrypted, so the rule must
// report error rather than not_applicable or fail.
var errNeedsAdmin = errors.New("reading BitLocker status needs administrator rights (the agent service runs as SYSTEM)")

// bitlockerRows turns the probe result into disk_encryption rows.
//
//   - BitLocker not installed (common on Windows Server): the system drive is
//     reported unprotected, so the encryption rule fails with a clear reason.
//     A third-party encryption product would need its own collector.
//   - Installed but not elevated: error, never a verdict.
func bitlockerRows(r bitlockerReport) ([]Row, error) {
	if !r.Available {
		return []Row{{"mount": "C:", "type": "none", "status": "off", "protected": false,
			"detail": "BitLocker is not installed on this system"}}, nil
	}
	if !r.Admin {
		return nil, errNeedsAdmin
	}
	rows := []Row{}
	for _, v := range r.Volumes {
		on := v.ProtectionStatus == 1
		rows = append(rows, Row{"mount": strings.ToUpper(v.DriveLetter), "type": "BitLocker",
			"status": onOff(on), "protected": on})
	}
	return rows, nil
}
