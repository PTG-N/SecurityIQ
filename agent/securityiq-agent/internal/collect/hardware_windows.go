//go:build windows

package collect

import "errors"

// hardwareInfo runs one fixed CIM query (no input): computer system, BIOS
// and the first processor.
func hardwareInfo() ([]Row, error) {
	var res []struct {
		Manufacturer string  `json:"Manufacturer"`
		Model        string  `json:"Model"`
		Memory       float64 `json:"Memory"`
		Logical      float64 `json:"Logical"`
		Serial       string  `json:"Serial"`
		BiosVendor   string  `json:"BiosVendor"`
		BiosVersion  string  `json:"BiosVersion"`
		CPU          string  `json:"CPU"`
	}
	const expr = `$cs = Get-CimInstance Win32_ComputerSystem; $b = Get-CimInstance Win32_BIOS; ` +
		`$p = @(Get-CimInstance Win32_Processor)[0]; ` +
		`[pscustomobject]@{Manufacturer=$cs.Manufacturer; Model=$cs.Model; Memory=[double]$cs.TotalPhysicalMemory; ` +
		`Logical=[double]$cs.NumberOfLogicalProcessors; Serial=$b.SerialNumber; BiosVendor=$b.Manufacturer; ` +
		`BiosVersion=$b.SMBIOSBIOSVersion; CPU=$p.Name}`
	if err := ps(expr, &res); err != nil {
		return nil, err
	}
	if len(res) == 0 {
		return nil, errors.New("no hardware facts returned")
	}
	r := res[0]
	row := hardwareRow(map[string]string{
		"manufacturer": r.Manufacturer, "model": r.Model, "serial": r.Serial,
		"bios_vendor": r.BiosVendor, "bios_version": r.BiosVersion, "cpu_model": r.CPU,
	}, int(r.Logical), int64(r.Memory/(1024*1024)))
	return []Row{row}, nil
}
