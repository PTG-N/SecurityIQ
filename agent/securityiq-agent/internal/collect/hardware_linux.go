//go:build linux

package collect

import (
	"errors"
	"os"
)

// hardwareInfo reads DMI strings from /sys/class/dmi/id (product_serial is
// readable by root only) and CPU and memory from /proc. No program runs.
func hardwareInfo() ([]Row, error) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			return ""
		}
		return string(b)
	}
	dmi := func(name string) string { return read("/sys/class/dmi/id/" + name) }
	model, cores := parseCPUInfo(read("/proc/cpuinfo"))
	row := hardwareRow(map[string]string{
		"manufacturer": dmi("sys_vendor"), "model": dmi("product_name"), "serial": dmi("product_serial"),
		"bios_vendor": dmi("bios_vendor"), "bios_version": dmi("bios_version"), "cpu_model": model,
	}, cores, parseMemTotalMB(read("/proc/meminfo")))
	if len(row) == 0 {
		return nil, errors.New("no hardware facts readable")
	}
	return []Row{row}, nil
}
