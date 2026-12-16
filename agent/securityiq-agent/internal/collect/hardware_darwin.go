//go:build darwin

package collect

import (
	"errors"
	"strconv"
)

// hardwareInfo reads fixed sysctl names (the serial is in system_info).
func hardwareInfo() ([]Row, error) {
	get := func(name string) string {
		out, err := run("sysctl", "-n", name)
		if err != nil {
			return ""
		}
		return out
	}
	cores, _ := strconv.Atoi(get("hw.ncpu"))
	mem, _ := strconv.ParseInt(get("hw.memsize"), 10, 64)
	row := hardwareRow(map[string]string{
		"manufacturer": "Apple", "model": get("hw.model"), "cpu_model": get("machdep.cpu.brand_string"),
	}, cores, mem/(1024*1024))
	if len(row) <= 1 {
		return nil, errors.New("no hardware facts readable")
	}
	return []Row{row}, nil
}
