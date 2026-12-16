package collect

import (
	"strconv"
	"strings"
)

// The `hardware` table (decision 15, IT asset inventory): one row with the
// keys below, each present only when it could be read. Read-only on every
// OS; nothing is guessed when a value is missing.
//
//	manufacturer, model, serial, bios_vendor, bios_version,
//	cpu_model, cpu_cores (logical processors), memory_mb
//
// Placeholder values that firmware vendors ship ("To Be Filled By O.E.M.",
// "System Serial Number", "Default string", "None", "0") are dropped.

var placeholderHW = map[string]bool{
	"to be filled by o.e.m.": true, "to be filled by oem": true, "system serial number": true,
	"system product name": true, "system manufacturer": true, "default string": true,
	"not specified": true, "not applicable": true, "none": true, "0": true, "n/a": true,
	"invalid": true, "o.e.m.": true, "chassis serial number": true,
}

// cleanHW trims a firmware string and drops vendor placeholders.
func cleanHW(s string) string {
	s = strings.TrimSpace(strings.Trim(s, "\x00"))
	if placeholderHW[strings.ToLower(s)] {
		return ""
	}
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}

// hardwareRow builds the row from the values that were read.
func hardwareRow(str map[string]string, cores int, memMB int64) Row {
	r := Row{}
	for k, v := range str {
		if c := cleanHW(v); c != "" {
			r[k] = c
		}
	}
	if cores > 0 {
		r["cpu_cores"] = float64(cores)
	}
	if memMB > 0 {
		r["memory_mb"] = float64(memMB)
	}
	return r
}

// parseCPUInfo returns the first "model name" and the processor count of a
// /proc/cpuinfo text.
func parseCPUInfo(text string) (string, int) {
	model, n := "", 0
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "processor":
			n++
		case "model name", "Model", "Hardware":
			if model == "" {
				model = strings.TrimSpace(v)
			}
		}
	}
	return model, n
}

// parseMemTotalMB reads MemTotal (kB) from a /proc/meminfo text.
func parseMemTotalMB(text string) int64 {
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		f := strings.Fields(strings.TrimPrefix(line, "MemTotal:"))
		if len(f) == 0 {
			return 0
		}
		kb, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || kb <= 0 {
			return 0
		}
		return kb / 1024
	}
	return 0
}
