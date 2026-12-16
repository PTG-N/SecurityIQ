package collect

import "testing"

func TestHardwareParsers(t *testing.T) {
	model, n := parseCPUInfo("processor\t: 0\nmodel name\t: Intel(R) Core(TM) i7-1185G7\nprocessor\t: 1\nmodel name\t: Intel(R) Core(TM) i7-1185G7\n")
	if model != "Intel(R) Core(TM) i7-1185G7" || n != 2 {
		t.Fatalf("%q %d", model, n)
	}
	if mb := parseMemTotalMB("MemTotal:       16314600 kB\nMemFree: 1 kB\n"); mb != 15932 {
		t.Fatalf("mem %d", mb)
	}
	if parseMemTotalMB("MemFree: 1 kB\n") != 0 || parseMemTotalMB("MemTotal: x kB") != 0 {
		t.Fatal("bad meminfo parsed")
	}
	r := hardwareRow(map[string]string{"manufacturer": " Dell Inc.\n", "serial": "To Be Filled By O.E.M.", "model": "Default string"}, 8, 0)
	if r["manufacturer"] != "Dell Inc." || r["serial"] != nil || r["model"] != nil || r["cpu_cores"] != float64(8) || r["memory_mb"] != nil {
		t.Fatalf("%v", r)
	}
}
