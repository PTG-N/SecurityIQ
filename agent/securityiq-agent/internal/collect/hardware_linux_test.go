//go:build linux

package collect

import "testing"

// The real host: /proc always gives CPU count and memory on Linux.
func TestHardwareInfoLinuxHost(t *testing.T) {
	rows, err := hardwareInfo()
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	r := rows[0]
	if c, _ := r["cpu_cores"].(float64); c < 1 {
		t.Fatalf("cpu_cores %v", r)
	}
	if m, _ := r["memory_mb"].(float64); m < 1 {
		t.Fatalf("memory_mb %v", r)
	}
	t.Logf("hardware: %v", r)
}
