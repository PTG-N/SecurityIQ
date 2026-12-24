//go:build linux

package respond

import (
	"os"
	"strconv"
	"strings"
)

func init() {
	processStartTime = linuxStartTime
}

// linuxStartTime is field 22 of /proc/<pid>/stat (clock ticks since boot).
func linuxStartTime(pid int64) int64 {
	b, err := os.ReadFile("/proc/" + strconv.FormatInt(pid, 10) + "/stat")
	if err != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(s[i+1:])
	// f[0] is field 3 (state); field 22 is f[19].
	if len(f) < 20 {
		return 0
	}
	n, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil {
		return 0
	}
	return n
}
