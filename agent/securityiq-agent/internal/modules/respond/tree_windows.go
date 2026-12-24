//go:build windows

package respond

import "github.com/securityiq/agent/internal/sensors/etw"

func init() {
	processStartTime = func(pid int64) int64 {
		if pid <= 0 || pid > 0xFFFFFFFF {
			return 0
		}
		t, err := etw.CreateTime(uint32(pid))
		if err != nil {
			return 0
		}
		return t.UnixNano()
	}
}
