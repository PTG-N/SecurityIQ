//go:build !linux && !windows && !darwin

package experience

import (
	"context"
	"time"
)

// otherCollector measures nothing; Supported refuses such platforms.
type otherCollector struct{}

func newCollector() collector { return otherCollector{} }

func (otherCollector) CPUPercent() (float64, string, bool)                { return 0, "", false }
func (otherCollector) Memory() (float64, uint64, bool)                    { return 0, 0, false }
func (otherCollector) Disk() (float64, uint64, bool)                      { return 0, 0, false }
func (otherCollector) DiskQueue() (float64, bool)                         { return 0, false }
func (otherCollector) Battery() (batteryInfo, bool)                       { return batteryInfo{}, false }
func (otherCollector) Boot() (bootInfo, bool)                             { return bootInfo{}, false }
func (otherCollector) Crashes(time.Time, time.Time) ([]crashRecord, bool) { return nil, false }
func (otherCollector) Network() netInfo                                   { return netInfo{Kind: "unknown"} }
func (otherCollector) Ping(context.Context, netInfo, int, time.Duration) (pingStats, bool) {
	return pingStats{}, false
}
func (otherCollector) OSBuild() string { return "" }
