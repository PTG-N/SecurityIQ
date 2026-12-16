package experience

import (
	"math"
	"sort"
	"time"
)

// window aggregates one report interval on the device. Only its raw()
// leaves the device (EXPERIENCE.md section 1.2).
type window struct {
	start, end  time.Time
	samples     int
	budgetSkips int

	cpuSum, cpuMax float64
	cpuN           int
	cpuSource      string

	memSum, memMax float64
	memN           int
	memTotal       uint64

	diskUsed float64
	diskFree uint64
	hasDisk  bool

	qSum, qMax float64
	qN         int

	battery    batteryInfo
	hasBattery bool

	netKind, subnet string
	hasNet          bool
	gwSum           float64
	gwN             int
	lossSum         float64
	lossN           int
	dnsSum          float64
	dnsN, dnsFail   int
	sigSum          float64
	sigN            int
	rssiSum         float64
	rssiN           int
	link            float64
	hasLink         bool

	crashes crashTable
	boot    *bootInfo

	unavailable map[string]bool
}

func newWindow(now time.Time) *window {
	return &window{start: now, unavailable: map[string]bool{}}
}

func (w *window) missing(names ...string) {
	for _, n := range names {
		w.unavailable[n] = true
	}
}

func (w *window) addCPU(pct float64, source string) {
	w.cpuSum += pct
	w.cpuN++
	if pct > w.cpuMax {
		w.cpuMax = pct
	}
	w.cpuSource = source
}

func (w *window) addMem(pct float64, totalMB uint64) {
	w.memSum += pct
	w.memN++
	if pct > w.memMax {
		w.memMax = pct
	}
	w.memTotal = totalMB
}

func (w *window) addQueue(q float64) {
	w.qSum += q
	w.qN++
	if q > w.qMax {
		w.qMax = q
	}
}

func (w *window) addNet(n netInfo) {
	w.hasNet = true
	w.netKind = n.Kind
	w.subnet = gatewaySubnet(n.Gateway)
	if n.HasSignal {
		w.sigSum += n.WifiSignal
		w.sigN++
	}
	if n.HasRSSI {
		w.rssiSum += n.WifiRSSI
		w.rssiN++
	}
	if n.HasLink {
		w.link, w.hasLink = n.LinkMbps, true
	}
	w.missing(n.Unavailable...)
}

func avg(sum float64, n int) float64 { return round1(sum / float64(n)) }

func round2(f float64) float64 { return math.Round(f*100) / 100 }

// raw is the experience_sample raw_event. Absent keys mean "not measured";
// unavailable names them.
func (w *window) raw(platform, osBuild string) map[string]interface{} {
	m := map[string]interface{}{
		"window_start": w.start.UTC().Format(time.RFC3339),
		"window_end":   w.end.UTC().Format(time.RFC3339),
		"samples":      w.samples,
		"platform":     platform,
	}
	if osBuild != "" {
		m["os_build"] = osBuild
	}
	if w.budgetSkips > 0 {
		m["skipped_budget"] = w.budgetSkips
	}
	if w.cpuN > 0 {
		m["cpu_avg_pct"], m["cpu_max_pct"], m["cpu_source"] = avg(w.cpuSum, w.cpuN), round1(w.cpuMax), w.cpuSource
	} else {
		w.missing("cpu_avg_pct")
	}
	if w.memN > 0 {
		m["mem_avg_pct"], m["mem_max_pct"], m["mem_total_mb"] = avg(w.memSum, w.memN), round1(w.memMax), w.memTotal
	} else {
		w.missing("mem_avg_pct")
	}
	if w.hasDisk {
		m["disk_used_pct"], m["disk_free_mb"] = round1(w.diskUsed), w.diskFree
	} else {
		w.missing("disk_used_pct")
	}
	if w.qN > 0 {
		m["disk_queue_avg"], m["disk_queue_max"] = round2(w.qSum/float64(w.qN)), round2(w.qMax)
	} else {
		w.missing("disk_queue_avg")
	}
	if w.hasBattery {
		m["battery_present"] = true
		b := w.battery
		if b.HasCharge {
			m["battery_charge_pct"] = round1(b.ChargePct)
		}
		if b.HasHealth {
			m["battery_health_pct"] = round1(b.HealthPct)
		} else {
			w.missing("battery_health_pct")
		}
		if b.HasCycles {
			m["battery_cycle_count"] = b.CycleCount
		}
		if b.HasACState {
			m["on_ac"] = b.OnAC
		}
	}
	if b := w.boot; b != nil {
		m["boot_ms"], m["boot_at"] = round1(b.BootMs), b.At.UTC().Format(time.RFC3339)
		if b.HasLogon {
			m["logon_ms"] = round1(b.LogonMs)
		}
		if b.HasPost {
			m["post_boot_ms"] = round1(b.PostBootMs)
		}
	}
	m["crashes"], m["hangs"] = w.crashes.crashes, w.crashes.hangs
	if apps := w.crashes.top(); len(apps) > 0 {
		m["crash_apps"] = apps
	}
	if w.hasNet {
		m["network_kind"] = w.netKind
		if w.subnet != "" {
			m["gateway_subnet"] = w.subnet
		}
		if w.gwN > 0 {
			m["gateway_rtt_ms"] = avg(w.gwSum, w.gwN)
		}
		if w.lossN > 0 {
			m["gateway_loss_pct"] = avg(w.lossSum, w.lossN)
		}
		if w.dnsN+w.dnsFail > 0 {
			m["dns_ok"] = w.dnsN > 0
			if w.dnsN > 0 {
				m["dns_ms"] = avg(w.dnsSum, w.dnsN)
			}
		}
		if w.sigN > 0 {
			m["wifi_signal_pct"] = avg(w.sigSum, w.sigN)
		}
		if w.rssiN > 0 {
			m["wifi_rssi_dbm"] = avg(w.rssiSum, w.rssiN)
		}
		if w.hasLink {
			m["link_mbps"] = round1(w.link)
		}
	}
	if len(w.unavailable) > 0 {
		names := make([]string, 0, len(w.unavailable))
		for n := range w.unavailable {
			names = append(names, n)
		}
		sort.Strings(names)
		m["unavailable"] = names
	}
	return m
}
