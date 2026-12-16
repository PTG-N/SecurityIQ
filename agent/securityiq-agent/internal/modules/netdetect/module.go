package netdetect

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module and policy section name.
const Name = "netdetect"

// Memory bounds: tracked keys per detector and cooldown entries. Beyond
// them the least recently seen key is dropped (a scan spread over more
// keys than this may be missed; the health detail counts evictions).
const (
	maxKeys       = 4096
	maxCooldowns  = 4096
	maxBeaconHist = 64
)

// Rule ids (events.Rule.ID of the detection events).
const (
	RulePortScan        = "netdetect.port_scan"
	RuleBeaconing       = "netdetect.beaconing"
	RuleIndicatorIP     = "netdetect.indicator_ip"
	RuleIndicatorDomain = "netdetect.indicator_domain"
	RuleUnusualPort     = "netdetect.unusual_port"
)

// Basis is stated on every detection so nobody reads it as an IDS alert.
const Basis = "endpoint connection metadata (no packet inspection)"

// distinct tracks distinct values seen for one key within a window.
type distinct struct {
	seen map[string]time.Time
	last time.Time
}

type beacon struct {
	times []time.Time
	last  time.Time
}

// Module is the netdetect capability.
type Module struct {
	mu        sync.Mutex
	rt        module.Runtime
	cfg       *compiled
	started   bool
	now       func() time.Time
	ports     map[string]*distinct // remote ip (outbound) or "in|"+remote ip -> ports
	hosts     map[string]*distinct // "port|proto" -> remote ips (outbound)
	beacons   map[string]*beacon   // "ip:port" or domain -> connection times
	cooldown  map[string]time.Time
	evictions int
	emitted   map[string]int
}

// New returns the module.
func New() *Module {
	return &Module{now: time.Now, ports: map[string]*distinct{}, hosts: map[string]*distinct{}, beacons: map[string]*beacon{},
		cooldown: map[string]time.Time{}, emitted: map[string]int{}}
}

func (m *Module) Name() string     { return Name }
func (m *Module) Supported() error { return nil }

// Observes: telemetry's connections and the resolver's queries.
func (m *Module) Observes() []events.Type {
	return []events.Type{events.NetConnect, events.DNSQuery}
}

func (m *Module) Start(_ context.Context, rt module.Runtime) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rt, m.started = rt, true
	return nil
}

func (m *Module) Stop(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.started = false
	m.reset()
	return nil
}

func (m *Module) reset() {
	m.ports, m.hosts, m.beacons = map[string]*distinct{}, map[string]*distinct{}, map[string]*beacon{}
}

// ApplyPolicy takes the `netdetect` section. A refused section keeps the
// previous one.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	c, err := parseConfig(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = c
	m.reset()
	return nil
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg == nil || !m.cfg.cfg.Enabled {
		return module.Health{State: module.Disabled, Detail: "netdetect off by policy"}
	}
	keys := make([]string, 0, len(m.emitted))
	for k := range m.emitted {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	detail := fmt.Sprintf("tracking %d hosts, %d ports, %d destinations; %d indicator IPs, %d indicator domains",
		len(m.ports), len(m.hosts), len(m.beacons), len(m.cfg.indicatorIPs), len(m.cfg.indicatorDom))
	for _, k := range keys {
		detail += fmt.Sprintf("; %s %d", k, m.emitted[k])
	}
	if m.evictions > 0 {
		detail += fmt.Sprintf("; %d keys evicted at the memory bound", m.evictions)
	}
	return module.Health{State: module.Healthy, Detail: detail}
}

// Observe is called for each validated network_connect and dns_query of
// another module. It never blocks: bounded map work under the lock.
func (m *Module) Observe(e events.Event) {
	if e.Network == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started || m.rt == nil || m.cfg == nil || !m.cfg.cfg.Enabled {
		return
	}
	now := m.now()
	n := *e.Network
	if e.Type == events.DNSQuery {
		if d := m.cfg.indicatorDomain(n.Domain); d != "" {
			m.detect(now, RuleIndicatorDomain, "domain|"+d, events.SevHigh, "Query for a domain on the indicator list",
				"T1071", "command-and-control", n, map[string]interface{}{"indicator": d, "queried": normDomain(n.Domain)})
		}
		return
	}
	inbound := n.Direction == "inbound"
	remoteStr, remotePort, localPort := n.DstIP, n.DstPort, n.SrcPort
	if inbound {
		remoteStr, remotePort, localPort = n.SrcIP, n.SrcPort, n.DstPort
	}
	remote, err := netip.ParseAddr(remoteStr)
	if err != nil {
		return
	}
	remote = remote.Unmap()
	if remote.IsLoopback() || remote.IsUnspecified() || remote.IsMulticast() || inAny(remote, m.cfg.ignore) {
		return
	}
	ip := remote.String()
	if !inbound && n.Domain != "" {
		if d := m.cfg.indicatorDomain(n.Domain); d != "" {
			m.detect(now, RuleIndicatorDomain, "domain|"+d, events.SevHigh, "Connection to a domain on the indicator list",
				"T1071", "command-and-control", n, map[string]interface{}{"indicator": d})
		}
	}
	if inAny(remote, m.cfg.indicatorIPs) {
		m.detect(now, RuleIndicatorIP, "ip|"+ip, events.SevHigh, "Connection with an IP address on the indicator list",
			"T1071", "command-and-control", n, map[string]interface{}{"indicator": ip, "direction": dir(inbound)})
	}
	if !inbound && m.cfg.unusualPorts[remotePort] {
		m.detect(now, RuleUnusualPort, "port|"+ip+"|"+strconv.Itoa(remotePort), events.SevLow,
			"Outbound connection to a port on the unusual-ports list", "T1571", "command-and-control", n,
			map[string]interface{}{"port": remotePort})
	}
	if ps := m.cfg.cfg.PortScan; ps.Enabled {
		if inbound {
			if c := m.track(m.ports, "in|"+ip, strconv.Itoa(localPort), now); c >= ps.DistinctPorts {
				m.detect(now, RulePortScan, "in|"+ip, events.SevMedium, "Inbound connections from one host to many local ports",
					"T1046", "discovery", n, map[string]interface{}{"pattern": "inbound_ports", "remote": ip, "distinct_ports": c,
						"window_seconds": int(m.cfg.window.Seconds())})
			}
		} else if remotePort > 0 {
			if c := m.track(m.ports, ip, strconv.Itoa(remotePort), now); c >= ps.DistinctPorts {
				m.detect(now, RulePortScan, "v|"+ip, events.SevMedium, "Outbound connections to many ports of one host",
					"T1046", "discovery", n, map[string]interface{}{"pattern": "vertical", "remote": ip, "distinct_ports": c,
						"window_seconds": int(m.cfg.window.Seconds())})
			}
			key := strconv.Itoa(remotePort) + "|" + n.Protocol
			if c := m.track(m.hosts, key, ip, now); c >= ps.DistinctHosts {
				m.detect(now, RulePortScan, "h|"+key, events.SevMedium, "Outbound connections to many hosts on one port",
					"T1046", "discovery", n, map[string]interface{}{"pattern": "horizontal", "port": remotePort, "distinct_hosts": c,
						"window_seconds": int(m.cfg.window.Seconds())})
			}
		}
	}
	if b := m.cfg.cfg.Beaconing; b.Enabled && !inbound && remotePort > 0 {
		m.beaconing(now, ip+":"+strconv.Itoa(remotePort), n)
	}
}

func dir(inbound bool) string {
	if inbound {
		return "inbound"
	}
	return "outbound"
}

// track records value for key and returns the distinct values in window.
func (m *Module) track(set map[string]*distinct, key, value string, now time.Time) int {
	d := set[key]
	if d == nil {
		if len(set) >= maxKeys {
			m.evict(set, now)
		}
		d = &distinct{seen: map[string]time.Time{}}
		set[key] = d
	}
	d.last = now
	cut := now.Add(-m.cfg.window)
	for v, t := range d.seen {
		if t.Before(cut) {
			delete(d.seen, v)
		}
	}
	// One more than the larger threshold is all a detection needs.
	if _, ok := d.seen[value]; ok || len(d.seen) <= 1000 {
		d.seen[value] = now
	}
	return len(d.seen)
}

func (m *Module) evict(set map[string]*distinct, now time.Time) {
	cut := now.Add(-m.cfg.window)
	var oldestKey string
	var oldest time.Time
	for k, d := range set {
		if d.last.Before(cut) {
			delete(set, k)
			continue
		}
		if oldestKey == "" || d.last.Before(oldest) {
			oldestKey, oldest = k, d.last
		}
	}
	if len(set) >= maxKeys && oldestKey != "" {
		delete(set, oldestKey)
		m.evictions++
	}
}

// beaconing flags regular connections: the last min_connections intervals
// have a mean inside [min_interval, max_interval] and a mean absolute
// deviation below max_jitter_pct of the mean.
func (m *Module) beaconing(now time.Time, key string, n events.Network) {
	b := m.beacons[key]
	if b == nil {
		if len(m.beacons) >= maxKeys {
			var oldestKey string
			var oldest time.Time
			for k, x := range m.beacons {
				if now.Sub(x.last) > m.cfg.maxInterval*2 {
					delete(m.beacons, k)
					continue
				}
				if oldestKey == "" || x.last.Before(oldest) {
					oldestKey, oldest = k, x.last
				}
			}
			if len(m.beacons) >= maxKeys && oldestKey != "" {
				delete(m.beacons, oldestKey)
				m.evictions++
			}
		}
		b = &beacon{}
		m.beacons[key] = b
	}
	if len(b.times) > 0 && now.Sub(b.times[len(b.times)-1]) > m.cfg.maxInterval*2 {
		b.times = b.times[:0] // the series broke off
	}
	b.times = append(b.times, now)
	if len(b.times) > maxBeaconHist {
		b.times = append(b.times[:0], b.times[len(b.times)-maxBeaconHist:]...)
	}
	b.last = now
	need := m.cfg.cfg.Beaconing.MinConnections
	if len(b.times) < need {
		return
	}
	ts := b.times[len(b.times)-need:]
	var sum float64
	iv := make([]float64, 0, need-1)
	for i := 1; i < len(ts); i++ {
		d := ts[i].Sub(ts[i-1]).Seconds()
		iv = append(iv, d)
		sum += d
	}
	mean := sum / float64(len(iv))
	if mean < m.cfg.minInterval.Seconds() || mean > m.cfg.maxInterval.Seconds() {
		return
	}
	var dev float64
	for _, d := range iv {
		dev += math.Abs(d - mean)
	}
	jitter := dev / float64(len(iv)) / mean * 100
	if jitter > float64(m.cfg.cfg.Beaconing.MaxJitterPct) {
		return
	}
	m.detect(now, RuleBeaconing, "b|"+key, events.SevMedium, "Regular repeated connections to one destination (possible beaconing)",
		"T1071", "command-and-control", n, map[string]interface{}{"destination": key, "connections": len(ts),
			"mean_interval_seconds": math.Round(mean*10) / 10, "jitter_pct": math.Round(jitter*10) / 10})
}

// detect emits one detection unless the same rule and key fired within the
// cooldown.
func (m *Module) detect(now time.Time, rule, key string, sev events.Severity, desc, technique, tactic string,
	n events.Network, raw map[string]interface{}) {
	ck := rule + "|" + key
	if t, ok := m.cooldown[ck]; ok && now.Sub(t) < m.cfg.cooldown {
		return
	}
	if len(m.cooldown) >= maxCooldowns {
		for k, t := range m.cooldown {
			if now.Sub(t) >= m.cfg.cooldown {
				delete(m.cooldown, k)
			}
		}
		if len(m.cooldown) >= maxCooldowns {
			return // bounded: more distinct alerts than this per cooldown are dropped
		}
	}
	m.cooldown[ck] = now
	raw["detector"] = rule[len("netdetect."):]
	raw["basis"] = Basis
	raw["cooldown_seconds"] = int(m.cfg.cooldown.Seconds())
	nw := n
	err := m.rt.Emit(events.Event{
		Type: events.Detection, Severity: sev, OccurredAt: now.UTC(), Network: &nw, ResponseStatus: events.RespDetected,
		Rule: &events.Rule{ID: rule, Description: desc, MitreTechnique: technique, MitreTactic: tactic}, Raw: raw,
	})
	if err == nil {
		m.emitted[rule[len("netdetect."):]]++
	}
}
