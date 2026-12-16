// Package netdetect is the endpoint's own lightweight network-threat
// detection (decision 15, docs/agent/scope/netdata.md): typed detectors over
// the connection metadata other modules already report (telemetry's
// network_connect, webfilter's dns_query). It reads no packets, decodes no
// protocol, loads no rule language and never changes the device; it only
// emits `detection` events. It is not a network IDS appliance.
package netdetect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Bounds.
const (
	maxIndicatorIPs     = 10000
	maxIndicatorDomains = 10000
	maxIgnore           = 256
	maxUnusualPorts     = 64
)

// DefaultUnusualPorts is used when unusual_ports is enabled with no ports.
var DefaultUnusualPorts = []int{23, 1337, 2323, 4444, 5555, 6667, 6697, 9001, 9050, 31337}

// PortScanConfig: one remote host on many ports, or many hosts on one port.
type PortScanConfig struct {
	Enabled       bool   `json:"enabled"`
	Window        string `json:"window"`
	DistinctPorts int    `json:"distinct_ports"`
	DistinctHosts int    `json:"distinct_hosts"`
}

// BeaconingConfig: regular repeated connections to one destination.
type BeaconingConfig struct {
	Enabled        bool   `json:"enabled"`
	MinConnections int    `json:"min_connections"`
	MaxJitterPct   int    `json:"max_jitter_pct"`
	MinInterval    string `json:"min_interval"`
	MaxInterval    string `json:"max_interval"`
}

// IndicatorConfig: destinations known to be bad (from the console).
type IndicatorConfig struct {
	IPs     []string `json:"ips"`
	Domains []string `json:"domains"`
}

// UnusualPortsConfig: outbound connections to listed ports.
type UnusualPortsConfig struct {
	Enabled bool  `json:"enabled"`
	Ports   []int `json:"ports"`
}

// Config is the `netdetect` policy section. Unknown keys refuse it.
type Config struct {
	Enabled            bool               `json:"enabled"`
	PortScan           PortScanConfig     `json:"port_scan"`
	Beaconing          BeaconingConfig    `json:"beaconing"`
	Indicators         IndicatorConfig    `json:"indicators"`
	UnusualPorts       UnusualPortsConfig `json:"unusual_ports"`
	IgnoreDestinations []string           `json:"ignore_destinations"`
	Cooldown           string             `json:"cooldown"`
}

func defaults() Config {
	return Config{
		PortScan:  PortScanConfig{Enabled: true, Window: "60s", DistinctPorts: 25, DistinctHosts: 20},
		Beaconing: BeaconingConfig{Enabled: true, MinConnections: 8, MaxJitterPct: 10, MinInterval: "10s", MaxInterval: "1h"},
		Cooldown:  "10m",
	}
}

// compiled is a validated Config ready for the detectors.
type compiled struct {
	cfg          Config
	window       time.Duration
	minInterval  time.Duration
	maxInterval  time.Duration
	cooldown     time.Duration
	indicatorIPs []netip.Prefix
	indicatorDom map[string]bool
	ignore       []netip.Prefix
	unusualPorts map[int]bool
}

var domainRE = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func duration(name, v string, lo, hi time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %v", name, err)
	}
	if d < lo || d > hi {
		return 0, fmt.Errorf("%s must be %s-%s", name, lo, hi)
	}
	return d, nil
}

func intRange(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s must be %d-%d", name, lo, hi)
	}
	return nil
}

// prefix parses an IP address or CIDR block; /0 is refused.
func prefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() == 0 {
			return netip.Prefix{}, fmt.Errorf("%q is not a CIDR block (/0 refused)", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// normDomain lower-cases and strips a trailing dot and a leading "*.".
func normDomain(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	return strings.TrimPrefix(s, "*.")
}

func parseConfig(section json.RawMessage) (*compiled, error) {
	c := defaults()
	if t := bytes.TrimSpace(section); len(t) > 0 && !bytes.Equal(t, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(section))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("netdetect section: %v", err)
		}
		if dec.More() {
			return nil, errors.New("netdetect section: trailing data")
		}
	}
	out := &compiled{cfg: c, indicatorDom: map[string]bool{}, unusualPorts: map[int]bool{}}
	var err error
	if out.window, err = duration("port_scan.window", c.PortScan.Window, 10*time.Second, 10*time.Minute); err != nil {
		return nil, err
	}
	if err := intRange("port_scan.distinct_ports", c.PortScan.DistinctPorts, 5, 1000); err != nil {
		return nil, err
	}
	if err := intRange("port_scan.distinct_hosts", c.PortScan.DistinctHosts, 5, 1000); err != nil {
		return nil, err
	}
	if err := intRange("beaconing.min_connections", c.Beaconing.MinConnections, 4, 64); err != nil {
		return nil, err
	}
	if err := intRange("beaconing.max_jitter_pct", c.Beaconing.MaxJitterPct, 1, 50); err != nil {
		return nil, err
	}
	if out.minInterval, err = duration("beaconing.min_interval", c.Beaconing.MinInterval, time.Second, time.Hour); err != nil {
		return nil, err
	}
	if out.maxInterval, err = duration("beaconing.max_interval", c.Beaconing.MaxInterval, time.Second, 24*time.Hour); err != nil {
		return nil, err
	}
	if out.maxInterval < out.minInterval {
		return nil, errors.New("beaconing.max_interval must be at least min_interval")
	}
	if out.cooldown, err = duration("cooldown", c.Cooldown, time.Minute, 24*time.Hour); err != nil {
		return nil, err
	}
	if len(c.Indicators.IPs) > maxIndicatorIPs {
		return nil, fmt.Errorf("indicators.ips: at most %d", maxIndicatorIPs)
	}
	for _, s := range c.Indicators.IPs {
		p, err := prefix(s)
		if err != nil {
			return nil, fmt.Errorf("indicators.ips: %v", err)
		}
		out.indicatorIPs = append(out.indicatorIPs, p)
	}
	if len(c.Indicators.Domains) > maxIndicatorDomains {
		return nil, fmt.Errorf("indicators.domains: at most %d", maxIndicatorDomains)
	}
	for _, s := range c.Indicators.Domains {
		d := normDomain(s)
		if len(d) > 253 || !domainRE.MatchString(d) || !strings.Contains(d, ".") {
			return nil, fmt.Errorf("indicators.domains: %q is not a domain", s)
		}
		out.indicatorDom[d] = true
	}
	if len(c.IgnoreDestinations) > maxIgnore {
		return nil, fmt.Errorf("ignore_destinations: at most %d", maxIgnore)
	}
	for _, s := range c.IgnoreDestinations {
		p, err := prefix(s)
		if err != nil {
			return nil, fmt.Errorf("ignore_destinations: %v", err)
		}
		out.ignore = append(out.ignore, p)
	}
	if len(c.UnusualPorts.Ports) > maxUnusualPorts {
		return nil, fmt.Errorf("unusual_ports.ports: at most %d", maxUnusualPorts)
	}
	ports := c.UnusualPorts.Ports
	if c.UnusualPorts.Enabled && len(ports) == 0 {
		ports = DefaultUnusualPorts
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("unusual_ports.ports: %d is not a port", p)
		}
		out.unusualPorts[p] = true
	}
	return out, nil
}

func inAny(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// indicatorDomain returns the listed domain that name is, or is under.
func (c *compiled) indicatorDomain(name string) string {
	name = normDomain(name)
	for name != "" {
		if c.indicatorDom[name] {
			return name
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return ""
		}
		name = name[i+1:]
	}
	return ""
}
