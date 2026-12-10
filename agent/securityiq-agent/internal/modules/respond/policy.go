package respond

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Config is the module's policy section ("respond"). The JSON schema is
// proposed in docs/agent/proposals/windows-respond-policy.md.
type Config struct {
	// AllowHosts stay reachable while the endpoint is isolated: the control
	// plane, and anything else the SOC needs (IR jump host, log relay).
	// Each entry is an IP address, a CIDR prefix or a DNS host name (resolved
	// when ISOLATE_ENDPOINT runs). Empty means ISOLATE_ENDPOINT is refused.
	AllowHosts []string `json:"allow_hosts"`
	// EnforceBlocklist enables user-mode enforcement of BLOCK_PROCESS and
	// BLOCK_HASH entries (terminate matching new processes, and sweep running
	// ones when an entry is added). Default false; the signed policy turns
	// it on per device group (decision 1, docs/agent/decisions/
	// 2026-12-09-decisions-1-4-8-9.md, an approved exception to CLAUDE.md
	// rule 7). While false the module never starts a process watch and
	// never terminates anything for a block entry; BLOCK_* commands only
	// record the entry and report it. Protected system processes and the
	// agent itself are never killed either way (CheckTerminate).
	EnforceBlocklist bool `json:"enforce_blocklist"`
	// QuarantineMaxBytes refuses to quarantine larger files (disk budget).
	QuarantineMaxBytes int64 `json:"quarantine_max_bytes"`
	// HashMaxBytes: process images larger than this are not hashed for
	// BLOCK_HASH enforcement.
	HashMaxBytes int64 `json:"hash_max_bytes"`
	// Isolation tunes what ISOLATE_ENDPOINT still lets through besides the
	// allow hosts and loopback. Applies at the next ISOLATE_ENDPOINT or
	// agent start (re-apply), not to an isolation already in force.
	Isolation IsolationOptions `json:"isolation"`
}

// IsolationOptions is the "isolation" object of the respond section.
// allow_dns and allow_dhcp default to true, every other switch to false.
// The zero value of the two "any process" switches is the strict one, so
// intent records written by older agents re-apply strictly. Platforms
// honour what their mechanism can: Windows WFP honours all five; the netsh
// fallback honours allow_dns and allow_dhcp only; Linux honours allow_dns,
// allow_dhcp and the two "any process" switches; macOS ignores them.
type IsolationOptions struct {
	// AllowDNS permits outbound DNS (UDP/TCP 53) to the host's configured
	// resolvers only (WFP) or to any server (netsh fallback).
	AllowDNS bool `json:"allow_dns"`
	// AllowDHCP permits DHCPv4 (68↔67) and DHCPv6 (546↔547), so the lease
	// can renew during a long isolation.
	AllowDHCP bool `json:"allow_dhcp"`
	// AllowAgent (WFP only) adds the agent permit: outbound TCP from the
	// agent's executable, running as SYSTEM, to the control plane's
	// CURRENT addresses on its port, so the session survives a change of
	// the control plane's address while isolated. The addresses come from
	// the runtime (optional capability, proposal
	// windows-control-plane-endpoint.md) and are refreshed while isolated;
	// without that capability no agent permit is added.
	//
	// Default false (SR2-03): until the runtime provides the endpoint the
	// control plane must be listed in allow_hosts, which is enough for a
	// fixed address. Before round 5 this permit matched the agent's image
	// path only and reached ANY address, so any user who started a copy of
	// the agent exe escaped the isolation.
	AllowAgent bool `json:"allow_agent"`
	// AllowHostsAnyProcess (SR2-04, default false). False: the allow hosts
	// are reachable by the agent only (WFP: its image running as SYSTEM;
	// Linux: sockets owned by the agent's uid), outbound only, so the
	// control plane's address, or a shared front end in front of it, is
	// no channel for anything else. True: every process, both directions,
	// as before round 5; needed when an allow host is a corporate VPN
	// gateway or an IR host that connects in. The netsh fallback cannot
	// scope by identity and always behaves as true.
	AllowHostsAnyProcess bool `json:"allow_hosts_any_process"`
	// DNSDHCPAnyProcess (SR2-04, default false). False: DNS to the
	// resolvers is allowed only from the DNS client service and SYSTEM
	// (Linux: root and systemd-resolved), and DHCP only from the DHCP
	// client service (Windows). True: from every process, as before
	// round 5 (escape hatch if a VM shows a DNS or DHCP client that runs
	// under another account).
	DNSDHCPAnyProcess bool `json:"dns_dhcp_any_process"`
}

// DefaultIsolationOptions allows DNS and DHCP; the agent permit is off.
func DefaultIsolationOptions() IsolationOptions {
	return IsolationOptions{AllowDNS: true, AllowDHCP: true}
}

// DefaultConfig applies when the policy has no respond section.
func DefaultConfig() Config {
	return Config{
		EnforceBlocklist:   false,
		QuarantineMaxBytes: 512 << 20,
		HashMaxBytes:       256 << 20,
		Isolation:          DefaultIsolationOptions(),
	}
}

var hostnameRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$`)

const maxAllowHosts = 64

// ParseConfig parses the respond policy section. Missing or null means
// DefaultConfig(); invalid values are an error and the old policy stays.
func ParseConfig(section json.RawMessage) (Config, error) {
	cfg := DefaultConfig()
	trimmed := bytes.TrimSpace(section)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return cfg, nil
	}
	var raw struct {
		AllowHosts         []string `json:"allow_hosts"`
		EnforceBlocklist   *bool    `json:"enforce_blocklist"`
		QuarantineMaxBytes *int64   `json:"quarantine_max_bytes"`
		HashMaxBytes       *int64   `json:"hash_max_bytes"`
		Isolation          *struct {
			AllowDNS             *bool `json:"allow_dns"`
			AllowDHCP            *bool `json:"allow_dhcp"`
			AllowAgent           *bool `json:"allow_agent"`
			AllowHostsAnyProcess *bool `json:"allow_hosts_any_process"`
			DNSDHCPAnyProcess    *bool `json:"dns_dhcp_any_process"`
		} `json:"isolation"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return Config{}, fmt.Errorf("respond policy: %w", err)
	}
	if len(raw.AllowHosts) > maxAllowHosts {
		return Config{}, fmt.Errorf("respond policy: at most %d allow_hosts", maxAllowHosts)
	}
	for _, h := range raw.AllowHosts {
		if err := validateAllowHost(h); err != nil {
			return Config{}, fmt.Errorf("respond policy: allow_hosts: %w", err)
		}
	}
	cfg.AllowHosts = append([]string(nil), raw.AllowHosts...)
	if raw.EnforceBlocklist != nil {
		cfg.EnforceBlocklist = *raw.EnforceBlocklist
	}
	if raw.QuarantineMaxBytes != nil {
		if *raw.QuarantineMaxBytes < 1 || *raw.QuarantineMaxBytes > 8<<30 {
			return Config{}, errors.New("respond policy: quarantine_max_bytes must be 1..8589934592")
		}
		cfg.QuarantineMaxBytes = *raw.QuarantineMaxBytes
	}
	if raw.HashMaxBytes != nil {
		if *raw.HashMaxBytes < 1 || *raw.HashMaxBytes > 4<<30 {
			return Config{}, errors.New("respond policy: hash_max_bytes must be 1..4294967296")
		}
		cfg.HashMaxBytes = *raw.HashMaxBytes
	}
	if iso := raw.Isolation; iso != nil {
		set := func(dst *bool, v *bool) {
			if v != nil {
				*dst = *v
			}
		}
		set(&cfg.Isolation.AllowDNS, iso.AllowDNS)
		set(&cfg.Isolation.AllowDHCP, iso.AllowDHCP)
		set(&cfg.Isolation.AllowAgent, iso.AllowAgent)
		set(&cfg.Isolation.AllowHostsAnyProcess, iso.AllowHostsAnyProcess)
		set(&cfg.Isolation.DNSDHCPAnyProcess, iso.DNSDHCPAnyProcess)
	}
	return cfg, nil
}

func validateAllowHost(h string) error {
	if h == "" {
		return errors.New("empty entry")
	}
	if p, err := parsePrefix(h); err == nil {
		if p.Bits() == 0 {
			return fmt.Errorf("%q would allow every address", h)
		}
		return nil
	}
	if strings.ContainsAny(h, "/:") {
		return fmt.Errorf("%q is not a valid IP, CIDR or host name", h)
	}
	if len(h) > 253 || !hostnameRe.MatchString(h) {
		return fmt.Errorf("%q is not a valid IP, CIDR or host name", h)
	}
	return nil
}

// parsePrefix accepts "10.1.2.3", "10.0.0.0/8", "fd00::1", "fd00::/8".
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// resolver is replaceable in tests.
type resolver func(ctx context.Context, host string) ([]netip.Addr, error)

func defaultResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

// resolveAllowHosts turns policy entries into prefixes. Every entry must
// resolve: a partially applied allow list could lock the device away from
// its control plane, so any failure refuses the isolation.
func resolveAllowHosts(ctx context.Context, hosts []string, lookup resolver) ([]netip.Prefix, error) {
	if len(hosts) == 0 {
		return nil, errors.New("policy respond.allow_hosts is empty; refusing to isolate a device that could not reach its control plane")
	}
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, h := range hosts {
		if p, err := parsePrefix(h); err == nil {
			add(p)
			continue
		}
		addrs, err := lookup(ctx, h)
		if err != nil {
			return nil, fmt.Errorf("resolve allow host %q: %w", h, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("allow host %q resolved to no addresses", h)
		}
		for _, a := range addrs {
			a = a.Unmap().WithZone("")
			add(netip.PrefixFrom(a, a.BitLen()))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, nil
}
