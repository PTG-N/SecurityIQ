package webfilter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// Defaults for the policy section.
const (
	DefaultListen          = "127.0.0.1:53"
	DefaultSNIListen       = "127.0.0.1:3129"
	DefaultUpstreamTimeout = 2 * time.Second
	DefaultBlockTTL        = 60
	maxUpstreams           = 8
)

// SNIConfig configures the optional SNI-checking HTTP proxy.
type SNIConfig struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen,omitempty"`
}

// Config is the `webfilter` policy section (docs/agent/CONTRACTS.md).
type Config struct {
	Enabled           bool      `json:"enabled"`
	Listen            string    `json:"listen,omitempty"`
	Upstreams         []string  `json:"upstreams,omitempty"`
	UpstreamTimeout   string    `json:"upstream_timeout,omitempty"`
	BlockedCategories []string  `json:"blocked_categories,omitempty"`
	BlockDomains      []string  `json:"block_domains,omitempty"`
	AllowDomains      []string  `json:"allow_domains,omitempty"`
	SafeSearch        bool      `json:"safe_search,omitempty"`
	BlockIPv4         string    `json:"block_ipv4,omitempty"`
	BlockIPv6         string    `json:"block_ipv6,omitempty"`
	BlockTTL          int       `json:"block_ttl,omitempty"`
	LogQueries        string    `json:"log_queries,omitempty"`
	SNI               SNIConfig `json:"sni"`
}

type compiled struct {
	cfg       Config
	upstreams []netip.AddrPort
	timeout   time.Duration
	v4, v6    netip.Addr
	ttl       uint32
	allow     domainSet
	block     domainSet
	blocked   map[string]bool
}

func loopbackAddrPort(s, what string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil || !ap.Addr().IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("%s %q: must be a loopback address and port", what, s)
	}
	return ap, nil
}

func parseConfig(raw json.RawMessage) (*compiled, error) {
	var cfg Config
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("webfilter policy: %w", err)
		}
	}
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	if cfg.SNI.Listen == "" {
		cfg.SNI.Listen = DefaultSNIListen
	}
	if cfg.LogQueries == "" {
		cfg.LogQueries = "blocked"
	}
	c := &compiled{cfg: cfg, timeout: DefaultUpstreamTimeout, ttl: DefaultBlockTTL,
		v4: netip.IPv4Unspecified(), v6: netip.IPv6Unspecified(), blocked: map[string]bool{}}
	listen, err := loopbackAddrPort(cfg.Listen, "listen")
	if err != nil {
		return nil, err
	}
	sni, err := loopbackAddrPort(cfg.SNI.Listen, "sni.listen")
	if err != nil {
		return nil, err
	}
	if sni == listen && sni.Port() != 0 {
		return nil, errors.New("sni.listen must differ from listen")
	}
	switch cfg.LogQueries {
	case "none", "blocked", "all":
	default:
		return nil, fmt.Errorf("log_queries %q: none, blocked or all", cfg.LogQueries)
	}
	if len(cfg.Upstreams) > maxUpstreams {
		return nil, fmt.Errorf("upstreams: at most %d", maxUpstreams)
	}
	for _, u := range cfg.Upstreams {
		ap, err := netip.ParseAddrPort(u)
		if err != nil {
			a, aerr := netip.ParseAddr(u)
			if aerr != nil {
				return nil, fmt.Errorf("upstream %q: an IP address with an optional :port", u)
			}
			ap = netip.AddrPortFrom(a, 53)
		}
		if ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			return nil, fmt.Errorf("upstream %q: not a usable resolver address", u)
		}
		if ap == listen {
			return nil, fmt.Errorf("upstream %q is the filter itself", u)
		}
		c.upstreams = append(c.upstreams, ap)
	}
	// Fail closed: once the OS points at us, the "system resolvers" are us.
	if cfg.Enabled && len(c.upstreams) == 0 {
		return nil, errors.New("webfilter: enabled without upstreams (the filter never guesses its resolvers)")
	}
	if cfg.UpstreamTimeout != "" {
		d, err := time.ParseDuration(cfg.UpstreamTimeout)
		if err != nil || d < 100*time.Millisecond || d > 10*time.Second {
			return nil, fmt.Errorf("upstream_timeout %q: 100ms-10s", cfg.UpstreamTimeout)
		}
		c.timeout = d
	}
	if cfg.BlockIPv4 != "" {
		a, err := netip.ParseAddr(cfg.BlockIPv4)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("block_ipv4 %q: an IPv4 address", cfg.BlockIPv4)
		}
		c.v4 = a
	}
	if cfg.BlockIPv6 != "" {
		a, err := netip.ParseAddr(cfg.BlockIPv6)
		if err != nil || !a.Is6() || a.Is4In6() {
			return nil, fmt.Errorf("block_ipv6 %q: an IPv6 address", cfg.BlockIPv6)
		}
		c.v6 = a
	}
	if cfg.BlockTTL != 0 {
		if cfg.BlockTTL < 0 || cfg.BlockTTL > 86400 {
			return nil, fmt.Errorf("block_ttl %d: 0-86400", cfg.BlockTTL)
		}
		c.ttl = uint32(cfg.BlockTTL)
	}
	if c.allow, err = newDomainSet(cfg.AllowDomains, "allow_domains"); err != nil {
		return nil, err
	}
	if c.block, err = newDomainSet(cfg.BlockDomains, "block_domains"); err != nil {
		return nil, err
	}
	if len(cfg.BlockedCategories) > maxCategories {
		return nil, fmt.Errorf("blocked_categories: at most %d", maxCategories)
	}
	for _, cat := range cfg.BlockedCategories {
		if !categoryNameRe.MatchString(cat) {
			return nil, fmt.Errorf("blocked_categories: %q", cat)
		}
		c.blocked[cat] = true
	}
	return c, nil
}

// listenPort is the DNS listen port (for the OS settings).
func (c *compiled) listenAddr() netip.AddrPort {
	ap, _ := netip.ParseAddrPort(c.cfg.Listen)
	return ap
}

func hostPort(ap netip.AddrPort) string {
	return net.JoinHostPort(ap.Addr().String(), strconv.Itoa(int(ap.Port())))
}
