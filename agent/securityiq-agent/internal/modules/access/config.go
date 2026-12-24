package access

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
)

// Defaults for the policy section.
const (
	DefaultHTTPListen     = "127.0.0.1:3128"
	DefaultSOCKSListen    = "127.0.0.1:1080"
	DefaultPACDefault     = "DIRECT"
	DefaultConnectTimeout = 20 * time.Second
	MaxGateways           = 16
	MaxForwards           = 64
)

// Gateway is one access gateway the device may use.
type Gateway struct {
	ID             string `json:"id"`
	Address        string `json:"address"`         // host:port
	ServerName     string `json:"server_name"`     // name or IP in the gateway certificate
	CertificatePEM string `json:"certificate_pem"` // the gateway's own certificate: the only root trusted
	// Kind is "gateway" (default: direct mode, ZTNA-SWG-DESIGN.md) or
	// "broker" (the internet-facing access broker, ZTA-BROKER.md). The
	// tunnel is the same; the kind names who decided in events.
	Kind string `json:"kind,omitempty"`
}

// Gateway kinds.
const (
	KindGateway = "gateway"
	KindBroker  = "broker"
)

// decider is the decided_by value for connections through g.
func (g Gateway) decider() string {
	if g.Kind == KindBroker {
		return KindBroker
	}
	return KindGateway
}

// Forward is a per-app loopback forward for clients that cannot use a proxy.
type Forward struct {
	Listen string `json:"listen"` // 127.0.0.1:port or [::1]:port
	App    string `json:"app"`
	Target string `json:"target"` // host:port inside the app
}

// Config is the `access` policy section (docs/agent/CONTRACTS.md).
type Config struct {
	Enabled        bool               `json:"enabled"`
	HTTPListen     string             `json:"http_listen,omitempty"`
	SOCKSListen    string             `json:"socks_listen,omitempty"`
	PACDefault     string             `json:"pac_default,omitempty"`
	Gateways       []Gateway          `json:"gateways,omitempty"`
	Apps           []accesspolicy.App `json:"apps,omitempty"`
	Forwards       []Forward          `json:"forwards,omitempty"`
	ConnectTimeout string             `json:"connect_timeout,omitempty"`
}

// compiled is a checked Config.
type compiled struct {
	cfg            Config
	apps           []*accesspolicy.Matcher
	byID           map[string]*accesspolicy.Matcher
	gateways       map[string]Gateway
	gatewayOrder   []string
	connectTimeout time.Duration
}

var pacTermRe = regexp.MustCompile(`^(DIRECT|(PROXY|SOCKS|SOCKS5) (127\.0\.0\.1|\[::1\]|localhost):[0-9]{1,5})$`)

// checkLoopback refuses a listen address that is not loopback: the device
// must never become a proxy for its network.
func checkLoopback(addr string) error {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen %q: %w", addr, err)
	}
	a, err := netip.ParseAddr(h)
	if err != nil || !a.IsLoopback() {
		return fmt.Errorf("listen %q: only loopback addresses (127.0.0.1, ::1) are allowed", addr)
	}
	if _, err := net.LookupPort("tcp", p); err != nil {
		return fmt.Errorf("listen %q: bad port", addr)
	}
	return nil
}

func checkPACDefault(s string) error {
	for _, term := range bytes.Split([]byte(s), []byte(";")) {
		if !pacTermRe.Match(bytes.TrimSpace(term)) {
			return fmt.Errorf("pac_default %q: each term must be DIRECT or PROXY/SOCKS on a loopback address", s)
		}
	}
	return nil
}

// parseConfig decodes and checks a section. A null or missing section is
// the default: disabled.
func parseConfig(raw json.RawMessage) (*compiled, error) {
	var cfg Config
	if len(bytes.TrimSpace(raw)) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("access policy: %w", err)
		}
	}
	if cfg.HTTPListen == "" {
		cfg.HTTPListen = DefaultHTTPListen
	}
	if cfg.SOCKSListen == "" {
		cfg.SOCKSListen = DefaultSOCKSListen
	}
	if cfg.PACDefault == "" {
		cfg.PACDefault = DefaultPACDefault
	}
	c := &compiled{cfg: cfg, byID: map[string]*accesspolicy.Matcher{}, gateways: map[string]Gateway{}, connectTimeout: DefaultConnectTimeout}
	if err := checkLoopback(cfg.HTTPListen); err != nil {
		return nil, err
	}
	if err := checkLoopback(cfg.SOCKSListen); err != nil {
		return nil, err
	}
	if err := checkPACDefault(cfg.PACDefault); err != nil {
		return nil, err
	}
	if cfg.ConnectTimeout != "" {
		d, err := time.ParseDuration(cfg.ConnectTimeout)
		if err != nil || d < time.Second || d > 2*time.Minute {
			return nil, fmt.Errorf("connect_timeout %q: 1s-2m", cfg.ConnectTimeout)
		}
		c.connectTimeout = d
	}
	if len(cfg.Gateways) > MaxGateways {
		return nil, fmt.Errorf("access policy: at most %d gateways", MaxGateways)
	}
	for _, g := range cfg.Gateways {
		if !accesspolicy.IDRe.MatchString(g.ID) {
			return nil, fmt.Errorf("gateway id %q is invalid", g.ID)
		}
		if _, dup := c.gateways[g.ID]; dup {
			return nil, fmt.Errorf("gateway %s is listed twice", g.ID)
		}
		if _, _, err := net.SplitHostPort(g.Address); err != nil {
			return nil, fmt.Errorf("gateway %s address %q: %w", g.ID, g.Address, err)
		}
		if g.ServerName == "" {
			return nil, fmt.Errorf("gateway %s: server_name is required", g.ID)
		}
		if g.Kind != "" && g.Kind != KindGateway && g.Kind != KindBroker {
			return nil, fmt.Errorf("gateway %s: kind %q must be gateway or broker", g.ID, g.Kind)
		}
		if blk, _ := pem.Decode([]byte(g.CertificatePEM)); blk == nil || blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("gateway %s: certificate_pem holds no certificate (refusing a gateway without a pin)", g.ID)
		}
		c.gateways[g.ID] = g
		c.gatewayOrder = append(c.gatewayOrder, g.ID)
	}
	if len(cfg.Apps) > accesspolicy.MaxApps {
		return nil, fmt.Errorf("access policy: at most %d apps", accesspolicy.MaxApps)
	}
	for _, a := range cfg.Apps {
		m, err := a.Compile()
		if err != nil {
			return nil, err
		}
		if c.byID[a.ID] != nil {
			return nil, fmt.Errorf("app %s is listed twice", a.ID)
		}
		for _, g := range a.Gateways {
			if _, ok := c.gateways[g]; !ok {
				return nil, fmt.Errorf("app %s names gateway %s, which is not in gateways", a.ID, g)
			}
		}
		c.byID[a.ID] = m
		c.apps = append(c.apps, m)
	}
	if len(cfg.Forwards) > MaxForwards {
		return nil, fmt.Errorf("access policy: at most %d forwards", MaxForwards)
	}
	// Port 0 (tests: any free port) may repeat; a fixed address may not.
	seen := map[string]bool{}
	use := func(a string) bool {
		if strings.HasSuffix(a, ":0") {
			return true
		}
		if seen[a] {
			return false
		}
		seen[a] = true
		return true
	}
	if !use(cfg.HTTPListen) || !use(cfg.SOCKSListen) {
		return nil, errors.New("http_listen and socks_listen must differ")
	}
	for _, f := range cfg.Forwards {
		if err := checkLoopback(f.Listen); err != nil {
			return nil, fmt.Errorf("forward: %w", err)
		}
		if !use(f.Listen) {
			return nil, fmt.Errorf("forward %s: address already used", f.Listen)
		}
		m := c.byID[f.App]
		if m == nil {
			return nil, fmt.Errorf("forward %s: unknown app %q", f.Listen, f.App)
		}
		h, p, err := accesspolicy.SplitTarget(f.Target)
		if err != nil || !m.Matches(h, p) {
			return nil, fmt.Errorf("forward %s: target %q is not inside app %s", f.Listen, f.Target, f.App)
		}
	}
	if cfg.Enabled && len(c.apps) > 0 && len(c.gateways) == 0 {
		return nil, errors.New("access policy: apps without any gateway")
	}
	return c, nil
}

// appFor finds the app for host:port; id narrows the search when known.
func (c *compiled) appFor(id, host string, port uint16) *accesspolicy.Matcher {
	if id != "" {
		if m := c.byID[id]; m != nil && m.Matches(host, port) {
			return m
		}
		return nil
	}
	for _, m := range c.apps {
		if m.Matches(host, port) {
			return m
		}
	}
	return nil
}

// gatewaysFor lists the gateways to try for an app, in policy order.
func (c *compiled) gatewaysFor(m *accesspolicy.Matcher) []Gateway {
	var out []Gateway
	for _, id := range c.gatewayOrder {
		if m.OnGateway(id) {
			out = append(out, c.gateways[id])
		}
	}
	return out
}
