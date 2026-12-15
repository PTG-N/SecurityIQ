package firewall

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/securityiq/agent/internal/command/pathsafe"
)

// Limits of the `firewall` section (docs/agent/CONTRACTS.md "### `firewall`").
const (
	maxSectionBytes  = 256 << 10
	maxGroups        = 64
	maxRules         = 512 // in total, groups included
	maxPortEntries   = 32
	maxAddrEntries   = 256
	maxNameRunes     = 128
	maxPathRunes     = 1024
	maxPublisher     = 256
	defaultWindow    = 5 * time.Minute
	minWindow        = time.Minute
	maxWindow        = time.Hour
	defaultGrace     = 90 * time.Second
	minGrace         = 30 * time.Second
	maxGrace         = 10 * time.Minute
	defaultLogRate   = 5
	maxLogRate       = 100
	defaultInboundID = "default_inbound"
)

// PortSpec is a port number or an inclusive "a-b" range; JSON numbers and
// strings are both accepted.
type PortSpec string

// UnmarshalJSON accepts 445 and "445" and "1000-2000".
func (p *PortSpec) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*p = PortSpec(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("port must be a number or a string")
	}
	*p = PortSpec(n.String())
	return nil
}

// Application narrows a rule to one program.
type Application struct {
	// Path is the executable's absolute local path (Windows only; see
	// HOST-FIREWALL.md section 1).
	Path string `json:"path,omitempty"`
	// Publisher is the signer's subject CN. Validated and stored, not
	// enforced in this batch: a rule with a publisher is skipped and
	// reported.
	Publisher string `json:"publisher,omitempty"`
}

// Rule is one managed rule.
type Rule struct {
	ID              string       `json:"id"`
	Name            string       `json:"name,omitempty"`
	Enabled         *bool        `json:"enabled,omitempty"`
	Direction       string       `json:"direction"`
	Action          string       `json:"action"`
	Protocol        string       `json:"protocol,omitempty"`
	LocalPorts      []PortSpec   `json:"local_ports,omitempty"`
	RemotePorts     []PortSpec   `json:"remote_ports,omitempty"`
	RemoteAddresses []string     `json:"remote_addresses,omitempty"`
	Application     *Application `json:"application,omitempty"`
	Profiles        []string     `json:"profiles,omitempty"`
}

// Group is a named, ordered rule group.
type Group struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
	Rules   []Rule `json:"rules"`
}

// Config is the `firewall` policy section (docs/agent/CONTRACTS.md).
// Unknown keys are refused.
type Config struct {
	Enabled          bool    `json:"enabled"`
	Mode             string  `json:"mode,omitempty"`
	DefaultInbound   string  `json:"default_inbound,omitempty"`
	RollbackWindow   string  `json:"rollback_window,omitempty"`
	UnreachableGrace string  `json:"unreachable_grace,omitempty"`
	LogBlocked       *bool   `json:"log_blocked,omitempty"`
	LogRatePerSecond int     `json:"log_rate_per_second,omitempty"`
	Groups           []Group `json:"groups,omitempty"`
	Rules            []Rule  `json:"rules,omitempty"`
}

// Protocols a rule may name.
const (
	protoAny    = "any"
	protoTCP    = "tcp"
	protoUDP    = "udp"
	protoICMP   = "icmp"
	protoICMPv6 = "icmpv6"
)

// Profile bits (Windows network categories).
const (
	profPublic  uint8 = 1
	profPrivate uint8 = 2
	profDomain  uint8 = 4
	profAll           = profPublic | profPrivate | profDomain
)

type portRange struct{ Lo, Hi uint16 }

func (r portRange) String() string {
	if r.Lo == r.Hi {
		return strconv.Itoa(int(r.Lo))
	}
	return fmt.Sprintf("%d-%d", r.Lo, r.Hi)
}

func (r portRange) contains(p uint16) bool { return p >= r.Lo && p <= r.Hi }

// cRule is a validated, enabled rule in evaluation order.
type cRule struct {
	ID        string
	Name      string
	Group     string
	Inbound   bool
	Allow     bool
	Proto     string
	Local     []portRange
	Remote    []portRange
	Addrs     []netip.Prefix // empty means any
	AppPath   string
	Publisher string
	Profiles  uint8
}

// policy is a parsed `firewall` section.
type policy struct {
	Raw          []byte
	Hash         string
	Enabled      bool
	Audit        bool
	DefaultBlock bool
	Window       time.Duration
	Grace        time.Duration
	LogBlocked   bool
	LogRate      int
	Rules        []cRule // enabled rules only, in evaluation order
	Total        int     // every rule in the document, enabled or not
}

// Mode returns "audit" or "enforce".
func (p *policy) Mode() string {
	if p.Audit {
		return "audit"
	}
	return "enforce"
}

// DefaultInbound returns "block" or "allow".
func (p *policy) DefaultInbound() string {
	if p.DefaultBlock {
		return "block"
	}
	return "allow"
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// sectionHash is the policy hash: lowercase hex SHA-256 of the section's
// exact bytes as signed.
func sectionHash(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

func printable(s string, max int) error {
	n := 0
	for _, r := range s {
		n++
		if !unicode.IsPrint(r) {
			return errors.New("must be printable text")
		}
	}
	if n > max {
		return fmt.Errorf("longer than %d characters", max)
	}
	return nil
}

func parsePorts(in []PortSpec) ([]portRange, error) {
	if len(in) > maxPortEntries {
		return nil, fmt.Errorf("at most %d port entries", maxPortEntries)
	}
	out := make([]portRange, 0, len(in))
	for _, ps := range in {
		s := strings.TrimSpace(string(ps))
		lo, hi, isRange := strings.Cut(s, "-")
		a, err1 := strconv.ParseUint(lo, 10, 16)
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.ParseUint(hi, 10, 16)
		}
		if err1 != nil || err2 != nil || a == 0 || b < a {
			return nil, fmt.Errorf("port %q: want 1-65535 or an a-b range", s)
		}
		out = append(out, portRange{uint16(a), uint16(b)})
	}
	return out, nil
}

func parseAddrs(in []string) ([]netip.Prefix, error) {
	if len(in) > maxAddrEntries {
		return nil, fmt.Errorf("at most %d remote addresses", maxAddrEntries)
	}
	out := make([]netip.Prefix, 0, len(in))
	seen := map[netip.Prefix]bool{}
	for _, s := range in {
		var p netip.Prefix
		var err error
		if strings.Contains(s, "/") {
			p, err = netip.ParsePrefix(s)
		} else {
			var a netip.Addr
			a, err = netip.ParseAddr(s)
			if err == nil && a.Zone() != "" {
				err = errors.New("zone")
			}
			if err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("remote address %q: want an IP address or CIDR block", s)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("remote address %q: want an IP address or CIDR block", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if p.Bits() == 0 {
			return nil, fmt.Errorf("remote address %q covers every address; leave remote_addresses empty for any", s)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func parseRule(r Rule, group string, ids map[string]bool) (cRule, bool, error) {
	c := cRule{ID: r.ID, Name: r.Name, Group: group}
	fail := func(format string, a ...interface{}) (cRule, bool, error) {
		return c, false, fmt.Errorf("rule %q: %s", r.ID, fmt.Sprintf(format, a...))
	}
	if !idRe.MatchString(r.ID) {
		return c, false, fmt.Errorf("rule id %q: want [a-z0-9][a-z0-9._-]{0,63}", r.ID)
	}
	if r.ID == defaultInboundID {
		return fail("id is reserved")
	}
	if ids[r.ID] {
		return fail("duplicate id")
	}
	ids[r.ID] = true
	if err := printable(r.Name, maxNameRunes); err != nil {
		return fail("name %v", err)
	}
	switch r.Direction {
	case "inbound":
		c.Inbound = true
	case "outbound":
	default:
		return fail("direction must be inbound or outbound")
	}
	switch r.Action {
	case "allow":
		c.Allow = true
	case "block":
	default:
		return fail("action must be allow or block")
	}
	c.Proto = r.Protocol
	if c.Proto == "" {
		c.Proto = protoAny
	}
	switch c.Proto {
	case protoAny, protoTCP, protoUDP, protoICMP, protoICMPv6:
	default:
		return fail("protocol must be any, tcp, udp, icmp or icmpv6")
	}
	var err error
	if c.Local, err = parsePorts(r.LocalPorts); err != nil {
		return fail("local_ports: %v", err)
	}
	if c.Remote, err = parsePorts(r.RemotePorts); err != nil {
		return fail("remote_ports: %v", err)
	}
	if (len(c.Local) > 0 || len(c.Remote) > 0) && c.Proto != protoTCP && c.Proto != protoUDP {
		return fail("ports need protocol tcp or udp")
	}
	if c.Addrs, err = parseAddrs(r.RemoteAddresses); err != nil {
		return fail("%v", err)
	}
	if len(c.Addrs) > 0 && (c.Proto == protoICMP || c.Proto == protoICMPv6) {
		want4 := c.Proto == protoICMP
		ok := false
		for _, a := range c.Addrs {
			ok = ok || a.Addr().Is4() == want4
		}
		if !ok {
			return fail("%s needs at least one address of its family", c.Proto)
		}
	}
	if a := r.Application; a != nil {
		if a.Path == "" && a.Publisher == "" {
			return fail("application needs path or publisher")
		}
		if a.Path != "" {
			if err := printable(a.Path, maxPathRunes); err != nil {
				return fail("application.path %v", err)
			}
			if err := pathsafe.LocalAbs(a.Path); err != nil {
				return fail("application.path: %v", err)
			}
			c.AppPath = a.Path
		}
		if a.Publisher != "" {
			if err := printable(a.Publisher, maxPublisher); err != nil || strings.TrimSpace(a.Publisher) != a.Publisher {
				return fail("application.publisher must be printable text without outer spaces, at most %d characters", maxPublisher)
			}
			c.Publisher = a.Publisher
		}
	}
	if len(r.Profiles) == 0 {
		c.Profiles = profAll
	}
	for _, p := range r.Profiles {
		switch p {
		case "public":
			c.Profiles |= profPublic
		case "private":
			c.Profiles |= profPrivate
		case "domain":
			c.Profiles |= profDomain
		default:
			return fail("profiles: %q is not domain, private or public", p)
		}
	}
	enabled := r.Enabled == nil || *r.Enabled
	return c, enabled, nil
}

// parsePolicy validates a `firewall` section. nil or null means "no policy"
// (disabled). Unknown keys, out-of-range values and duplicate ids refuse
// the whole section.
func parsePolicy(raw json.RawMessage) (*policy, error) {
	p := &policy{Raw: append([]byte(nil), raw...), Hash: sectionHash(raw)}
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		p.Window, p.Grace, p.LogRate = defaultWindow, defaultGrace, defaultLogRate
		return p, nil
	}
	if len(raw) > maxSectionBytes {
		return nil, fmt.Errorf("firewall policy: larger than %d bytes", maxSectionBytes)
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("firewall policy: %w", err)
	}
	if dec.More() {
		return nil, errors.New("firewall policy: trailing data")
	}
	bad := func(format string, a ...interface{}) (*policy, error) {
		return nil, fmt.Errorf("firewall policy: "+format, a...)
	}
	p.Enabled = cfg.Enabled
	switch cfg.Mode {
	case "", "audit":
		p.Audit = true
	case "enforce":
	default:
		return bad("mode must be enforce or audit")
	}
	switch cfg.DefaultInbound {
	case "", "allow":
	case "block":
		p.DefaultBlock = true
	default:
		return bad("default_inbound must be allow or block")
	}
	dur := func(s, key string, def, lo, hi time.Duration) (time.Duration, error) {
		if s == "" {
			return def, nil
		}
		d, err := time.ParseDuration(s)
		if err != nil || d < lo || d > hi {
			return 0, fmt.Errorf("firewall policy: %s must be a duration from %s to %s", key, lo, hi)
		}
		return d, nil
	}
	var err error
	if p.Window, err = dur(cfg.RollbackWindow, "rollback_window", defaultWindow, minWindow, maxWindow); err != nil {
		return nil, err
	}
	if p.Grace, err = dur(cfg.UnreachableGrace, "unreachable_grace", defaultGrace, minGrace, maxGrace); err != nil {
		return nil, err
	}
	if p.Grace >= p.Window {
		return bad("unreachable_grace (%s) must be shorter than rollback_window (%s)", p.Grace, p.Window)
	}
	p.LogBlocked = cfg.LogBlocked == nil || *cfg.LogBlocked
	p.LogRate = cfg.LogRatePerSecond
	if p.LogRate == 0 {
		p.LogRate = defaultLogRate
	}
	if p.LogRate < 1 || p.LogRate > maxLogRate {
		return bad("log_rate_per_second must be 1-%d", maxLogRate)
	}
	if len(cfg.Groups) > maxGroups {
		return bad("at most %d groups", maxGroups)
	}
	ids := map[string]bool{}
	groupIDs := map[string]bool{}
	add := func(r Rule, group string, groupOn bool) error {
		p.Total++
		if p.Total > maxRules {
			return fmt.Errorf("firewall policy: at most %d rules", maxRules)
		}
		c, on, err := parseRule(r, group, ids)
		if err != nil {
			return fmt.Errorf("firewall policy: %w", err)
		}
		if on && groupOn {
			p.Rules = append(p.Rules, c)
		}
		return nil
	}
	for _, g := range cfg.Groups {
		if !idRe.MatchString(g.ID) || groupIDs[g.ID] {
			return bad("group id %q: want a unique [a-z0-9][a-z0-9._-]{0,63}", g.ID)
		}
		groupIDs[g.ID] = true
		if err := printable(g.Name, maxNameRunes); err != nil {
			return bad("group %q name %v", g.ID, err)
		}
		on := g.Enabled == nil || *g.Enabled
		for _, r := range g.Rules {
			if err := add(r, g.ID, on); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range cfg.Rules {
		if err := add(r, "", true); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// skipped is a rule left out on this OS, with the reason.
type skipped struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// effectiveRules returns the rules enforced on goos, and the ones skipped.
// Fail closed where an OS lacks a condition (HOST-FIREWALL.md 4.3): a block
// limited to some profiles applies on every network, an allow limited to
// some profiles is skipped. Application rules need Windows; publisher
// conditions are not enforced anywhere yet.
func effectiveRules(goos string, rules []cRule) ([]cRule, []skipped) {
	var out []cRule
	var skip []skipped
	for _, r := range rules {
		switch {
		case r.Publisher != "":
			skip = append(skip, skipped{r.ID, "application publisher conditions are not enforced in this version"})
			continue
		case r.AppPath != "" && goos != "windows":
			skip = append(skip, skipped{r.ID, "application rules are not supported on " + goos})
			continue
		}
		if r.Profiles != profAll && goos != "windows" {
			if r.Allow {
				skip = append(skip, skipped{r.ID, goos + " has no network profiles; a profile-limited allow rule is not applied"})
				continue
			}
			r.Profiles = profAll // a profile-limited block applies on every network
		}
		out = append(out, r)
	}
	return out, skip
}

// blocksControlPlane returns the first control-plane endpoint rule r could
// block, or false. agentPath is the agent's own executable (an application
// rule for another program cannot match the agent's connection).
func blocksControlPlane(r cRule, eps []netip.AddrPort, agentPath string, goos string) (netip.AddrPort, bool) {
	if r.Inbound || r.Allow || (r.Proto != protoAny && r.Proto != protoTCP) {
		return netip.AddrPort{}, false
	}
	if r.AppPath != "" && agentPath != "" && !samePath(r.AppPath, agentPath, goos) {
		return netip.AddrPort{}, false
	}
	for _, ep := range eps {
		if len(r.Remote) > 0 && !inPorts(r.Remote, ep.Port()) {
			continue
		}
		if len(r.Addrs) > 0 && !inAddrs(r.Addrs, ep.Addr()) {
			continue
		}
		return ep, true
	}
	return netip.AddrPort{}, false
}

func samePath(a, b, goos string) bool {
	if goos == "windows" {
		return strings.EqualFold(strings.ReplaceAll(a, "/", `\`), strings.ReplaceAll(b, "/", `\`))
	}
	return a == b
}

func inPorts(rs []portRange, p uint16) bool {
	for _, r := range rs {
		if r.contains(p) {
			return true
		}
	}
	return false
}

func inAddrs(ps []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// checkControlPlane refuses a policy whose enforced rules could block the
// control-plane connection (HOST-FIREWALL.md section 5).
func checkControlPlane(rules []cRule, eps []netip.AddrPort, agentPath, goos string) error {
	for _, r := range rules {
		if ep, hit := blocksControlPlane(r, eps, agentPath, goos); hit {
			return fmt.Errorf("refused: rule %q would block the control-plane connection to %s", r.ID, ep)
		}
	}
	return nil
}

// match is the first rule matching a connection, for simulated audit
// events. ok is false when no rule matches (default action applies).
// procPath is the connecting program, when known; an application rule
// matches only that program.
func match(rules []cRule, inbound bool, proto string, remote netip.Addr, remotePort, localPort uint16, procPath, goos string) (cRule, bool) {
	for _, r := range rules {
		if r.Inbound != inbound {
			continue
		}
		if r.AppPath != "" && (procPath == "" || !samePath(r.AppPath, procPath, goos)) {
			continue
		}
		if r.Proto != protoAny && r.Proto != proto {
			continue
		}
		if len(r.Addrs) > 0 && !inAddrs(r.Addrs, remote) {
			continue
		}
		if len(r.Remote) > 0 && !inPorts(r.Remote, remotePort) {
			continue
		}
		if len(r.Local) > 0 && !inPorts(r.Local, localPort) {
			continue
		}
		return r, true
	}
	return cRule{}, false
}
