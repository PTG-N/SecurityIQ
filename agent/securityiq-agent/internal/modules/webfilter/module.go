// Package webfilter is the agent's web filtering module (decision 14,
// replacing Zscaler ZIA on managed devices; docs/agent/ZTNA-SWG-DESIGN.md
// section 5). A loopback DNS resolver applies allow and block lists, the
// signed category lists (ARTIFACT_KIND_WEB_CATEGORIES), safe search and a
// CNAME-cloaking check, and forwards everything else to the configured
// upstreams. An optional CONNECT proxy checks the CONNECT host and the TLS
// SNI without intercepting TLS. The operating system is pointed at the
// resolver only by APPLY_DNS_FILTER (rule 7), or by MDM.
package webfilter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/securityiq/agent/internal/tiset"
	"net/netip"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name.
const Name = "webfilter"

// categoryPoll is how often the signed category artefact is re-read.
const categoryPoll = 5 * time.Minute

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
)

// Module is the webfilter module.
type Module struct {
	mu       sync.Mutex
	rt       module.Runtime
	ctx      context.Context
	cancel   context.CancelFunc
	cfg      *compiled
	cats     *categories
	catErr   string
	tiSet    *tiset.Set
	tiErr    string
	tiCache  *tiset.Cache // nil: tiset.Shared
	res      *resolver
	sni      *sniProxy
	listen   string // what res is bound to (policy value)
	started  bool
	health   module.Health
	upFail   int
	lastErr  string
	dedupe   map[string]time.Time
	now      func() time.Time
	sysApply func(ctx context.Context, listen netip.AddrPort, stateDir string) (string, error)
	sysClear func(ctx context.Context, stateDir string) (string, error)
}

// New returns the module, disabled until policy enables it.
func New() *Module {
	c, _ := parseConfig(nil)
	m := &Module{cfg: c, dedupe: map[string]time.Time{}, now: time.Now, sysApply: applySystemDNS, sysClear: removeSystemDNS,
		health: module.Health{State: module.Disabled, Detail: "no webfilter policy", Since: time.Now()}}
	m.res = newResolver(m.report)
	m.sni = newSNIProxy(m)
	return m
}

func (m *Module) Name() string     { return Name }
func (m *Module) Supported() error { return nil }

func (m *Module) Handles() []command.Type {
	return []command.Type{command.ApplyDNSFilter, command.RemoveDNSFilter}
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *Module) setHealthLocked(s module.HealthState, detail string) {
	if m.health.State != s || m.health.Detail != detail {
		m.health = module.Health{State: s, Detail: detail, Since: m.now()}
	}
}

// Start serves when enabled and starts the category poll.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	m.mu.Lock()
	m.rt, m.started = rt, true
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.loadCategoriesLocked()
	m.loadIndicatorsLocked()
	m.reconfigureLocked()
	m.mu.Unlock()
	go m.pollCategories()
	return nil
}

// Stop closes the listeners. The OS setting is left as it is: a stopped
// agent with the OS still pointed at 127.0.0.1 fails closed (no DNS)
// rather than open; REMOVE_DNS_FILTER undoes it.
func (m *Module) Stop(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.started = false
	if m.cancel != nil {
		m.cancel()
	}
	m.res.stop()
	m.sni.stop()
	m.listen = ""
	return nil
}

// ApplyPolicy takes the `webfilter` section; an invalid one is refused and
// the previous stays.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	c, err := parseConfig(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = c
	if m.started {
		m.loadIndicatorsLocked()
		m.reconfigureLocked()
	}
	return nil
}

// Addresses returns the bound DNS and SNI proxy addresses (tests).
func (m *Module) Addresses() (dns, sni string) {
	return m.res.addr(), m.sni.addr()
}

func (m *Module) engineLocked() *engine {
	c := m.cfg
	return &engine{allow: c.allow, block: c.block, blocked: c.blocked, cats: m.cats, safe: c.cfg.SafeSearch, ti: m.indicatorsForEngineLocked()}
}

func (m *Module) reconfigureLocked() {
	c := m.cfg
	m.res.cfg.Store(c)
	m.res.eng.Store(m.engineLocked())
	if !c.cfg.Enabled {
		m.res.stop()
		m.sni.stop()
		m.listen = ""
		m.setHealthLocked(module.Disabled, "disabled by policy")
		return
	}
	var problems []string
	if m.listen != c.cfg.Listen || m.res.addr() == "" {
		m.res.stop()
		m.listen = ""
		if err := m.res.start(c.cfg.Listen); err != nil {
			problems = append(problems, "dns listen: "+err.Error())
		} else {
			m.listen = c.cfg.Listen
		}
	}
	if c.cfg.SNI.Enabled {
		if err := m.sni.ensure(c.cfg.SNI.Listen); err != nil {
			problems = append(problems, "sni listen: "+err.Error())
		}
	} else {
		m.sni.stop()
	}
	m.refreshHealthLocked(problems...)
}

func (m *Module) refreshHealthLocked(problems ...string) {
	if !m.cfg.cfg.Enabled {
		return
	}
	switch {
	case len(problems) > 0:
		m.setHealthLocked(module.Failed, problems[0])
	case m.upFail > 0:
		m.setHealthLocked(module.Degraded, "upstream resolvers failing: "+m.lastErr)
	case m.catErr != "":
		m.setHealthLocked(module.Degraded, "web categories refused: "+m.catErr)
	case m.tiErr != "":
		m.setHealthLocked(module.Degraded, "indicator set refused: "+m.tiErr)
	default:
		detail := fmt.Sprintf("dns %s", m.res.addr())
		if m.cats != nil {
			detail += fmt.Sprintf("; web_categories:%s (%d entries)", m.cats.version, m.cats.count)
		} else if len(m.cfg.blocked) > 0 {
			detail += "; no category list installed (categories not enforced)"
		}
		if a := m.sni.addr(); a != "" {
			detail += "; sni " + a
		}
		if s := m.tiSet; s != nil {
			detail += "; " + s.Summary() + " domain layer " + s.Layers.Domain.Mode
		}
		m.setHealthLocked(module.Healthy, detail)
	}
}

// loadCategoriesLocked reads the signed category artefact. A list that
// fails to verify or parse is refused and the previous one kept.
func (m *Module) loadCategoriesLocked() {
	va, ok := m.rt.(module.VerifiedArtefacts)
	if !ok {
		return
	}
	data, version, err := va.ReadVerifiedArtefact(module.ArtefactWebCategories)
	switch {
	case errors.Is(err, module.ErrNoArtefact):
		m.catErr = ""
		return
	case err != nil:
		m.catErr = err.Error()
		return
	}
	if m.cats != nil && m.cats.version == version {
		m.catErr = ""
		return
	}
	c, err := parseCategories(data, version)
	if err != nil {
		m.catErr = err.Error()
		return
	}
	m.cats, m.catErr = c, ""
	m.rt.Logger().Printf("web categories %s loaded: %d entries", version, c.count)
}

func (m *Module) pollCategories() {
	t := time.NewTicker(categoryPoll)
	defer t.Stop()
	for {
		m.mu.Lock()
		ctx := m.ctx
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.mu.Lock()
		m.loadCategoriesLocked()
		m.loadIndicatorsLocked()
		m.res.eng.Store(m.engineLocked())
		m.refreshHealthLocked()
		m.mu.Unlock()
	}
}

// ReloadCategories re-reads the category artefact now (tests, and the
// policy refresh path).
func (m *Module) ReloadCategories() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadCategoriesLocked()
	m.loadIndicatorsLocked()
	m.res.eng.Store(m.engineLocked())
	m.refreshHealthLocked()
}

// report turns one resolver outcome into health and events.
func (m *Module) report(o outcome) {
	m.mu.Lock()
	if o.upstream != nil {
		m.upFail++
		m.lastErr = o.upstream.Error()
	} else if !o.blocked {
		m.upFail, m.lastErr = 0, ""
	}
	m.refreshHealthLocked()
	logQ := m.cfg.cfg.LogQueries
	rt := m.rt
	m.mu.Unlock()
	if rt == nil {
		return
	}
	if o.blocked || o.verdict.audit {
		m.emitBlock("dns", o.name, o.verdict, map[string]interface{}{"qtype": qtypeName(o.qtype)})
	}
	if logQ == "all" || (logQ == "blocked" && o.blocked) {
		raw := map[string]interface{}{"qtype": qtypeName(o.qtype), "rcode": o.rcode, "blocked": o.blocked, "transport": "udp"}
		if o.tcp {
			raw["transport"] = "tcp"
		}
		if o.safe != "" {
			raw["safe_search"] = o.safe
		}
		if o.upstream != nil {
			raw["upstream_error"] = o.upstream.Error()
		}
		status := events.RespAllowed
		if o.blocked {
			status = events.RespBlocked
		}
		_ = rt.Emit(events.Event{Type: events.DNSQuery, Severity: events.SevInfo, OccurredAt: m.now().UTC(),
			Network: &events.Network{Protocol: "dns", Direction: "outbound", Domain: o.name}, ResponseStatus: status, Raw: raw})
	}
}

// emitBlock sends web_block at most once per name and reason per minute.
func (m *Module) emitBlock(method, name string, v verdict, extra map[string]interface{}) {
	key := method + "|" + v.reason + "|" + name
	m.mu.Lock()
	now := m.now()
	if t, ok := m.dedupe[key]; ok && now.Sub(t) < time.Minute {
		m.mu.Unlock()
		return
	}
	m.dedupe[key] = now
	if len(m.dedupe) > 10000 {
		for k, t := range m.dedupe {
			if now.Sub(t) >= time.Minute {
				delete(m.dedupe, k)
			}
		}
	}
	rt := m.rt
	m.mu.Unlock()
	sev := events.SevLow
	switch v.category {
	case "malware", "phishing", "command_and_control", "cryptomining":
		sev = events.SevMedium
	}
	raw := map[string]interface{}{"method": method, "reason": v.reason, "match": v.match}
	if v.category != "" {
		raw["category"] = v.category
	}
	for k, x := range extra {
		raw[k] = x
	}
	status := events.RespBlocked
	if tsev, tstatus := tiRaw(v, raw); tstatus != "" {
		sev, status = tsev, tstatus
	}
	proto := "dns"
	if method != "dns" {
		proto = "tls"
	}
	_ = rt.Emit(events.Event{Type: events.WebBlock, Severity: sev, OccurredAt: now.UTC(),
		Network:        &events.Network{Protocol: proto, Direction: "outbound", Domain: name},
		ResponseStatus: status, Raw: raw})
}

func qtypeName(t uint16) string {
	switch t {
	case typeA:
		return "A"
	case typeAAAA:
		return "AAAA"
	case typeCNAME:
		return "CNAME"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	}
	return fmt.Sprintf("TYPE%d", t)
}

// Execute runs APPLY_DNS_FILTER and REMOVE_DNS_FILTER.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	m.mu.Lock()
	cfg, rt := m.cfg, m.rt
	listening := m.res.addr() != ""
	m.mu.Unlock()
	dir := ""
	if rt != nil {
		dir = rt.StateDir()
	}
	switch c.Type {
	case command.ApplyDNSFilter:
		// Fail closed: never point the OS at a resolver that is not running.
		if !cfg.cfg.Enabled || !listening {
			return command.Result{Status: command.Failed, Detail: "the webfilter resolver is not running (enable it by policy first)"}
		}
		detail, err := m.sysApply(ctx, cfg.listenAddr(), dir)
		if err != nil {
			return command.Result{Status: command.Failed, Detail: err.Error()}
		}
		return command.Result{Status: command.Succeeded, Detail: detail}
	case command.RemoveDNSFilter:
		detail, err := m.sysClear(ctx, dir)
		if err != nil {
			return command.Result{Status: command.Failed, Detail: err.Error()}
		}
		return command.Result{Status: command.Succeeded, Detail: detail}
	}
	return command.Result{Status: command.Rejected, Detail: "not a webfilter command"}
}
