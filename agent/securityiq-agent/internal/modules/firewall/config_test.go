package firewall

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

const docExample = `{
  "enabled": true,
  "mode": "enforce",
  "default_inbound": "block",
  "rollback_window": "5m",
  "unreachable_grace": "90s",
  "log_blocked": true,
  "log_rate_per_second": 5,
  "groups": [
    {"id": "smb-admin-only", "name": "Block inbound SMB from non-admin subnets", "rules": [
      {"id": "smb-admins", "direction": "inbound", "action": "allow", "protocol": "tcp",
       "local_ports": ["445"], "remote_addresses": ["10.20.0.0/24"]},
      {"id": "smb-others", "direction": "inbound", "action": "block", "protocol": "tcp", "local_ports": [445]}
    ]},
    {"id": "rdp-jump-only", "name": "Block RDP except jump hosts", "rules": [
      {"id": "rdp-jump", "direction": "inbound", "action": "allow", "protocol": "tcp",
       "local_ports": ["3389"], "remote_addresses": ["10.30.1.10", "10.30.1.11", "fd00::10"]},
      {"id": "rdp-others", "direction": "inbound", "action": "block", "protocol": "tcp", "local_ports": ["3389"]}
    ]}
  ],
  "rules": [
    {"id": "no-telnet-out", "name": "No outbound telnet", "direction": "outbound", "action": "block",
     "protocol": "tcp", "remote_ports": ["23", "2300-2400"]}
  ]
}`

var cp = []netip.AddrPort{netip.MustParseAddrPort("10.200.1.1:8443")}

func mustPolicy(t *testing.T, s string) *policy {
	t.Helper()
	p, err := parsePolicy([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseDocExample(t *testing.T) {
	p := mustPolicy(t, docExample)
	if !p.Enabled || p.Audit || !p.DefaultBlock || len(p.Rules) != 5 || p.Total != 5 || p.LogRate != 5 {
		t.Fatalf("%+v", p)
	}
	order := []string{"smb-admins", "smb-others", "rdp-jump", "rdp-others", "no-telnet-out"}
	for i, r := range p.Rules {
		if r.ID != order[i] {
			t.Errorf("rule %d is %s, want %s", i, r.ID, order[i])
		}
	}
	if p.Rules[1].Local[0] != (portRange{445, 445}) || p.Rules[4].Remote[1] != (portRange{2300, 2400}) {
		t.Errorf("ports: %+v %+v", p.Rules[1].Local, p.Rules[4].Remote)
	}
	if p.Hash != sectionHash([]byte(docExample)) || len(p.Hash) != 64 {
		t.Error("hash is not the SHA-256 of the exact bytes")
	}
}

func TestParseDefaults(t *testing.T) {
	p := mustPolicy(t, `{"enabled": true}`)
	if !p.Audit || p.DefaultBlock || p.Window != defaultWindow || p.Grace != defaultGrace || !p.LogBlocked {
		t.Fatalf("defaults: %+v", p)
	}
	for _, s := range []string{"", "null"} {
		p := mustPolicy(t, s)
		if p.Enabled {
			t.Errorf("%q enabled", s)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	rule := func(extra string) string {
		return `{"enabled": true, "rules": [{"id": "r1", "direction": "inbound", "action": "block"` + extra + `}]}`
	}
	cases := map[string]string{
		"unknown top key":       `{"enabled": true, "script": "rm -rf /"}`,
		"unknown rule key":      rule(`, "command": "x"`),
		"bad mode":              `{"enabled": true, "mode": "learn"}`,
		"bad default":           `{"enabled": true, "default_inbound": "deny"}`,
		"window too short":      `{"enabled": true, "rollback_window": "10s"}`,
		"grace >= window":       `{"enabled": true, "rollback_window": "1m", "unreachable_grace": "1m"}`,
		"rate":                  `{"enabled": true, "log_rate_per_second": 1000}`,
		"bad id":                `{"enabled": true, "rules": [{"id": "R 1", "direction": "inbound", "action": "block"}]}`,
		"reserved id":           `{"enabled": true, "rules": [{"id": "default_inbound", "direction": "inbound", "action": "block"}]}`,
		"duplicate id":          `{"enabled": true, "groups": [{"id": "g", "rules": [{"id": "r1", "direction": "inbound", "action": "block"}]}], "rules": [{"id": "r1", "direction": "inbound", "action": "block"}]}`,
		"duplicate group":       `{"enabled": true, "groups": [{"id": "g", "rules": []}, {"id": "g", "rules": []}]}`,
		"direction":             `{"enabled": true, "rules": [{"id": "r1", "direction": "both", "action": "block"}]}`,
		"action":                `{"enabled": true, "rules": [{"id": "r1", "direction": "inbound", "action": "reject"}]}`,
		"protocol":              rule(`, "protocol": "sctp"`),
		"ports without proto":   rule(`, "local_ports": ["22"]`),
		"port zero":             rule(`, "protocol": "tcp", "local_ports": ["0"]`),
		"port range backwards":  rule(`, "protocol": "tcp", "local_ports": ["90-80"]`),
		"port too big":          rule(`, "protocol": "tcp", "local_ports": [70000]`),
		"port junk":             rule(`, "protocol": "tcp", "local_ports": ["22; rm"]`),
		"address /0":            rule(`, "remote_addresses": ["0.0.0.0/0"]`),
		"address v6 /0":         rule(`, "remote_addresses": ["::/0"]`),
		"address name":          rule(`, "remote_addresses": ["evil.example"]`),
		"address zone":          rule(`, "remote_addresses": ["fe80::1%eth0"]`),
		"icmp v6 only":          rule(`, "protocol": "icmp", "remote_addresses": ["fd00::1"]`),
		"app empty":             rule(`, "application": {}`),
		"app relative":          rule(`, "application": {"path": "bin/x"}`),
		"app unc":               rule(`, "application": {"path": "\\\\server\\share\\x.exe"}`),
		"app dotdot":            rule(`, "application": {"path": "C:\\a\\..\\x.exe"}`),
		"publisher outer space": rule(`, "application": {"publisher": " Evil"}`),
		"profile":               rule(`, "profiles": ["home"]`),
		"name control":          rule(`, "name": "a\u0007b"`),
		"trailing data":         `{"enabled": true} {"enabled": false}`,
	}
	for name, s := range cases {
		if _, err := parsePolicy([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var b strings.Builder
	b.WriteString(`{"enabled": true, "rules": [`)
	for i := 0; i <= maxRules; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"id": "r` + itoa(i) + `", "direction": "inbound", "action": "block"}`)
	}
	b.WriteString("]}")
	if _, err := parsePolicy([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "at most 512 rules") {
		t.Errorf("rule limit: %v", err)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestDisabledRulesAndGroups(t *testing.T) {
	p := mustPolicy(t, `{"enabled": true, "groups": [{"id": "g", "enabled": false, "rules": [
	  {"id": "a", "direction": "inbound", "action": "block"}]}],
	  "rules": [{"id": "b", "enabled": false, "direction": "inbound", "action": "block"},
	            {"id": "c", "direction": "inbound", "action": "block"}]}`)
	if len(p.Rules) != 1 || p.Rules[0].ID != "c" || p.Total != 3 {
		t.Fatalf("%+v", p.Rules)
	}
}

func TestEffectiveRulesPerOS(t *testing.T) {
	p := mustPolicy(t, `{"enabled": true, "rules": [
	  {"id": "app", "direction": "outbound", "action": "block", "application": {"path": "C:\\Tools\\x.exe"}},
	  {"id": "pub", "direction": "outbound", "action": "block", "application": {"publisher": "Example Corp"}},
	  {"id": "pub-allow", "direction": "inbound", "action": "allow", "profiles": ["domain"]},
	  {"id": "pub-block", "direction": "inbound", "action": "block", "profiles": ["public"]}]}`)
	win, wskip := effectiveRules("windows", p.Rules)
	if len(win) != 3 || len(wskip) != 1 || wskip[0].ID != "pub" {
		t.Errorf("windows: %v skipped %v", ids(win), wskip)
	}
	if win[2].Profiles != profPublic {
		t.Error("windows keeps profiles")
	}
	lin, lskip := effectiveRules("linux", p.Rules)
	if len(lin) != 1 || lin[0].ID != "pub-block" || lin[0].Profiles != profAll || len(lskip) != 3 {
		t.Errorf("linux: %v skipped %v", ids(lin), lskip)
	}
}

func ids(rs []cRule) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.ID)
	}
	return out
}

func TestControlPlaneProtection(t *testing.T) {
	refused := map[string]string{
		"block all outbound":  `{"id": "x", "direction": "outbound", "action": "block"}`,
		"block cp host":       `{"id": "x", "direction": "outbound", "action": "block", "remote_addresses": ["10.200.1.1"]}`,
		"block cp subnet tcp": `{"id": "x", "direction": "outbound", "action": "block", "protocol": "tcp", "remote_addresses": ["10.200.1.0/24"]}`,
		"block cp port":       `{"id": "x", "direction": "outbound", "action": "block", "protocol": "tcp", "remote_ports": ["8000-9000"]}`,
		"block agent app":     `{"id": "x", "direction": "outbound", "action": "block", "application": {"path": "/opt/siq/agent"}}`,
	}
	for name, r := range refused {
		p := mustPolicy(t, `{"enabled": true, "rules": [`+r+`]}`)
		err := checkControlPlane(p.Rules, cp, "/opt/siq/agent", "linux")
		if err == nil || !strings.Contains(err.Error(), `rule "x" would block the control-plane connection to 10.200.1.1:8443`) {
			t.Errorf("%s: %v", name, err)
		}
	}
	allowed := map[string]string{
		"udp only":      `{"id": "x", "direction": "outbound", "action": "block", "protocol": "udp"}`,
		"other port":    `{"id": "x", "direction": "outbound", "action": "block", "protocol": "tcp", "remote_ports": ["23"]}`,
		"other host":    `{"id": "x", "direction": "outbound", "action": "block", "remote_addresses": ["10.200.2.0/24"]}`,
		"inbound":       `{"id": "x", "direction": "inbound", "action": "block"}`,
		"allow":         `{"id": "x", "direction": "outbound", "action": "allow"}`,
		"other program": `{"id": "x", "direction": "outbound", "action": "block", "application": {"path": "/usr/bin/curl"}}`,
	}
	for name, r := range allowed {
		p := mustPolicy(t, `{"enabled": true, "rules": [`+r+`]}`)
		if err := checkControlPlane(p.Rules, cp, "/opt/siq/agent", "linux"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMatchFirstWins(t *testing.T) {
	p := mustPolicy(t, docExample)
	r, ok := match(p.Rules, true, "tcp", netip.MustParseAddr("10.20.0.7"), 50000, 445, "", "linux")
	if !ok || r.ID != "smb-admins" {
		t.Errorf("admin SMB: %v %v", r.ID, ok)
	}
	r, ok = match(p.Rules, true, "tcp", netip.MustParseAddr("10.99.0.7"), 50000, 445, "", "linux")
	if !ok || r.ID != "smb-others" {
		t.Errorf("other SMB: %v %v", r.ID, ok)
	}
	if _, ok := match(p.Rules, true, "tcp", netip.MustParseAddr("10.99.0.7"), 50000, 8080, "", "linux"); ok {
		t.Error("8080 matched")
	}
}

func TestNftRuleset(t *testing.T) {
	p := mustPolicy(t, docExample)
	got, err := nftRuleset(p, p.Rules, cp)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"table inet securityiq_firewall\ndelete table inet securityiq_firewall\ntable inet securityiq_firewall {",
		"type filter hook input priority -5; policy accept;",
		"type filter hook output priority -5; policy accept;",
		"ct state established,related accept",
		`ip daddr 10.200.1.1 tcp dport 8443 accept comment "securityiq control plane"`,
		"ip saddr 10.20.0.0/24 meta l4proto tcp tcp dport 445 accept",
		`meta l4proto tcp tcp dport 445 limit rate 5/second burst 10 packets log group 7713 prefix "siqfw:e:smb-others"`,
		"meta l4proto tcp tcp dport 445 drop",
		"ip saddr { 10.30.1.10, 10.30.1.11 } meta l4proto tcp tcp dport 3389 accept",
		"ip6 saddr fd00::10 meta l4proto tcp tcp dport 3389 accept",
		"meta l4proto tcp tcp dport { 23, 2300-2400 } drop",
		`limit rate 5/second burst 10 packets log group 7713 prefix "siqfw:e:default_inbound"`,
	}
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in\n%s", w, got)
		}
	}
	// Order: the admin allow precedes the SMB block; the control-plane
	// permit precedes every managed outbound rule; default block is last.
	if strings.Index(got, "10.20.0.0/24") > strings.Index(got, "tcp dport 445 drop") {
		t.Error("allow after block")
	}
	if strings.Index(got, "securityiq control plane") > strings.Index(got, "tcp dport { 23, 2300-2400 } drop") {
		t.Error("control-plane permit after a managed rule")
	}
	in := got[strings.Index(got, "chain input"):strings.Index(got, "chain output")]
	if !strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(in), "}")), "drop") {
		t.Errorf("input chain does not end with the default drop:\n%s", in)
	}
	audit := mustPolicy(t, strings.Replace(docExample, `"enforce"`, `"audit"`, 1))
	got, _ = nftRuleset(audit, audit.Rules, cp)
	if strings.Contains(got, " drop") || !strings.Contains(got, `prefix "siqfw:a:smb-others"`) {
		t.Errorf("audit mode drops or lacks audit logs:\n%s", got)
	}
	if _, err := nftRuleset(p, p.Rules, nil); err == nil {
		t.Error("no control plane accepted")
	}
}

func TestNftFingerprint(t *testing.T) {
	a := []byte(`{"nftables":[{"metainfo":{"version":"1.0"}},{"rule":{"handle":4,"expr":[{"counter":{"packets":1,"bytes":60}},{"drop":null}]}}]}`)
	b := []byte(`{"nftables":[{"metainfo":{"version":"1.0.2"}},{"rule":{"handle":9,"expr":[{"counter":{"packets":7,"bytes":900}},{"drop":null}]}}]}`)
	c := []byte(`{"nftables":[{"rule":{"handle":9,"expr":[{"accept":null}]}}]}`)
	fa, _ := nftFingerprint(a)
	fb, _ := nftFingerprint(b)
	fc, _ := nftFingerprint(c)
	if fa != fb || fa == fc {
		t.Errorf("fingerprints: %s %s %s", fa, fb, fc)
	}
}

func TestPfRules(t *testing.T) {
	p := mustPolicy(t, docExample)
	got, err := pfRules(p, p.Rules, cp)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		"pass out all keep state\n",
		"pass out quick inet proto tcp from any to 10.200.1.1 port 8443 keep state\n",
		"pass in quick inet proto tcp from 10.20.0.0/24 to any port 445 keep state\n",
		"block drop in log quick proto tcp from any to any port 445\n",
		"pass in quick inet6 proto tcp from fd00::10 to any port 3389 keep state\n",
		"block drop out log quick proto tcp from any to any port { 23, 2300:2400 }\n",
		"block drop in log quick all\n",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in\n%s", w, got)
		}
	}
	audit := mustPolicy(t, strings.Replace(docExample, `"enforce"`, `"audit"`, 1))
	got, _ = pfRules(audit, audit.Rules, cp)
	if strings.Contains(got, "block") || strings.Contains(got, "quick") {
		t.Errorf("audit anchor blocks:\n%s", got)
	}
	// Reverse order: the first policy rule is written last (pf last match).
	if strings.Index(got, "from 10.20.0.0/24") < strings.Index(got, "pass in log proto tcp from any to any port 445") {
		t.Errorf("audit order:\n%s", got)
	}
}

type fakeEngine struct {
	filters  map[wfp.GUID]fwFilter
	staged   map[wfp.GUID]fwFilter
	inTx     bool
	failAdd  int // fail the n-th AddFilter (1-based)
	adds     int
	apps     map[string][]byte
	aborted  int
	provider bool
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{filters: map[wfp.GUID]fwFilter{}, apps: map[string][]byte{}}
}

func (e *fakeEngine) Begin() error {
	e.inTx = true
	e.staged = map[wfp.GUID]fwFilter{}
	for k, v := range e.filters {
		e.staged[k] = v
	}
	return nil
}
func (e *fakeEngine) Commit() error { e.filters, e.inTx = e.staged, false; return nil }
func (e *fakeEngine) Abort() error  { e.inTx = false; e.aborted++; return nil }
func (e *fakeEngine) Close() error  { return nil }
func (e *fakeEngine) EnsureProviderAndSubLayer() error {
	e.provider = true
	return nil
}
func (e *fakeEngine) AddFilter(k wfp.GUID, f fwFilter, apps map[string][]byte) error {
	e.adds++
	if e.adds == e.failAdd {
		return errors.New("FwpmFilterAdd0: 0x80320017")
	}
	for _, c := range f.Conds {
		if c.Field == fAppID && apps[c.AppPath] == nil {
			return errors.New("no app id")
		}
	}
	e.staged[k] = f
	return nil
}
func (e *fakeEngine) DeleteFilter(k wfp.GUID) error {
	if _, ok := e.staged[k]; !ok {
		return errWFPNotFound
	}
	delete(e.staged, k)
	return nil
}
func (e *fakeEngine) FilterExists(k wfp.GUID) (bool, error) { _, ok := e.filters[k]; return ok, nil }
func (e *fakeEngine) RemoveProviderAndSubLayer() error      { e.provider = false; return nil }
func (e *fakeEngine) AppID(path string) ([]byte, error) {
	if id, ok := e.apps[path]; ok {
		return id, nil
	}
	return nil, errors.New("not found")
}

func TestWFPPlanAndTransaction(t *testing.T) {
	p := mustPolicy(t, `{"enabled": true, "mode": "enforce", "default_inbound": "block", "rules": [
	  {"id": "rdp-jump", "direction": "inbound", "action": "allow", "protocol": "tcp", "local_ports": ["3389"], "remote_addresses": ["10.30.1.10"], "profiles": ["domain", "private"]},
	  {"id": "rdp-others", "direction": "inbound", "action": "block", "protocol": "tcp", "local_ports": ["3389", "5000-5010"]},
	  {"id": "tool", "direction": "outbound", "action": "block", "application": {"path": "C:\\Tools\\x.exe"}},
	  {"id": "gone", "direction": "outbound", "action": "block", "application": {"path": "C:\\Missing\\y.exe"}}]}`)
	plan, err := wfpPlan(p, p.Rules, cp)
	if err != nil {
		t.Fatal(err)
	}
	byRule := map[string][]fwFilter{}
	for _, f := range plan {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}
	jump := byRule["rdp-jump"]
	if len(jump) != 1 || jump[0].Layer != layerRecv4 || jump[0].Action != actPermit {
		t.Fatalf("rdp-jump filters: %+v", jump)
	}
	prof := 0
	for _, c := range jump[0].Conds {
		if c.Field == fProfile {
			prof++
		}
	}
	if prof != 2 {
		t.Errorf("profile conditions %d", prof)
	}
	others := byRule["rdp-others"]
	if len(others) != 2 || others[0].Weight >= jump[0].Weight {
		t.Errorf("rdp-others: %d filters, weight %d vs allow %d", len(others), others[0].Weight, jump[0].Weight)
	}
	var rng bool
	for _, c := range others[0].Conds {
		rng = rng || (c.Match == matchRange && c.Lo == 5000 && c.Hi == 5010)
	}
	if !rng {
		t.Error("port range condition missing")
	}
	if d := byRule[defaultInboundID]; len(d) != 2 || d[0].Weight != weightDefault {
		t.Errorf("default inbound: %+v", d)
	}
	var cpPermit bool
	for _, f := range plan {
		if strings.HasPrefix(f.Name, "permit control plane 10.200.1.1:8443") && f.Weight > weightRules+1000 {
			cpPermit = true
		}
	}
	if !cpPermit {
		t.Error("no control-plane permit above the managed rules")
	}

	eng := newFakeEngine()
	eng.apps[`C:\Tools\x.exe`] = []byte{'x', 0, 0, 0}
	keys, skip, err := wfpApply(eng, plan, nil)
	if err != nil || len(skip) != 1 || skip[0].ID != "gone" || len(keys) != len(plan)-2 || len(eng.filters) != len(keys) {
		t.Fatalf("apply: %v skip %v keys %d plan %d", err, skip, len(keys), len(plan))
	}
	// A failing second apply aborts and leaves the first rule set in force.
	eng.failAdd = eng.adds + 3
	if _, _, err := wfpApply(eng, plan, keys); err == nil || eng.aborted != 1 {
		t.Fatalf("failed apply: %v aborted %d", err, eng.aborted)
	}
	for _, k := range keys {
		if _, ok := eng.filters[k]; !ok {
			t.Fatal("previous filters lost after an aborted apply")
		}
	}
	if d, _ := wfpDrift(eng, keys); d != "" {
		t.Errorf("drift %q", d)
	}
	delete(eng.filters, keys[0])
	if d, _ := wfpDrift(eng, keys); !strings.Contains(d, "1 of") {
		t.Errorf("drift %q", d)
	}
	if err := wfpRemove(eng, keys); err != nil || len(eng.filters) != 0 || eng.provider {
		t.Errorf("remove: %v %d", err, len(eng.filters))
	}
	audit := mustPolicy(t, `{"enabled": true, "rules": [{"id": "a", "direction": "inbound", "action": "block"}]}`)
	if plan, _ := wfpPlan(audit, audit.Rules, cp); len(plan) != 0 {
		t.Error("audit mode adds WFP filters")
	}
}

func nlmsg(typ uint16, body []byte) []byte {
	ne := binary.NativeEndian
	h := make([]byte, 16)
	ne.PutUint32(h[0:4], uint32(16+len(body)))
	ne.PutUint16(h[4:6], typ)
	out := append(h, body...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return out
}

func TestParseNflog(t *testing.T) {
	ip := make([]byte, 40)
	ip[0] = 0x45
	ip[9] = ipProtoTCP
	copy(ip[12:16], []byte{10, 9, 9, 9})
	copy(ip[16:20], []byte{10, 200, 1, 2})
	binary.BigEndian.PutUint16(ip[20:22], 51000)
	binary.BigEndian.PutUint16(ip[22:24], 445)
	var attrs []byte
	attrs = nlAttr(attrs, nfulaPacketHdr, []byte{0x08, 0x00, nfInetLocalIn, 0})
	attrs = nlAttr(attrs, nfulaPrefix, append([]byte("siqfw:e:smb-others"), 0))
	attrs = nlAttr(attrs, nfulaPayload, ip)
	msg := nlmsg(nfnlSubsysULOG<<8|nfulnlMsgPacket, append([]byte{2, 0, 0x1e, 0x21}, attrs...))
	foreign := nlmsg(nfnlSubsysULOG<<8|nfulnlMsgPacket, append([]byte{2, 0, 0, 0},
		nlAttr(nlAttr(nlAttr(nil, nfulaPacketHdr, []byte{8, 0, 1, 0}), nfulaPrefix, []byte("other\x00")), nfulaPayload, ip)...))
	evs := parseNflog(append(append(msg, foreign...), 0xff, 0xff))
	if len(evs) != 1 {
		t.Fatalf("%d events", len(evs))
	}
	e := evs[0]
	if !e.Inbound || e.Proto != "tcp" || e.Src.String() != "10.9.9.9" || e.DstPort != 445 || e.SrcPort != 51000 || e.Prefix != "siqfw:e:smb-others" {
		t.Errorf("%+v", e)
	}
	// Truncated and garbage input never panics.
	for i := 0; i < len(msg); i++ {
		_ = parseNflog(msg[:i])
	}
	cfg := nflogConfigMsg(7, 0, nflogGroup, nlAttr(nil, nfulaCfgCmd, []byte{nfulnlCfgCmdBind}))
	if binary.NativeEndian.Uint16(cfg[4:6]) != 0x0401 || cfg[18] != byte(nflogGroup>>8) || cfg[19] != byte(nflogGroup&0xff) {
		t.Errorf("config message % x", cfg)
	}
	ack := make([]byte, 36)
	binary.NativeEndian.PutUint32(ack[0:4], 36)
	binary.NativeEndian.PutUint16(ack[4:6], nlmsgError)
	binary.NativeEndian.PutUint32(ack[8:12], 7)
	if code, ok := nlAckError(ack, 7); !ok || code != 0 {
		t.Errorf("ack %d %v", code, ok)
	}
}
