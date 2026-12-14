package webfilter

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// fakeUpstream answers A queries: names under cloak.test with a CNAME to
// tracker.ads.test plus an address, forcesafesearch.google.com with
// 216.239.38.120, everything else with 192.0.2.1. AAAA gets 2001:db8::1.
type fakeUpstream struct {
	addr    string
	mu      sync.Mutex
	queries []string
	pc      net.PacketConn
	tl      net.Listener
}

func (f *fakeUpstream) answer(m []byte) []byte {
	q, err := readQuestion(m)
	if err != nil {
		return nil
	}
	f.mu.Lock()
	f.queries = append(f.queries, q.name)
	f.mu.Unlock()
	if q.qtype == typeAAAA {
		a := netip.MustParseAddr("2001:db8::1").As16()
		return appendRR(reply(m, q, rcodeOK, 1), typeAAAA, 300, a[:])
	}
	if q.qtype != typeA {
		return reply(m, q, rcodeOK, 0)
	}
	ip := netip.MustParseAddr("192.0.2.1")
	if q.name == "forcesafesearch.google.com" {
		ip = netip.MustParseAddr("216.239.38.120")
	}
	a := ip.As4()
	if strings.HasSuffix(q.name, "cloak.test") {
		out := appendRR(reply(m, q, rcodeOK, 2), typeCNAME, 300, writeName(nil, "tracker.ads.test"))
		return appendNamedRR(out, "tracker.ads.test", typeA, 300, a[:])
	}
	return appendRR(reply(m, q, rcodeOK, 1), typeA, 300, a[:])
}

func newUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{addr: pc.LocalAddr().String(), pc: pc, tl: tl}
	t.Cleanup(func() { pc.Close(); tl.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := f.answer(append([]byte(nil), buf[:n]...)); out != nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				m, err := readTCPMsg(c)
				if err == nil {
					_ = writeTCPMsg(c, f.answer(m))
				}
			}(c)
		}
	}()
	return f
}

// deadAddr is a UDP port nobody answers on.
func deadAddr(t *testing.T) string {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	a := pc.LocalAddr().String()
	pc.Close()
	return a
}

type env struct {
	t   *testing.T
	m   *Module
	rt  *moduletest.Runtime
	up  *fakeUpstream
	dns string
}

func start(t *testing.T, policy map[string]interface{}, arts map[string]moduletest.Artefact) *env {
	t.Helper()
	up := newUpstream(t)
	p := map[string]interface{}{"enabled": true, "listen": "127.0.0.1:0", "upstreams": []string{up.addr},
		"upstream_timeout": "300ms", "sni": map[string]interface{}{"listen": "127.0.0.1:0"}}
	for k, v := range policy {
		p[k] = v
	}
	if ups, ok := policy["upstreams"].([]string); ok {
		p["upstreams"] = append(ups, up.addr)
	}
	raw, _ := json.Marshal(p)
	m := New()
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name, Artefacts: arts}
	if err := m.ApplyPolicy(raw); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	dns, _ := m.Addresses()
	if dns == "" {
		t.Fatalf("resolver not listening: %+v", m.Health())
	}
	return &env{t: t, m: m, rt: rt, up: up, dns: dns}
}

func (e *env) query(name string, qtype uint16, tcp bool) ([]byte, []record) {
	e.t.Helper()
	q := buildQuery(0x4242, name, qtype)
	resp, err := exchangeOne(e.dns, q, tcp, 5*time.Second)
	if err != nil {
		e.t.Fatalf("query %s: %v", name, err)
	}
	rrs, err := readAnswers(resp)
	if err != nil {
		e.t.Fatalf("answer for %s: %v", name, err)
	}
	return resp, rrs
}

func addrOf(rrs []record, typ uint16) string {
	for _, r := range rrs {
		if r.rtype == typ {
			a, _ := netip.AddrFromSlice(r.data)
			return a.String()
		}
	}
	return ""
}

func (e *env) blockEvent(name string) events.Event {
	e.t.Helper()
	for i := 0; i < 200; i++ {
		for _, ev := range e.rt.Events() {
			if ev.Type == events.WebBlock && ev.Network.Domain == name {
				return ev
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.t.Fatalf("no web_block for %s", name)
	return events.Event{}
}

func TestBlockAllowAndForward(t *testing.T) {
	e := start(t, map[string]interface{}{
		"block_domains": []string{"blocked.siq-test.example", "*.example.org"},
		"allow_domains": []string{"good.example.org"},
		"block_ipv4":    "10.99.0.1",
	}, nil)

	resp, rrs := e.query("www.blocked.siq-test.example", typeA, false)
	if h, _ := readHeader(resp); h.rcode() != rcodeOK || addrOf(rrs, typeA) != "10.99.0.1" {
		t.Fatalf("blocked A: rcode %d, %v", h.rcode(), rrs)
	}
	ev := e.blockEvent("www.blocked.siq-test.example")
	if ev.Raw["reason"] != ReasonBlockList || ev.Raw["method"] != "dns" || ev.Raw["match"] != "blocked.siq-test.example" ||
		ev.ResponseStatus != events.RespBlocked {
		t.Fatalf("web_block: %+v", ev)
	}
	_, rrs = e.query("blocked.siq-test.example", typeAAAA, false)
	if addrOf(rrs, typeAAAA) != "::" {
		t.Fatalf("blocked AAAA: %v", rrs)
	}
	resp, rrs = e.query("blocked.siq-test.example", 15, false)
	if h, _ := readHeader(resp); h.rcode() != rcodeOK || len(rrs) != 0 {
		t.Fatalf("blocked MX must be NODATA: %d %v", h.rcode(), rrs)
	}
	// Allow list wins over a blocked parent.
	if _, rrs = e.query("good.example.org", typeA, false); addrOf(rrs, typeA) != "192.0.2.1" {
		t.Fatalf("allow list: %v", rrs)
	}
	if _, rrs = e.query("bad.example.org", typeA, false); addrOf(rrs, typeA) != "10.99.0.1" {
		t.Fatalf("wildcard block: %v", rrs)
	}
	// Others are forwarded, over UDP and TCP.
	if _, rrs = e.query("intranet.example.com", typeA, false); addrOf(rrs, typeA) != "192.0.2.1" {
		t.Fatalf("forwarded: %v", rrs)
	}
	if _, rrs = e.query("intranet.example.com", typeA, true); addrOf(rrs, typeA) != "192.0.2.1" {
		t.Fatalf("forwarded over TCP: %v", rrs)
	}
	// "blocked" logging: a dns_query for the block, none for the forwards.
	var dq []events.Event
	for _, ev := range e.rt.Events() {
		if ev.Type == events.DNSQuery {
			dq = append(dq, ev)
		}
	}
	if len(dq) == 0 || dq[0].Raw["blocked"] != true {
		t.Fatalf("dns_query events: %+v", dq)
	}
	for _, ev := range dq {
		if ev.Raw["blocked"] != true {
			t.Fatalf("log_queries blocked logged a forward: %+v", ev)
		}
	}
	// One web_block per name and reason per minute.
	e.query("www.blocked.siq-test.example", typeA, false)
	n := 0
	for _, ev := range e.rt.Events() {
		if ev.Type == events.WebBlock && ev.Network.Domain == "www.blocked.siq-test.example" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d web_block events for one name in a minute", n)
	}
	for _, err := range e.rt.Invalid() {
		t.Errorf("invalid event: %v", err)
	}
	if h := e.m.Health(); h.State != module.Healthy {
		t.Fatalf("health %+v", h)
	}
}

func catArtefact(version string, cats map[string][]string) moduletest.Artefact {
	raw, _ := json.Marshal(map[string]interface{}{"format": CategoriesFormat, "version": version, "categories": cats})
	return moduletest.Artefact{Data: raw, Version: version}
}

func TestCategories(t *testing.T) {
	arts := map[string]moduletest.Artefact{
		module.ArtefactWebCategories: catArtefact("2026.12.14.1", map[string][]string{
			"gambling": {"casino.test"}, "news": {"news.test"}, "malware": {"evil.test"},
		}),
	}
	e := start(t, map[string]interface{}{"blocked_categories": []string{"gambling", "malware"}}, arts)
	if _, rrs := e.query("www.casino.test", typeA, false); addrOf(rrs, typeA) != "0.0.0.0" {
		t.Fatalf("category block: %v", rrs)
	}
	ev := e.blockEvent("www.casino.test")
	if ev.Raw["reason"] != ReasonCategory || ev.Raw["category"] != "gambling" || ev.Severity != events.SevLow {
		t.Fatalf("category event: %+v", ev.Raw)
	}
	e.query("evil.test", typeA, false)
	if ev := e.blockEvent("evil.test"); ev.Severity != events.SevMedium {
		t.Fatalf("malware severity %s", ev.Severity)
	}
	if _, rrs := e.query("news.test", typeA, false); addrOf(rrs, typeA) != "192.0.2.1" {
		t.Fatalf("unblocked category: %v", rrs)
	}
	if h := e.m.Health(); !strings.Contains(h.Detail, "web_categories:2026.12.14.1") {
		t.Fatalf("health detail: %+v", h)
	}
	// A list that fails to verify is refused; the previous stays in force.
	e.rt.Artefacts[module.ArtefactWebCategories] = moduletest.Artefact{Err: errors.New("signature does not verify")}
	e.m.ReloadCategories()
	if h := e.m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "signature") {
		t.Fatalf("refused list health: %+v", h)
	}
	if _, rrs := e.query("casino.test", typeA, false); addrOf(rrs, typeA) != "0.0.0.0" {
		t.Fatalf("previous list no longer applied: %v", rrs)
	}
	// A malformed list is refused too.
	e.rt.Artefacts[module.ArtefactWebCategories] = moduletest.Artefact{Data: []byte(`{"format":"x"}`), Version: "2026.12.14.2"}
	e.m.ReloadCategories()
	if _, rrs := e.query("casino.test", typeA, false); addrOf(rrs, typeA) != "0.0.0.0" {
		t.Fatalf("malformed list replaced the good one: %v", rrs)
	}
}

func TestSafeSearchCNAME(t *testing.T) {
	e := start(t, map[string]interface{}{"safe_search": true}, nil)
	_, rrs := e.query("www.google.com", typeA, false)
	if len(rrs) != 2 || rrs[0].rtype != typeCNAME || rrs[0].cname != "forcesafesearch.google.com" || rrs[0].name != "www.google.com" ||
		rrs[1].name != "forcesafesearch.google.com" || addrOf(rrs, typeA) != "216.239.38.120" {
		t.Fatalf("safe search answer: %+v", rrs)
	}
	for name, want := range map[string]string{
		"www.bing.com": "strict.bing.com", "www.youtube.com": "restrict.youtube.com", "duckduckgo.com": "safe.duckduckgo.com",
		"www.google.co.uk": "forcesafesearch.google.com",
	} {
		_, rrs := e.query(name, typeA, false)
		if len(rrs) == 0 || rrs[0].cname != want {
			t.Errorf("%s: %+v", name, rrs)
		}
	}
	// HTTPS records get the CNAME alone.
	if _, rrs := e.query("www.google.com", 65, false); len(rrs) != 1 || rrs[0].cname != "forcesafesearch.google.com" {
		t.Fatalf("HTTPS type: %+v", rrs)
	}
	if safeSearchTarget("mail.google.com") != "" || safeSearchTarget("google.evil.attacker.example") != "" ||
		safeSearchTarget("www.googleapis.com") != "" {
		t.Fatal("safe search rewrote a non-search host")
	}
	// Off: forwarded unchanged.
	e2 := start(t, nil, nil)
	if _, rrs := e2.query("www.google.com", typeA, false); len(rrs) != 1 || addrOf(rrs, typeA) != "192.0.2.1" {
		t.Fatalf("safe search off: %+v", rrs)
	}
}

func TestCNAMECloakingIsBlocked(t *testing.T) {
	e := start(t, map[string]interface{}{"block_domains": []string{"ads.test"}}, nil)
	if _, rrs := e.query("metrics.cloak.test", typeA, false); addrOf(rrs, typeA) != "0.0.0.0" {
		t.Fatalf("cloaked tracker: %+v", rrs)
	}
	if ev := e.blockEvent("metrics.cloak.test"); ev.Raw["reason"] != ReasonCNAME || ev.Raw["match"] != "tracker.ads.test" {
		t.Fatalf("cname event: %+v", ev.Raw)
	}
}

func TestUpstreamFailure(t *testing.T) {
	// First upstream dead, second answers: fallback.
	e := start(t, map[string]interface{}{"upstreams": []string{deadAddr(t)}}, nil)
	if _, rrs := e.query("a.example.com", typeA, false); addrOf(rrs, typeA) != "192.0.2.1" {
		t.Fatalf("fallback to the second upstream: %+v", rrs)
	}
	// Every upstream dead: SERVFAIL and degraded; a blocked name still answers.
	raw, _ := json.Marshal(map[string]interface{}{"enabled": true, "listen": "127.0.0.1:0", "upstreams": []string{deadAddr(t)},
		"upstream_timeout": "200ms", "block_domains": []string{"blocked.test"}})
	m := New()
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	_ = m.ApplyPolicy(raw)
	_ = m.Start(context.Background(), rt)
	defer m.Stop(context.Background())
	dns, _ := m.Addresses()
	e2 := &env{t: t, m: m, rt: rt, dns: dns}
	resp, _ := e2.query("a.example.com", typeA, false)
	if h, _ := readHeader(resp); h.rcode() != rcodeServFail || binary.BigEndian.Uint16(resp) != 0x4242 {
		t.Fatalf("all upstreams down: rcode %d", h.rcode())
	}
	if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "upstream") {
		t.Fatalf("health %+v", h)
	}
	if _, rrs := e2.query("blocked.test", typeA, false); addrOf(rrs, typeA) != "0.0.0.0" {
		t.Fatalf("blocking must not depend on the upstream: %+v", rrs)
	}
}

func TestMalformedQueries(t *testing.T) {
	e := start(t, nil, nil)
	// A query with two questions gets FORMERR.
	q := buildQuery(7, "a.test", typeA)
	binary.BigEndian.PutUint16(q[4:], 2)
	resp, err := exchangeOne(e.dns, q, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := readHeader(resp); h.rcode() != rcodeFormErr {
		t.Fatalf("rcode %d", h.rcode())
	}
	// A pointer loop is refused by the parser.
	loop := append(make([]byte, 12), 0xC0, 0x0C)
	binary.BigEndian.PutUint16(loop[4:], 1)
	if _, err := readQuestion(loop); err == nil {
		t.Fatal("pointer loop accepted")
	}
	long := buildQuery(1, strings.Repeat("a.", 140)+"test", typeA)
	if _, err := readQuestion(long); err == nil {
		t.Fatal("over-long name accepted")
	}
}

func TestPolicyValidation(t *testing.T) {
	good := map[string]interface{}{"enabled": true, "upstreams": []string{"10.0.0.2", "10.0.0.3:5353"}}
	raw, _ := json.Marshal(good)
	c, err := parseConfig(raw)
	if err != nil || c.upstreams[0].Port() != 53 || c.cfg.Listen != DefaultListen || c.cfg.LogQueries != "blocked" {
		t.Fatalf("good: %+v %v", c, err)
	}
	for name, p := range map[string]map[string]interface{}{
		"enabled without upstreams": {"enabled": true},
		"listen not loopback":       {"listen": "0.0.0.0:53"},
		"upstream is itself":        {"enabled": true, "upstreams": []string{"127.0.0.1:53"}},
		"bad upstream":              {"upstreams": []string{"dns.example"}},
		"bad block ip":              {"block_ipv4": "::1"},
		"bad domain":                {"block_domains": []string{"a b.test"}},
		"bad category":              {"blocked_categories": []string{"Gambling!"}},
		"bad log mode":              {"log_queries": "everything"},
		"timeout":                   {"upstream_timeout": "1m"},
		"sni not loopback":          {"sni": map[string]interface{}{"listen": "10.0.0.1:3129"}},
	} {
		raw, _ := json.Marshal(p)
		if _, err := parseConfig(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// clientHello captures the first TLS record a Go client sends for sni.
func clientHello(t *testing.T, sni string) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: sni}) // only the ClientHello is read
		_ = c.Handshake()
	}()
	r := bufio.NewReader(b)
	rec, name := peekClientHello(r)
	a.Close()
	b.Close()
	if name != sni {
		t.Fatalf("SNI %q, want %q", name, sni)
	}
	return rec
}

func TestSNIProxy(t *testing.T) {
	_ = clientHello(t, "www.example.com")
	e := start(t, map[string]interface{}{"block_domains": []string{"casino.test"},
		"sni": map[string]interface{}{"enabled": true, "listen": "127.0.0.1:0"}}, nil)
	_, sniAddr := e.m.Addresses()
	if sniAddr == "" {
		t.Fatalf("SNI proxy not listening: %+v", e.m.Health())
	}
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()
	connect := func(target string) (net.Conn, string) {
		c, err := net.Dial("tcp", sniAddr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		br := bufio.NewReader(c)
		line, _ := br.ReadString('\n')
		for l, _ := br.ReadString('\n'); l != "\r\n" && l != ""; l, _ = br.ReadString('\n') {
		}
		return c, line
	}
	// Blocked CONNECT host.
	c, line := connect("www.casino.test:443")
	c.Close()
	if !strings.Contains(line, "403") {
		t.Fatalf("blocked CONNECT: %q", line)
	}
	if ev := e.blockEvent("www.casino.test"); ev.Raw["method"] != "connect" {
		t.Fatalf("connect event %+v", ev.Raw)
	}
	// Allowed CONNECT host, blocked SNI: closed after the ClientHello.
	c, line = connect(echo.Addr().String())
	if !strings.Contains(line, "200") {
		t.Fatalf("CONNECT: %q", line)
	}
	_, _ = c.Write(clientHello(t, "casino.test"))
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("a blocked SNI was forwarded")
	}
	c.Close()
	if ev := e.blockEvent("casino.test"); ev.Raw["method"] != "sni" || ev.Network.Protocol != "tls" {
		t.Fatalf("sni event %+v", ev)
	}
	// Allowed SNI: the bytes reach the target (an echo server here).
	c, _ = connect(echo.Addr().String())
	hello := clientHello(t, "www.example.com")
	_, _ = c.Write(hello)
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != string(hello) {
		t.Fatalf("allowed SNI not forwarded: %v", err)
	}
	c.Close()
}

func TestCommands(t *testing.T) {
	e := start(t, nil, nil)
	var applied netip.AddrPort
	e.m.sysApply = func(_ context.Context, l netip.AddrPort, dir string) (string, error) {
		applied = l
		if dir != e.rt.StateDir() {
			t.Errorf("state dir %q", dir)
		}
		return "ok", nil
	}
	e.m.sysClear = func(context.Context, string) (string, error) { return "removed", nil }
	r := e.m.Execute(context.Background(), command.Command{ID: "c1", Type: command.ApplyDNSFilter})
	if r.Status != command.Succeeded || applied.String() != "127.0.0.1:0" {
		t.Fatalf("apply: %+v %v", r, applied)
	}
	if r := e.m.Execute(context.Background(), command.Command{ID: "c2", Type: command.RemoveDNSFilter}); r.Status != command.Succeeded {
		t.Fatalf("remove: %+v", r)
	}
	// Fail closed: never point the OS at a resolver that is not running.
	_ = e.m.ApplyPolicy(json.RawMessage(`{"enabled":false}`))
	if r := e.m.Execute(context.Background(), command.Command{ID: "c3", Type: command.ApplyDNSFilter}); r.Status != command.Failed {
		t.Fatalf("apply while disabled: %+v", r)
	}
	if h := e.m.Health(); h.State != module.Disabled {
		t.Fatalf("health %+v", h)
	}
}

func TestNetworksetupParsers(t *testing.T) {
	svcs := parseServices("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\nThunderbolt Bridge\n")
	if strings.Join(svcs, "|") != "Wi-Fi|Thunderbolt Bridge" {
		t.Fatalf("services %v", svcs)
	}
	if s := parseDNSServers("There aren't any DNS Servers set on Wi-Fi.\n"); len(s) != 0 {
		t.Fatalf("none: %v", s)
	}
	if s := parseDNSServers("10.0.0.2\n10.0.0.3\n"); len(s) != 2 {
		t.Fatalf("servers: %v", s)
	}
}
