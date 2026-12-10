package esf

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

func finish(ev events.Event) events.Event {
	ev.ID = events.NewID(ev.OccurredAt)
	ev.DeviceID = "dev-1"
	ev.Module = "telemetry"
	return ev
}

func TestNotifyEventMapping(t *testing.T) {
	want := map[string]events.Type{
		"notify_exec": events.ProcessStart, "notify_exit": events.ProcessExit,
		"notify_create": events.FileCreate, "notify_write": events.FileModify,
		"notify_rename": events.FileRename, "notify_unlink": events.FileDelete,
		"notify_mount":    events.DeviceConnect,
		"notify_lw_login": events.Logon, "notify_lw_logout": events.Logoff,
		"notify_lw_lock": events.Logoff, "notify_lw_unlock": events.Logon,
		"notify_auth_fail": events.Logon, "notify_auth_touchid": events.Logon,
		"notify_ssh_login": events.Logon, "notify_ssh_logout": events.Logoff,
	}
	opts := NotifyOptions{UserName: func(uid uint32) string {
		if uid == 501 {
			return "alex"
		}
		return ""
	}}
	samples := sampleMessages()
	for name, m := range samples {
		ev, ok := NotifyEvent(m, opts)
		wt, mapped := want[name]
		if ok != mapped {
			t.Errorf("%s: mapped=%v, want %v", name, ok, mapped)
			continue
		}
		if !ok {
			continue
		}
		if ev.Type != wt {
			t.Errorf("%s: type %s, want %s", name, ev.Type, wt)
		}
		ev = finish(ev)
		if err := ev.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if ev.Raw["sensor"] != "endpoint-security" || !ev.OccurredAt.Equal(time.Unix(0, m.Time)) {
			t.Errorf("%s: raw/time %v %v", name, ev.Raw, ev.OccurredAt)
		}
	}

	exec, _ := NotifyEvent(samples["notify_exec"], opts)
	p := exec.Process
	if p.PID != 4242 || p.Path != "/usr/bin/curl" || p.Name != "curl" || p.ParentPath != "/bin/zsh" ||
		p.Signer != "apple" || exec.User != "alex" || exec.Raw["signing_id"] != "com.apple.curl" {
		t.Errorf("exec: %+v %v", p, exec.Raw)
	}
	if strings.Contains(p.CmdLine, "Bearer abc") || !strings.HasPrefix(p.CmdLine, "curl -sS https://example.com") {
		t.Errorf("command line not redacted: %q", p.CmdLine)
	}

	exit, _ := NotifyEvent(samples["notify_exit"], opts)
	if exit.Raw["exit_code"] != int32(6) {
		t.Errorf("exit code: %v", exit.Raw)
	}
	m := *samples["notify_exit"]
	m.ExitStatus = 9 // killed by SIGKILL
	exit, _ = NotifyEvent(&m, opts)
	if exit.Raw["signal"] != int32(9) || exit.Raw["exit_code"] != nil {
		t.Errorf("signal: %v", exit.Raw)
	}

	ren, _ := NotifyEvent(samples["notify_rename"], opts)
	if ren.File.OldPath != "/Users/alex/Documents/report.docx" || ren.File.Path != "/Users/alex/Documents/report.docx.locked" ||
		ren.Process.Signer != "ABCDE12345" || ren.Raw["actor_team_id"] != "ABCDE12345" {
		t.Errorf("rename: %+v %+v", ren.File, ren.Raw)
	}
	unl, _ := NotifyEvent(samples["notify_unlink"], opts)
	if unl.File.Path != "/tmp/odd\nname" || unl.Raw["path_truncated"] != true {
		t.Errorf("unlink: %+v %v", unl.File, unl.Raw)
	}

	mnt, _ := NotifyEvent(samples["notify_mount"], opts)
	if mnt.Raw["mount_point"] != "/Volumes/USB" || mnt.Raw["fs_type"] != "msdos" || mnt.Raw["action"] != "mount" {
		t.Errorf("mount: %v", mnt.Raw)
	}

	for name, lt := range map[string]string{"notify_lw_lock": "lock", "notify_lw_unlock": "unlock", "notify_lw_login": "interactive"} {
		ev, _ := NotifyEvent(samples[name], opts)
		if ev.Raw["logon_type"] != lt || ev.User != "alex" || ev.Raw["graphical_session_id"] != uint32(257) {
			t.Errorf("%s: %v", name, ev.Raw)
		}
	}
	af, _ := NotifyEvent(samples["notify_auth_fail"], opts)
	if af.Raw["outcome"] != "failure" || af.Severity != events.SevLow || af.Raw["auth_method"] != "od" {
		t.Errorf("auth failure: %v %s", af.Raw, af.Severity)
	}
	ssh, _ := NotifyEvent(samples["notify_ssh_login"], opts)
	if ssh.Network == nil || ssh.Network.SrcIP != "192.0.2.10" || ssh.Raw["logon_type"] != "remote" || ssh.Raw["outcome"] != "success" {
		t.Errorf("ssh: %+v %v", ssh.Network, ssh.Raw)
	}

	// Not NOTIFY: not mapped.
	for _, n := range []string{"hello", "auth_exec", "verdict_deny", "status"} {
		if _, ok := NotifyEvent(samples[n], opts); ok {
			t.Errorf("%s mapped", n)
		}
	}
	if _, ok := NotifyEvent(nil, opts); ok {
		t.Error("nil mapped")
	}
}

func TestNotifyEventInvalidUTF8(t *testing.T) {
	m := sampleMessages()["notify_create"]
	m.File.Path = "/Volumes/SMB/caf\xe9.txt"
	ev, ok := NotifyEvent(m, NotifyOptions{})
	if !ok || ev.File.Path != "/Volumes/SMB/caf�.txt" || ev.Raw["invalid_utf8"] != true {
		t.Fatalf("%+v %v", ev.File, ev.Raw)
	}
	if fe := finish(ev); fe.Validate() != nil {
		t.Fatal(fe.Validate())
	}
}

// ---- Decide ----

type fakeBL struct {
	names, hashes map[string]string
}

func (f fakeBL) MatchName(n string) (string, bool) { id, ok := f.names[n]; return id, ok }
func (f fakeBL) MatchHash(h string) (string, bool) { id, ok := f.hashes[h]; return id, ok }
func (f fakeBL) Counts() (int, int)                { return len(f.names), len(f.hashes) }

const badHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestDecide(t *testing.T) {
	on := ESConfig{Enabled: true, AuthExec: true, Enforce: true}
	req := sampleMessages()["auth_exec"] // target /tmp/xmrig, deadline t0+15s
	now := time.Unix(0, t0+1e8)
	byName := fakeBL{names: map[string]string{"xmrig": "cmd-name"}}
	byHash := fakeBL{hashes: map[string]string{badHash: "cmd-hash"}}
	empty := fakeBL{}

	platform := *req
	pt := *req.Target
	pt.Flags = ProcPlatformBinary
	platform.Target = &pt
	exit := sampleMessages()["notify_exit"]

	cases := []struct {
		name      string
		cfg       ESConfig
		req       *Message
		sum       string
		now       time.Time
		bl        BlockLookup
		protected func(string, string) bool
		allow     bool
		cache     bool
		reason    string
		would     bool
		cmd       string
	}{
		{"flag off", ESConfig{}, req, "", now, byName, nil, true, false, ReasonDisabled, false, ""},
		{"auth off", ESConfig{Enabled: true}, req, "", now, byName, nil, true, false, ReasonDisabled, false, ""},
		{"no block list", on, req, "", now, nil, nil, true, false, ReasonDisabled, false, ""},
		{"invalid kind", on, exit, "", now, byName, nil, true, false, ReasonInvalid, false, ""},
		{"nil", on, nil, "", now, byName, nil, true, false, ReasonInvalid, false, ""},
		{"deadline passed", on, req, "", time.Unix(0, t0+14e9), byName, nil, true, false, ReasonDeadline, false, ""},
		{"deny by name", on, req, "", now, byName, nil, false, false, ReasonBlockedName, false, "cmd-name"},
		{"deny by hash", on, req, badHash, now, byHash, nil, false, false, ReasonBlockedHash, false, "cmd-hash"},
		{"hash rules, hash unknown", on, req, "", now, byHash, nil, true, false, ReasonHashUnknown, false, ""},
		{"hash rules, other hash", on, req, strings.Repeat("b", 64), now, byHash, nil, true, true, ReasonNoMatch, false, ""},
		{"empty list caches", on, req, "", now, empty, nil, true, true, ReasonNoMatch, false, ""},
		{"name rules never cache", on, req, "", now, fakeBL{names: map[string]string{"other": "c"}}, nil, true, false, ReasonNoMatch, false, ""},
		{"enforce off", ESConfig{Enabled: true, AuthExec: true}, req, "", now, byName, nil, true, false, ReasonEnforceOff, true, "cmd-name"},
		{"protected", on, req, "", now, byName, func(n, p string) bool { return n == "xmrig" }, true, false, ReasonProtected, true, "cmd-name"},
		{"platform binary", on, &platform, "", now, byName, nil, true, false, ReasonPlatform, true, "cmd-name"},
	}
	for _, c := range cases {
		d := Decide(c.cfg, AuthInput{Req: c.req, SHA256: c.sum, Now: c.now, Protected: c.protected}, c.bl)
		if d.Allow != c.allow || d.Cache != c.cache || d.Reason != c.reason || d.WouldBlock != c.would || d.CommandID != c.cmd {
			t.Errorf("%s: %+v", c.name, d)
		}
		if c.req != nil && d.Seq != c.req.Seq {
			t.Errorf("%s: seq %d", c.name, d.Seq)
		}
		// Every decision encodes to a valid verdict frame.
		if c.req != nil {
			if _, err := EncodeFrame(d.Verdict()); err != nil {
				t.Errorf("%s: verdict: %v", c.name, err)
			}
		}
	}
	// Name matching is case-insensitive, as the block list stores names.
	up := *req
	ut := *req.Target
	ut.Path = "/tmp/XMRig"
	up.Target = &ut
	if d := Decide(on, AuthInput{Req: &up, Now: now}, byName); d.Allow {
		t.Error("upper-case name allowed")
	}
}

func TestAuthBudget(t *testing.T) {
	req := sampleMessages()["auth_exec"] // deadline t0+15s
	c := ESConfig{}
	if b := c.AuthBudget(req, time.Unix(0, t0)); b != MaxAuthBudget {
		t.Errorf("far deadline: %v", b)
	}
	if b := c.AuthBudget(req, time.Unix(0, t0+12_800_000_000)); b != 200*time.Millisecond {
		t.Errorf("near deadline: %v", b)
	}
	if b := c.AuthBudget(req, time.Unix(0, t0+13e9)); b != 0 {
		t.Errorf("at margin: %v", b)
	}
	if b := c.AuthBudget(sampleMessages()["notify_exec"], time.Unix(0, t0)); b != 0 {
		t.Errorf("notify: %v", b)
	}
}

func TestAuthEvent(t *testing.T) {
	req := sampleMessages()["auth_exec"]
	on := ESConfig{Enabled: true, AuthExec: true, Enforce: true}
	now := time.Unix(0, t0)
	deny := Decide(on, AuthInput{Req: req, Now: now}, fakeBL{names: map[string]string{"xmrig": "cmd-1"}})
	ev, ok := AuthEvent(req, deny, badHash)
	if !ok || ev.ResponseStatus != events.RespBlocked || ev.CommandID != "cmd-1" || ev.Raw["stage"] != "pre_exec" ||
		ev.Raw["trigger"] != "blocklist_enforcement" || ev.Process.SHA256 != badHash || ev.Process.ParentPath != "/bin/zsh" {
		t.Fatalf("deny event: %+v %+v", ev, ev.Process)
	}
	ev.Module = "respond"
	if fe := finish(ev); fe.Validate() != nil {
		t.Fatal(fe.Validate())
	}
	soft := Decide(ESConfig{Enabled: true, AuthExec: true}, AuthInput{Req: req, Now: now}, fakeBL{names: map[string]string{"xmrig": "cmd-1"}})
	ev, ok = AuthEvent(req, soft, "")
	if !ok || ev.ResponseStatus != events.RespDetected || ev.Raw["would_block"] != true {
		t.Fatalf("would-block event: %+v", ev)
	}
	if _, ok := AuthEvent(req, Decide(on, AuthInput{Req: req, Now: now}, fakeBL{}), ""); ok {
		t.Error("no-match decision reported")
	}
}

// ---- Bridge ----

type recHandler struct {
	mu      sync.Mutex
	hello   *ESHello
	notify  []*Message
	status  []*ESStatus
	decide  func(*Message) Decision
	release chan struct{}
}

func (h *recHandler) Hello(x *ESHello) { h.mu.Lock(); h.hello = x; h.mu.Unlock() }
func (h *recHandler) Notify(m *Message) {
	h.mu.Lock()
	h.notify = append(h.notify, m)
	h.mu.Unlock()
}
func (h *recHandler) Status(s *ESStatus) { h.mu.Lock(); h.status = append(h.status, s); h.mu.Unlock() }
func (h *recHandler) Auth(m *Message) Decision {
	if h.release != nil {
		<-h.release
	}
	return h.decide(m)
}

func writeMsg(t *testing.T, w io.Writer, m *Message) {
	t.Helper()
	b, err := EncodeFrame(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
}

func readAgent(t *testing.T, r io.Reader) *Message {
	t.Helper()
	m, err := ReadFrame(r, FromAgent)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func startBridge(t *testing.T, cfg ESConfig, h BridgeHandler, workers int) (*Bridge, net.Conn, chan error, context.CancelFunc) {
	agentEnd, helperEnd := net.Pipe()
	b := &Bridge{Config: cfg, Handler: h, Workers: workers, HelloTimeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx, agentEnd) }()
	t.Cleanup(func() { cancel(); helperEnd.Close() })
	return b, helperEnd, done, cancel
}

func TestBridgeDisabled(t *testing.T) {
	_, _, done, _ := startBridge(t, ESConfig{}, &recHandler{}, 0)
	if err := <-done; !errors.Is(err, ErrESDisabled) {
		t.Fatalf("%v", err)
	}
}

func TestBridgeSession(t *testing.T) {
	bl := fakeBL{names: map[string]string{"xmrig": "cmd-1"}}
	cfg := ESConfig{Enabled: true, AuthExec: true, Enforce: true}
	h := &recHandler{decide: func(m *Message) Decision {
		return Decide(cfg, AuthInput{Req: m, Now: time.Unix(0, m.Time)}, bl)
	}}
	b, helper, done, cancel := startBridge(t, cfg, h, 2)
	s := sampleMessages()

	writeMsg(t, helper, s["hello"])
	if m := readAgent(t, helper); m.Kind != KindMode || !m.Mode.AuthExec || m.Seq != 1 {
		t.Fatalf("mode: %+v", m)
	}
	if m := readAgent(t, helper); m.Kind != KindClearCache || m.Seq != 2 {
		t.Fatalf("clear cache: %+v", m)
	}
	writeMsg(t, helper, s["notify_exec"])
	writeMsg(t, helper, s["status"])
	writeMsg(t, helper, s["auth_exec"])
	v := readAgent(t, helper)
	if v.Kind != KindVerdict || v.Seq != s["auth_exec"].Seq || v.Verdict.Result != ResultDeny || v.Verdict.Cache {
		t.Fatalf("verdict: %+v %+v", v, v.Verdict)
	}
	// A block-list change flushes the helper's cache.
	go func() { _ = b.ClearCache() }()
	if m := readAgent(t, helper); m.Kind != KindClearCache || m.Seq != 3 {
		t.Fatalf("clear cache: %+v", m)
	}
	// A sequence number going backwards ends the session.
	writeMsg(t, helper, s["notify_exit"]) // seq 3 after 18
	if err := <-done; !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "seq") {
		t.Fatalf("seq regression: %v", err)
	}
	cancel()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hello == nil || len(h.notify) != 1 || len(h.status) != 1 {
		t.Fatalf("handler saw hello=%v notify=%d status=%d", h.hello, len(h.notify), len(h.status))
	}
	if st := b.Stats(); st.Notify != 1 || st.AuthAnswered != 1 || st.AuthDenied != 1 {
		t.Fatalf("stats %+v", st)
	}
	if err := b.ClearCache(); err != nil {
		t.Fatalf("clear cache while disconnected: %v", err)
	}
}

func TestBridgeFirstFrameMustBeHello(t *testing.T) {
	_, helper, done, _ := startBridge(t, ESConfig{Enabled: true}, &recHandler{}, 0)
	writeMsg(t, helper, sampleMessages()["notify_exec"])
	if err := <-done; !errors.Is(err, ErrProtocol) {
		t.Fatalf("%v", err)
	}
}

func TestBridgeHelloTimeout(t *testing.T) {
	_, _, done, _ := startBridge(t, ESConfig{Enabled: true}, &recHandler{}, 0)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hello timeout not applied")
	}
}

func TestBridgeAuthOffAndBusy(t *testing.T) {
	s := sampleMessages()
	// AuthExec off: an AUTH (helper bug) is allowed at once, uncached.
	_, helper, _, _ := startBridge(t, ESConfig{Enabled: true}, &recHandler{}, 0)
	writeMsg(t, helper, s["hello"])
	if m := readAgent(t, helper); m.Mode.AuthExec {
		t.Fatal("auth mode on")
	}
	readAgent(t, helper)
	writeMsg(t, helper, s["auth_exec"])
	if v := readAgent(t, helper); v.Verdict.Result != ResultAllow || v.Verdict.Cache {
		t.Fatalf("auth off: %+v", v.Verdict)
	}

	// One worker, held: the second AUTH is answered allow at once.
	h := &recHandler{release: make(chan struct{}), decide: func(m *Message) Decision {
		return Decision{Allow: false, Reason: ReasonBlockedName}
	}}
	b, helper2, _, _ := startBridge(t, ESConfig{Enabled: true, AuthExec: true}, h, 1)
	writeMsg(t, helper2, s["hello"])
	readAgent(t, helper2)
	readAgent(t, helper2)
	a1 := *s["auth_exec"]
	a2 := a1
	a2.Seq = a1.Seq + 1
	writeMsg(t, helper2, &a1)
	writeMsg(t, helper2, &a2)
	v := readAgent(t, helper2)
	if v.Seq != a2.Seq || v.Verdict.Result != ResultAllow {
		t.Fatalf("busy verdict: %+v %+v", v, v.Verdict)
	}
	close(h.release)
	v = readAgent(t, helper2)
	if v.Seq != a1.Seq || v.Verdict.Result != ResultDeny {
		t.Fatalf("held verdict: %+v %+v", v, v.Verdict)
	}
	if st := b.Stats(); st.AuthBusy != 1 || st.AuthDenied != 1 {
		t.Fatalf("stats %+v", st)
	}
}
