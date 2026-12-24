package command

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"github.com/securityiq/agent/internal/sigkey"
	"runtime"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T) (ed25519.PrivateKey, *Verifier, map[string]bool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	v := &Verifier{
		DeviceID:  "DEV-AAAA",
		ServerKey: sigkey.FromEd25519(pub),
		Now:       func() time.Time { return t0 },
		Seen: func(id string) bool {
			if seen[id] {
				return true
			}
			seen[id] = true
			return false
		},
	}
	return priv, v, seen
}

func signed(priv ed25519.PrivateKey, c Command) Command {
	c.Signature = ed25519.Sign(priv, c.SigningBytes())
	return c
}

func base() Command {
	return Command{
		ID: "cmd-1", Type: TerminateProcess, DeviceID: "DEV-AAAA",
		Params:      map[string]string{"pid": "4242", "processName": "evil.exe"},
		ApprovalRef: "gate-eval-9",
		IssuedAt:    t0.Add(-time.Minute), ExpiresAt: t0.Add(5 * time.Minute),
	}
}

func TestVerifyAcceptsValidCommand(t *testing.T) {
	priv, v, _ := fixture(t)
	if err := v.Verify(signed(priv, base())); err != nil {
		t.Fatalf("expected valid, got %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	cases := map[string]func(*Command){
		"wrong device":      func(c *Command) { c.DeviceID = "DEV-BBBB" },
		"unknown type":      func(c *Command) { c.Type = "RUN_COMMAND" },
		"expired":           func(c *Command) { c.IssuedAt, c.ExpiresAt = t0.Add(-10*time.Minute), t0.Add(-time.Minute) },
		"lifetime too long": func(c *Command) { c.ExpiresAt = c.IssuedAt.Add(2 * time.Hour) },
		"future issue":      func(c *Command) { c.IssuedAt = t0.Add(10 * time.Minute); c.ExpiresAt = t0.Add(12 * time.Minute) },
		"missing approval":  func(c *Command) { c.ApprovalRef = "" },
		"missing param":     func(c *Command) { delete(c.Params, "pid") },
		"undeclared param":  func(c *Command) { c.Params["shell"] = "cmd.exe /c whoami" },
		"system pid":        func(c *Command) { c.Params["pid"] = "4" },
		"path in name":      func(c *Command) { c.Params["processName"] = `C:\evil.exe` },
		"missing id":        func(c *Command) { c.ID = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			priv, v, _ := fixture(t)
			c := base()
			c.Params = map[string]string{"pid": "4242", "processName": "evil.exe"}
			mutate(&c)
			err := v.Verify(signed(priv, c))
			if !errors.Is(err, ErrRejected) {
				t.Fatalf("expected rejection, got %v", err)
			}
		})
	}
}

func TestVerifyRejectsTamperedCommand(t *testing.T) {
	priv, v, _ := fixture(t)
	c := signed(priv, base())
	c.Params["pid"] = "5555" // changed after signing
	if err := v.Verify(c); err == nil || !strings.Contains(err.Error(), "bad signature") {
		t.Fatalf("expected bad signature, got %v", err)
	}
}

func TestVerifyRejectsReplay(t *testing.T) {
	priv, v, _ := fixture(t)
	c := signed(priv, base())
	if err := v.Verify(c); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(c); err == nil || !strings.Contains(err.Error(), "already executed") {
		t.Fatalf("expected replay rejection, got %v", err)
	}
}

func TestVerifyWithoutServerKeyFailsClosed(t *testing.T) {
	priv, v, _ := fixture(t)
	v.ServerKey = sigkey.PublicKey{}
	if err := v.Verify(signed(priv, base())); !errors.Is(err, ErrRejected) {
		t.Fatalf("expected rejection without key, got %v", err)
	}
}

func TestParamKinds(t *testing.T) {
	good := map[ParamKind][]string{
		KindLocalPath: {},
		KindSHA256:    {strings.Repeat("a", 64)},
		KindCatalogID: {"proc-open-sockets", "kb5031234"},
		KindIDList:    {"kb1,kb2"},
		KindUnixTime:  {"1765195200"},
		KindUSBDevice: {"0781:5581", "0781:5581:4C530001", "0951:1666:AA.b-c_9"},
		KindConfigItems: {"linux.sysctl.send_redirects=enforce_continuous",
			"win.screen_lock.timeout=enforce_once,seconds:600;win.bitlocker.status=audit",
			"win.account_policy.lockout=enforce_once,threshold:10,duration_minutes:15,window_minutes:15"},
		KindPrincipal:   {"pilot-admin@securityiq.dev", "a.b+c@corp.example"},
		KindDisplayText: {"INC0012345", "Printer queue stuck: user cannot print (2nd floor)", "Café, Zürich – Ticket #42", strings.Repeat("x", 200)},
	}
	bad := map[ParamKind][]string{
		KindLocalPath: {"relative/x", `C:\a\..\windows\x`, "/tmp/../etc/shadow", `\\srv\share\x.dll`,
			`//attacker/share`, `\\?\UNC\attacker\share`, `\\.\pipe\x`, `\??\C:\x`, `C:\x\..`, `C:x`},
		KindSHA256:    {strings.Repeat("A", 64), "abc"},
		KindCatalogID: {"select * from processes", ""},
		KindIDList:    {"kb1,;rm -rf /"},
		KindUnixTime:  {"1765195200000", "-1", "soon"},
		KindUSBDevice: {"0781", "0781:5581:", "0781:55AB", "781:5581", "0781:5581:a b", "0781:5581:x;rm", "0781:5581:" + strings.Repeat("a", 65)},
		KindConfigItems: {"", "x=enforce", "Upper=audit", "a=audit;a=audit", "a=audit,seconds:-1", "a=audit,seconds:1e3",
			"a=audit,path:/etc/shadow", `a=audit,x:1;rm -rf /`, "a=audit,s:1,s:2", "a=audit,Name:1", "a=audit;",
			"a=audit,cmd:1234567890", strings.Repeat("a=audit;", 70) + "b=audit"},
		KindPrincipal: {"", "admin", "a b@corp", "x@", "@corp.example", "a@b@c", "a@corp<script>"},
		KindDisplayText: {"", "   ", "line\nbreak", "tab\there", "rtl \u202e override", "zero\u200bwidth", "a<b>", "semi`back",
			strings.Repeat("x", 201), "bad\xff"},
	}
	// A Unix absolute path is absolute only on a Unix agent; a Windows agent
	// rightly refuses it.
	if runtime.GOOS != "windows" {
		good[KindLocalPath] = append(good[KindLocalPath], "/usr/bin/x")
		bad[KindLocalPath] = append(bad[KindLocalPath], `C:\Users\a\x.exe`)
	} else {
		good[KindLocalPath] = append(good[KindLocalPath], `C:\Users\a\x.exe`)
		bad[KindLocalPath] = append(bad[KindLocalPath], "/usr/bin/x")
	}
	for k, vs := range good {
		for _, v := range vs {
			if err := checkKind(k, v); err != nil {
				t.Errorf("%s %q: unexpected %v", k, v, err)
			}
		}
	}
	for k, vs := range bad {
		for _, v := range vs {
			if err := checkKind(k, v); err == nil {
				t.Errorf("%s %q: expected rejection", k, v)
			}
		}
	}
}

func TestReversalsExist(t *testing.T) {
	for _, typ := range Types() {
		s, _ := Lookup(typ)
		if s.Reversible {
			if _, ok := Lookup(s.ReversedBy); !ok {
				t.Errorf("%s is reversible but %q is not in the catalogue", typ, s.ReversedBy)
			}
		}
	}
}

// TestNoGenericExecution enforces CLAUDE.md rule 1 in three ways: the
// catalogue has no generic execution command, only reviewed files may start
// processes (noexec_test.go), and no module reads a policy or catalogue key
// that names a command, script or SQL string.
func TestNoGenericExecution(t *testing.T) {
	t.Run("catalogue", func(t *testing.T) {
		for _, typ := range Types() {
			n := strings.ToUpper(string(typ))
			for _, banned := range []string{"RUN_COMMAND", "EXECUTE", "SHELL", "SCRIPT"} {
				if strings.Contains(n, banned) {
					t.Errorf("catalogue contains generic execution command %s", typ)
				}
			}
			s, _ := Lookup(typ)
			for _, p := range s.Params {
				if p.Kind != KindPID && p.Kind != KindName && p.Kind != KindLocalPath && p.Kind != KindSHA256 &&
					p.Kind != KindCatalogID && p.Kind != KindIDList && p.Kind != KindUnixTime && p.Kind != KindConfigItems &&
					p.Kind != KindUSBDevice && p.Kind != KindPrincipal && p.Kind != KindDisplayText {
					t.Errorf("%s.%s has kind %q; only the closed kinds are allowed", typ, p.Name, p.Kind)
				}
			}
		}
	})
	t.Run("process-spawning", testProcessSpawningConfined)
	t.Run("module-input-keys", testNoExecutionKeys)
}

// Golden vector shared with the control plane (docs/agent/WIRE.md). If this
// changes, every TypeScript signer must change with it.
func TestSigningBytesGolden(t *testing.T) {
	c := Command{
		ID: "cmd-1", Type: QuarantineFile, DeviceID: "DEV-0123456789ABCDEF",
		ApprovalRef: "gate-7",
		Params:      map[string]string{"sha256": strings.Repeat("ab", 32), "path": `C:\Users\x\évil.exe`},
		IssuedAt:    time.Unix(1765195200, 0), ExpiresAt: time.Unix(1765195500, 0),
	}
	want := "21:securityiq-command-v1\n5:cmd-1\n15:QUARANTINE_FILE\n20:DEV-0123456789ABCDEF\n6:gate-7\n" +
		"10:1765195200\n10:1765195500\n1:2\n4:path\n20:C:\\Users\\x\\évil.exe\n6:sha256\n64:" + strings.Repeat("ab", 32) + "\n"
	if got := string(c.SigningBytes()); got != want {
		t.Fatalf("signing bytes changed:\n got %q\nwant %q", got, want)
	}
}

// SR-04 regression (review PoC TestPoCUNCPathsPassVerifier): signed SCAN_PATH
// and QUARANTINE_FILE commands with UNC, device, namespace or '..' paths are
// rejected by the Verifier before any module sees them.
func TestVerifierRejectsNetworkAndDevicePaths(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := Verifier{DeviceID: "DEV-1", ServerKey: sigkey.FromEd25519(pub)}
	for _, typ := range []Type{ScanPath, QuarantineFile} {
		for _, p := range []string{`\\attacker.example\share`, `\\?\UNC\attacker.example\share\x`, `\\.\pipe\x`,
			`C:\Users\x\..`, `//attacker.example/share`, `\??\C:\x`} {
			now := time.Now()
			c := Command{ID: "id-" + string(typ) + p, Type: typ, DeviceID: "DEV-1", ApprovalRef: "gate-1",
				Params: map[string]string{"path": p}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			c.Signature = ed25519.Sign(priv, c.SigningBytes())
			if err := v.Verify(c); !errors.Is(err, ErrRejected) {
				t.Errorf("%s %s: got %v, want rejection", typ, p, err)
			}
		}
	}
}

// Device control (decision 14 batch F1): the exception needs approval and
// both its parameters; APPLY carries only the section hash; break glass and
// revoke need no approval.
func TestDeviceControlSpecs(t *testing.T) {
	a, _ := Lookup(AllowDeviceTemporarily)
	if !a.NeedsApproval || !a.Reversible || a.ReversedBy != RevokeDeviceException || len(a.Params) != 2 || !a.Params[0].Required || !a.Params[1].Required {
		t.Fatalf("ALLOW_DEVICE_TEMPORARILY spec: %+v", a)
	}
	ap, _ := Lookup(ApplyDeviceControl)
	if ap.NeedsApproval || ap.ReversedBy != RemoveDeviceControl || len(ap.Params) != 1 || ap.Params[0].Kind != KindSHA256 {
		t.Fatalf("APPLY_DEVICE_CONTROL spec: %+v", ap)
	}
	for _, typ := range []Type{RemoveDeviceControl, RevokeDeviceException} {
		if s, _ := Lookup(typ); s.NeedsApproval {
			t.Errorf("%s needs no approval", typ)
		}
	}
	if err := checkParams(a, map[string]string{"device": "0781:5581", "expiresAt": "1765195200", "path": "/x"}); err == nil {
		t.Error("undeclared parameter accepted")
	}
	if err := checkParams(a, map[string]string{"device": "0781:5581"}); err == nil {
		t.Error("missing expiresAt accepted")
	}
}

// Batch F3: the parsed form the config module acts on.
func TestParseConfigItems(t *testing.T) {
	items, err := ParseConfigItems("win.screen_lock.timeout=enforce_once,seconds:600;linux.sysctl.send_redirects=enforce_continuous")
	if err != nil || len(items) != 2 {
		t.Fatalf("%v %v", items, err)
	}
	if items[0].ID != "win.screen_lock.timeout" || items[0].Mode != "enforce_once" || items[0].Params["seconds"] != 600 {
		t.Errorf("item 0: %+v", items[0])
	}
	if items[1].Mode != "enforce_continuous" || len(items[1].Params) != 0 {
		t.Errorf("item 1: %+v", items[1])
	}
	if _, err := ParseConfigItems(strings.Repeat("x", MaxConfigItemsLength+1)); err == nil {
		t.Error("over-long value accepted")
	}
}

// Batch F2: APPLY_FIREWALL_POLICY carries exactly the section hash; neither
// firewall command needs an approval or takes anything else.
func TestFirewallCommandSpecs(t *testing.T) {
	apply, ok := Lookup(ApplyFirewallPolicy)
	if !ok || apply.NeedsApproval || !apply.Reversible || apply.ReversedBy != RemoveFirewallPolicy {
		t.Fatalf("APPLY_FIREWALL_POLICY spec: %+v", apply)
	}
	good := strings.Repeat("ab", 32)
	if err := checkParams(apply, map[string]string{"policySha256": good}); err != nil {
		t.Errorf("valid hash refused: %v", err)
	}
	for name, params := range map[string]map[string]string{
		"missing":   {},
		"uppercase": {"policySha256": strings.ToUpper(good)},
		"short":     {"policySha256": "abcd"},
		"extra":     {"policySha256": good, "rules": "[]"},
	} {
		if err := checkParams(apply, params); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	rm, ok := Lookup(RemoveFirewallPolicy)
	if !ok || rm.NeedsApproval || len(rm.Params) != 0 {
		t.Fatalf("REMOVE_FIREWALL_POLICY spec: %+v", rm)
	}
	if err := checkParams(rm, map[string]string{"policySha256": good}); err == nil {
		t.Error("REMOVE_FIREWALL_POLICY accepted a parameter")
	}
}

// Decision 15: the DLP commands mirror the firewall ones: exactly the
// section hash, no approval at the agent, nothing else.
func TestDLPCommandSpecs(t *testing.T) {
	apply, ok := Lookup(ApplyDLPPolicy)
	if !ok || apply.NeedsApproval || !apply.Reversible || apply.ReversedBy != RemoveDLPPolicy {
		t.Fatalf("APPLY_DLP_POLICY spec: %+v", apply)
	}
	good := strings.Repeat("cd", 32)
	if err := checkParams(apply, map[string]string{"policySha256": good}); err != nil {
		t.Errorf("valid hash refused: %v", err)
	}
	for name, params := range map[string]map[string]string{
		"missing": {}, "short": {"policySha256": "abcd"}, "extra": {"policySha256": good, "pattern": ".*"},
	} {
		if err := checkParams(apply, params); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	rm, ok := Lookup(RemoveDLPPolicy)
	if !ok || rm.NeedsApproval || len(rm.Params) != 0 {
		t.Fatalf("REMOVE_DLP_POLICY spec: %+v", rm)
	}
}

// Decision 15: SCAN_DEVICE takes only a scope id; no path, no approval.
func TestScanDeviceSpec(t *testing.T) {
	s, ok := Lookup(ScanDevice)
	if !ok || s.NeedsApproval || s.Reversible || len(s.Params) != 1 || s.Params[0].Name != "scope" || !s.Params[0].Required {
		t.Fatalf("SCAN_DEVICE spec: %+v", s)
	}
	for _, scope := range ScanScopes {
		if err := checkParams(s, map[string]string{"scope": scope}); err != nil {
			t.Errorf("scope %q refused: %v", scope, err)
		}
	}
	for name, params := range map[string]map[string]string{
		"missing": {},
		"path":    {"scope": "full", "path": "/etc"},
		"slash":   {"scope": "/etc"},
		"space":   {"scope": "full scan"},
	} {
		if err := checkParams(s, params); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Remote assistance (decision 14 batch D2): START binds session, relay,
// technician, reason and the hard end; END only ends; neither needs a
// decision-gate approval at the agent (the user's consent is the gate).
func TestAssistSpecs(t *testing.T) {
	st, _ := Lookup(StartAssistSession)
	if st.NeedsApproval || !st.Reversible || st.ReversedBy != EndAssistSession || len(st.Params) != 6 {
		t.Fatalf("START_ASSIST_SESSION spec: %+v", st)
	}
	ok := map[string]string{"sessionId": "5f0c8e7a-1b2c-4d3e-8f90-123456789abc", "relayId": "gw-pilot",
		"technician": "pilot-admin@securityiq.dev", "reason": "Outlook crashes on start", "endsAt": "1765195200"}
	if err := checkParams(st, ok); err != nil {
		t.Fatal(err)
	}
	for _, missing := range []string{"sessionId", "relayId", "technician", "reason", "endsAt"} {
		p := map[string]string{}
		for k, v := range ok {
			if k != missing {
				p[k] = v
			}
		}
		if checkParams(st, p) == nil {
			t.Errorf("START without %s accepted", missing)
		}
	}
	extra := map[string]string{"mode": "control"}
	for k, v := range ok {
		extra[k] = v
	}
	if checkParams(st, extra) == nil {
		t.Error("an undeclared mode parameter was accepted (remote control is not built)")
	}
	end, _ := Lookup(EndAssistSession)
	if end.NeedsApproval || len(end.Params) != 1 {
		t.Fatalf("END_ASSIST_SESSION spec: %+v", end)
	}
}

// Decision 15 (itops): ASSESS_PATCHES is read-only, takes nothing and needs
// no approval; it can never carry a patch id or anything else.
func TestAssessPatchesSpec(t *testing.T) {
	s, ok := Lookup(AssessPatches)
	if !ok || s.NeedsApproval || s.Reversible || len(s.Params) != 0 {
		t.Fatalf("ASSESS_PATCHES spec: %+v", s)
	}
	if err := checkParams(s, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if err := checkParams(s, map[string]string{"patchIds": "kb5032190"}); err == nil {
		t.Error("ASSESS_PATCHES accepted a parameter")
	}
}

// Lane agentctl: the four guard commands need no approval, are bound to
// typed parameters, and guardOverride is optional on the protected types.
func TestAgentctlCommands(t *testing.T) {
	for _, typ := range []Type{SetSafeMode, ResetCircuitBreaker, RollbackAgentUpdate, SetUninstallCode} {
		s, ok := Lookup(typ)
		if !ok || s.NeedsApproval {
			t.Fatalf("%s: lookup %v, needs approval %v", typ, ok, s.NeedsApproval)
		}
	}
	for _, typ := range []Type{TerminateProcess, BlockProcess, BlockHash, QuarantineFile, IsolateEndpoint, ApplyFirewallPolicy} {
		s, _ := Lookup(typ)
		found := false
		for _, p := range s.Params {
			if p.Name == GuardOverrideParam && p.Kind == KindCatalogID && !p.Required {
				found = true
			}
		}
		if !found {
			t.Errorf("%s lacks optional %s", typ, GuardOverrideParam)
		}
	}
	if err := checkParams(catalogue[SetSafeMode], map[string]string{"state": "on", "reason": "maintenance window"}); err != nil {
		t.Fatal(err)
	}
	if err := checkParams(catalogue[SetUninstallCode], map[string]string{"codeVerifier": "ab", "generation": "g1"}); err == nil {
		t.Fatal("short verifier accepted")
	}
}

// Decision 17 (SME EPP-01): APPLY_APP_CONTROL_POLICY carries the section hash
// and the mode (and optionally a guard override); REMOVE takes nothing.
func TestAppControlCommandSpecs(t *testing.T) {
	apply, ok := Lookup(ApplyAppControlPolicy)
	if !ok || apply.NeedsApproval || !apply.Reversible || apply.ReversedBy != RemoveAppControlPolicy {
		t.Fatalf("APPLY_APP_CONTROL_POLICY spec: %+v", apply)
	}
	good := strings.Repeat("ab", 32)
	for _, ok := range []map[string]string{
		{"policySha256": good, "mode": "audit"},
		{"policySha256": good, "mode": "enforce", "guardOverride": "ovr-1"},
	} {
		if err := checkParams(apply, ok); err != nil {
			t.Errorf("valid params %v refused: %v", ok, err)
		}
	}
	for name, params := range map[string]map[string]string{
		"missing mode": {"policySha256": good},
		"missing hash": {"mode": "audit"},
		"uppercase":    {"policySha256": strings.ToUpper(good), "mode": "audit"},
		"xml":          {"policySha256": good, "mode": "audit", "xml": "<SiPolicy/>"},
		"bad mode":     {"policySha256": good, "mode": "Enforce Now"},
	} {
		if err := checkParams(apply, params); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	rm, ok := Lookup(RemoveAppControlPolicy)
	if !ok || rm.NeedsApproval || len(rm.Params) != 0 {
		t.Fatalf("REMOVE_APP_CONTROL_POLICY spec: %+v", rm)
	}
	if len(AppControlModes) != 2 || AppControlModes[0] != "audit" || AppControlModes[1] != "enforce" {
		t.Fatalf("AppControlModes = %v", AppControlModes)
	}
}

// Decision 17 (SME MGT-02.1): the three BitLocker commands; only
// ENABLE_BITLOCKER needs approval; parameters are catalogue ids whose
// shape the module checks again (BitLockerVolumeRe, BitLockerProtectorRe).
func TestBitLockerCommandSpecs(t *testing.T) {
	esc, ok := Lookup(EscrowBitLockerKey)
	if !ok || esc.NeedsApproval {
		t.Fatalf("ESCROW_BITLOCKER_KEY spec: %+v", esc)
	}
	for _, p := range []map[string]string{{}, {"volume": "c"}, {"volume": "c", "addProtector": "yes"}} {
		if err := checkParams(esc, p); err != nil {
			t.Errorf("escrow %v refused: %v", p, err)
		}
	}
	for _, p := range []map[string]string{{"volume": "C:"}, {"password": "1"}, {"volume": "c", "addProtector": "Yes please"}} {
		if checkParams(esc, p) == nil {
			t.Errorf("escrow %v accepted", p)
		}
	}
	rot, ok := Lookup(RotateBitLockerKey)
	if !ok || rot.NeedsApproval || checkParams(rot, map[string]string{"volume": "c"}) == nil {
		t.Fatalf("ROTATE_BITLOCKER_KEY spec: %+v", rot)
	}
	if err := checkParams(rot, map[string]string{"volume": "c", "protectorId": "6f1d2c3b-0000-4000-8000-00000000000a"}); err != nil {
		t.Fatal(err)
	}
	en, ok := Lookup(EnableBitLocker)
	if !ok || !en.NeedsApproval || en.Reversible {
		t.Fatalf("ENABLE_BITLOCKER spec: %+v", en)
	}
	if !BitLockerVolumeRe.MatchString("c") || BitLockerVolumeRe.MatchString("cd") ||
		!BitLockerProtectorRe.MatchString("6f1d2c3b-0000-4000-8000-00000000000a") || BitLockerProtectorRe.MatchString("{6F1D2C3B-0000-4000-8000-00000000000A}") {
		t.Fatal("BitLocker parameter shapes")
	}
}
