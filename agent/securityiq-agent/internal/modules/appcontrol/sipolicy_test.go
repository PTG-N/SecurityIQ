package appcontrol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func golden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The server's compiler output (app-control-wire.spec.ts writes these
// files) parses strictly and re-writes byte for byte: the agent's canonical
// writer and the server's compiler cannot drift.
func TestGoldenRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		file  string
		check func(*SiPolicy) error
	}{
		{"golden-enforce-base.xml", func(p *SiPolicy) error { return p.CheckBase(false) }},
		{"golden-audit-base.xml", func(p *SiPolicy) error { return p.CheckBase(true) }},
		{"golden-supplemental.xml", func(p *SiPolicy) error { return p.CheckSupplemental() }},
	} {
		raw := golden(t, tc.file)
		p, err := ParseSiPolicy(raw, maxSuppXML)
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if err := tc.check(p); err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if got := p.Marshal(); string(got) != string(raw) {
			t.Fatalf("%s: canonical output differs from the server's compiler:\n%s", tc.file, got)
		}
	}
	// The audit variant the guard builds equals the server's audit compile.
	enf, _ := ParseSiPolicy(golden(t, "golden-enforce-base.xml"), maxBaseXML)
	if got := string(enf.WithMode(true).Marshal()); got != string(golden(t, "golden-audit-base.xml")) {
		t.Fatalf("audit variant differs from the server's audit compile:\n%s", got)
	}
}

func TestGoldenSectionParses(t *testing.T) {
	raw := golden(t, "golden-section-enforce.json")
	raw = []byte(strings.TrimSpace(string(raw)))
	p, err := parsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Enabled || p.Mode != ModeEnforce || p.Key != "pilot-laptops" || p.Version != "10.1.4464.0" || p.Supp == nil || p.EventRate != 120 {
		t.Fatalf("parsed section: %+v", p)
	}
	files := p.files(true)
	if len(files) != 2 || files[0].ID != BasePolicyID || !strings.Contains(string(files[0].XML), OptAuditMode) {
		t.Fatalf("audit files: %d", len(files))
	}
	if strings.Contains(string(p.files(false)[0].XML), OptAuditMode) {
		t.Fatal("enforce files carry audit mode")
	}
}

// mutate replaces one string in the golden base and expects a refusal
// mentioning want.
func TestStrictParserRefusals(t *testing.T) {
	base := string(golden(t, "golden-enforce-base.xml"))
	supp := string(golden(t, "golden-supplemental.xml"))
	cases := []struct {
		name, doc, old, new, want string
		supp                      bool
	}{
		{"unknown element", base, "<EKUs />", "<EKUs />\n  <Macros />", "Macros", false},
		{"unknown attribute", base, `<Rule>`, `<Rule Extra="1">`, "Rules", false},
		{"doctype", base, `<?xml version="1.0" encoding="utf-8"?>`, `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "x">]>`, "DOCTYPE", false},
		{"wrong namespace", base, `urn:schemas-microsoft-com:sipolicy`, `urn:x`, "namespace", false},
		{"other policy id", base, "<PolicyID>{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}</PolicyID>", "<PolicyID>{A244370E-44C9-4C06-B551-F6016E563076}</PolicyID>", "SecurityIQ base ID", false},
		{"lower-case guid", base, "<PolicyID>{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}</PolicyID>", "<PolicyID>{b7e4c2a1-5d3f-4e8b-9a61-3c5d2e7f0a11}</PolicyID>", "GUID", false},
		{"unknown option", base, "Disabled:Script Enforcement", "Enabled:Intelligent Security Graph Authorization", "refused", false},
		{"script enforcement on", base, "<Rule>\n      <Option>Disabled:Script Enforcement</Option>\n    </Rule>\n", "", "Script Enforcement", false},
		{"audit mismatch", base, "<Rule>\n      <Option>Enabled:UMCI</Option>", "<Rule>\n      <Option>Enabled:Audit Mode</Option>\n    </Rule>\n    <Rule>\n      <Option>Enabled:UMCI</Option>", "audit mode", false},
		{"kernel restricted", base, `<FileRuleRef RuleID="ID_ALLOW_SIQ_KERNEL_ALL" />`, `<FileRuleRef RuleID="ID_DENY_H_OLD_PUTTY" />`, "kernel", false},
		{"user allow all", base, `<FileRuleRef RuleID="ID_ALLOW_SIQ_AGENT_INSTALL" />`, `<FileRuleRef RuleID="ID_ALLOW_SIQ_AGENT_INSTALL" />` + "\n          " + `<FileRuleRef RuleID="ID_ALLOW_SIQ_KERNEL_ALL" />`, "allow-all", false},
		{"microsoft root missing", base, `<AllowedSigner SignerId="ID_SIGNER_SIQ_MS_06" />`, "", "06", false},
		{"agent path missing", base, `<FileRuleRef RuleID="ID_ALLOW_SIQ_AGENT_INSTALL" />`, "", "SecurityIQ path rule", false},
		{"deny wellknown", base, `<DeniedSigner SignerId="ID_SIGNER_D_REMOTE_TOOL" />`, `<DeniedSigner SignerId="ID_SIGNER_D_REMOTE_TOOL" />` + "\n          " + `<DeniedSigner SignerId="ID_SIGNER_SIQ_MS_04" />`, "", false},
		{"deny microsoft publisher", base, `<CertPublisher Value="Remote Tools GmbH" />`, `<CertPublisher Value="Microsoft Corporation" />`, "Microsoft", false},
		{"path deny", base, `<Deny ID="ID_DENY_H_OLD_PUTTY" FriendlyName="old-putty (putty.exe)" Hash="` + strings.Repeat("34", 32) + `" />`, `<Deny ID="ID_DENY_H_OLD_PUTTY" FriendlyName="x" FilePath="%WINDIR%\x\*" />`, "path deny", false},
		{"dangling ref", base, `<FileRuleRef RuleID="ID_DENY_H_OLD_PUTTY" />`, `<FileRuleRef RuleID="ID_NOPE" />`, "ID_NOPE", false},
		{"out of order", base, "  <EKUs />\n", "", "EKUs missing", false},
		{"hvci", base, "<HvciOptions>0</HvciOptions>", "<HvciOptions>2</HvciOptions>", "Hvci", false},
		{"ci signers", base, `<CiSigner SignerId="ID_SIGNER_D_REMOTE_TOOL" />`, "", "CiSigners", false},
		{"user path", supp, `%OSDRIVE%\Program Files\Acme\*`, `%OSDRIVE%\Users\Public\*`, "must start with", true},
		{"temp path", supp, `%OSDRIVE%\Program Files\Acme\*`, `%WINDIR%\Temp\*`, "user-writable", true},
		{"wildcard path", supp, `%OSDRIVE%\Program Files\Acme\*`, `%OSDRIVE%\Program Files\*\x.exe`, "characters", true},
		{"dotdot path", supp, `%OSDRIVE%\Program Files\Acme\*`, `%OSDRIVE%\Program Files\..\Users\*`, "", true},
		{"supp deny", supp, `<Allow ID="ID_ALLOW_H_FINANCE_TOOL"`, `<Deny ID="ID_ALLOW_H_FINANCE_TOOL"`, "", true},
		{"supp option", supp, "Enabled:Unsigned System Integrity Policy", "Enabled:UMCI", "only the option", true},
		{"supp base id", supp, "<BasePolicyID>{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}</BasePolicyID>", "<BasePolicyID>{A244370E-44C9-4C06-B551-F6016E563076}</BasePolicyID>", "BasePolicyID", true},
		{"whole CA signer", supp, `<CertPublisher Value="Acme Ltd" />` + "\n", "", "CertPublisher", true},
		{"quote in publisher", supp, `Acme Ltd`, `Acme &quot;Ltd&quot;`, "character", true},
		{"short hash", supp, strings.Repeat("12", 32), "1212", "Hash", true},
	}
	for _, tc := range cases {
		doc := strings.Replace(tc.doc, tc.old, tc.new, 1)
		if doc == tc.doc {
			t.Fatalf("%s: mutation did not apply", tc.name)
		}
		p, err := ParseSiPolicy([]byte(doc), maxSuppXML)
		if err == nil {
			if tc.supp {
				err = p.CheckSupplemental()
			} else {
				err = p.CheckBase(false)
			}
		}
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

func TestSectionRefusals(t *testing.T) {
	var sec map[string]interface{}
	if err := json.Unmarshal(golden(t, "golden-section-enforce.json"), &sec); err != nil {
		t.Fatal(err)
	}
	mk := func(mut func(map[string]interface{})) json.RawMessage {
		cp := map[string]interface{}{}
		for k, v := range sec {
			cp[k] = v
		}
		mut(cp)
		b, _ := json.Marshal(cp)
		return b
	}
	for name, raw := range map[string]json.RawMessage{
		"unknown key":    mk(func(m map[string]interface{}) { m["script"] = "x" }),
		"mode mismatch":  mk(func(m map[string]interface{}) { m["mode"] = "audit" }),
		"bad mode":       mk(func(m map[string]interface{}) { m["mode"] = "block" }),
		"version":        mk(func(m map[string]interface{}) { m["policy_version"] = "10.0.0.1" }),
		"no base":        mk(func(m map[string]interface{}) { delete(m, "base_xml") }),
		"rate":           mk(func(m map[string]interface{}) { m["event_rate_per_minute"] = 5 }),
		"key":            mk(func(m map[string]interface{}) { m["policy_key"] = "Bad Key" }),
		"disabled + xml": mk(func(m map[string]interface{}) { m["enabled"] = false }),
		"trailing":       append(mk(func(map[string]interface{}) {}), []byte(" {}")...),
	} {
		if _, err := parsePolicy(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if p, err := parsePolicy(nil); err != nil || p.Enabled {
		t.Fatalf("empty section: %v %+v", err, p)
	}
	if p, err := parsePolicy(json.RawMessage(`{"enabled":false}`)); err != nil || p.Enabled {
		t.Fatalf("disabled section: %v", err)
	}
}

func TestCIEventParsing(t *testing.T) {
	ev, ok := parseCIEvent(string(golden(t, "ci-3077.xml")))
	if !ok || ev.ID != EvBlock || ev.Record != 1002 || ev.policyID() != BasePolicyID {
		t.Fatalf("3077: %+v %v", ev, ok)
	}
	if h := hexHash(ev.get("SHA256 Hash"), 64); h != strings.Repeat("ab", 32) {
		t.Fatalf("sha256: %q", h)
	}
	sig, ok := parseCIEvent(string(golden(t, "ci-3089.xml")))
	if !ok || sig.Activity != ev.Activity {
		t.Fatalf("3089 activity: %q vs %q", sig.Activity, ev.Activity)
	}
	s, ok := sig.signer()
	if !ok || s.PublisherCN != "Contoso Tools Ltd" || s.IssuerTBSSHA256 != strings.Repeat("cd", 32) {
		t.Fatalf("signer: %+v", s)
	}
	if _, ok := parseCIEvent("<Event><System><EventID>4624</EventID><EventRecordID>1</EventRecordID></System></Event>"); ok {
		t.Fatal("unrelated event accepted")
	}
	if n, ok := recordOf(string(golden(t, "ci-3089.xml"))); !ok || n != 1003 {
		t.Fatalf("recordOf = %d", n)
	}
}
