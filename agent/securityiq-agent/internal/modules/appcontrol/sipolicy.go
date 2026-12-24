package appcontrol

// Strict reader and canonical writer for the App Control (WDAC) policy XML
// the server compiles (docs/agent/APP-CONTROL.md sections 3, 4 and 8.1).
//
// The reader knows only the schema subset SecurityIQ emits: any other
// element or attribute, a value outside its closed character set, a
// dangling reference or an element out of order refuses the document. The
// writer produces the canonical form from the parsed structure; the file
// Windows converts is always the writer's output, never the server's bytes.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The two SecurityIQ-owned policy IDs (multiple-policy format). Compiled
// in; the server uses the same values (app-control/compiler.ts).
const (
	BasePolicyID         = "{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}"
	SupplementalPolicyID = "{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A12}"
	// WindowsPlatformID is the App Control platform GUID for Windows.
	WindowsPlatformID = "{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}"
	siNamespace       = "urn:schemas-microsoft-com:sipolicy"

	TypeBase         = "Base Policy"
	TypeSupplemental = "Supplemental Policy"

	ScenarioKernel = 131
	ScenarioUser   = 12
)

// Rule options.
const (
	OptUMCI           = "Enabled:UMCI"
	OptAuditMode      = "Enabled:Audit Mode"
	OptUnsigned       = "Enabled:Unsigned System Integrity Policy"
	OptAdvancedBoot   = "Enabled:Advanced Boot Options Menu"
	OptBootAudit      = "Enabled:Boot Audit On Failure"
	OptNoReboot       = "Enabled:Update Policy No Reboot"
	OptSupplementals  = "Enabled:Allow Supplemental Policies"
	OptNoScriptEnforc = "Disabled:Script Enforcement"
)

// baseOptions: the closed set a base policy may carry; required are all
// but audit mode (present iff the section's mode is audit).
var baseOptions = []string{OptUMCI, OptUnsigned, OptAdvancedBoot, OptBootAudit, OptNoReboot, OptSupplementals, OptNoScriptEnforc, OptAuditMode}

// Well-known Microsoft roots the base template allows (APP-CONTROL.md 3).
var microsoftRoots = []string{"04", "05", "06", "07", "08"}

// The SecurityIQ path rules every base policy carries.
const (
	AgentInstallPath = `%OSDRIVE%\Program Files\SecurityIQ\*`
	AgentStatePath   = `%OSDRIVE%\ProgramData\SecurityIQ\*`
	kernelAllowAllID = "ID_ALLOW_SIQ_KERNEL_ALL"
)

// Limits (APP-CONTROL.md 5.1).
const (
	maxBaseXML  = 1 << 20
	maxSuppXML  = 2 << 20
	maxRules    = 4096
	maxSigners  = 512
	maxSettings = 8
	maxText     = 256
)

// FileRule is an Allow, Deny or FileAttrib element.
type FileRule struct {
	Kind               string // Allow | Deny | FileAttrib
	ID                 string
	FriendlyName       string
	FileName           string
	FilePath           string
	Hash               string // uppercase hex
	MinimumFileVersion string
	ProductName        string
}

// Signer is a Signer element.
type Signer struct {
	ID         string
	Name       string
	RootType   string // TBS | Wellknown
	RootValue  string // uppercase hex (TBS) or two hex digits (Wellknown)
	Publisher  string // CertPublisher Value, "" when absent
	FileAttrib []string
}

// Scenario is a SigningScenario element.
type Scenario struct {
	Value        int
	ID           string
	FriendlyName string
	Allowed      []string
	Denied       []string
	FileRuleRefs []string
}

// Setting is a PolicyInfo Information setting (Name or Id).
type Setting struct {
	ValueName string
	Value     string
}

// SiPolicy is the parsed policy.
type SiPolicy struct {
	PolicyType   string
	Version      string
	PlatformID   string
	PolicyID     string
	BasePolicyID string
	Options      []string
	FileRules    []FileRule
	Signers      []Signer
	Scenarios    []Scenario
	CiSigners    []string
	Settings     []Setting
}

var (
	idRe       = regexp.MustCompile(`^ID_[A-Z0-9_]{1,96}$`)
	guidRe     = regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$`)
	versionRe  = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$`)
	hashRe     = regexp.MustCompile(`^[0-9A-F]{64}$|^[0-9A-F]{40}$`) // Authenticode SHA-256 or SHA-1
	tbsRe      = regexp.MustCompile(`^[0-9A-F]{64}$|^[0-9A-F]{40}$|^[0-9A-F]{96}$|^[0-9A-F]{128}$`)
	wkRe       = regexp.MustCompile(`^[0-9A-F]{2}$`)
	fileNameRe = regexp.MustCompile(`^[A-Za-z0-9 ._()+,&'-]{1,128}$`)
	settingRe  = regexp.MustCompile(`^[A-Za-z0-9 ._()-]{1,128}$`)
	// pathCharRe: the characters a FilePath may contain (no wildcard but a
	// final \*, no quotes, no device or UNC syntax: checked below).
	pathCharRe = regexp.MustCompile(`^[A-Za-z0-9 %\\._()+,&'-]+(\\\*)?$`)
)

// allowedPathPrefixes are admin-writable locations (APP-CONTROL.md 3).
var allowedPathPrefixes = []string{`%OSDRIVE%\Program Files\`, `%OSDRIVE%\Program Files (x86)\`, `%WINDIR%\`}

// forbiddenPathParts are user-writable places refused anywhere in a path.
var forbiddenPathParts = []string{`\users\`, `\programdata\`, `\temp\`, `\tmp\`, `\downloads\`, `\appdata\`, `\windows\temp\`, `\tasks\`, `\tracing\`, `\debug\`}

// ── Generic strict tree ─────────────────────────────────────────────────

type node struct {
	name     string
	attrs    map[string]string
	order    []string
	children []*node
	text     string
}

func parseTree(data []byte) (*node, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.Entity = nil
	var stack []*node
	var root *node
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("not well-formed XML: %v", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Space != siNamespace {
				return nil, fmt.Errorf("element %s: namespace %q, want %s", t.Name.Local, t.Name.Space, siNamespace)
			}
			n := &node{name: t.Name.Local, attrs: map[string]string{}}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
					if a.Value != siNamespace {
						return nil, fmt.Errorf("namespace declaration %q refused", a.Value)
					}
					continue
				}
				if a.Name.Space != "" {
					return nil, fmt.Errorf("element %s: attribute %s:%s refused", n.name, a.Name.Space, a.Name.Local)
				}
				if _, dup := n.attrs[a.Name.Local]; dup {
					return nil, fmt.Errorf("element %s: duplicate attribute %s", n.name, a.Name.Local)
				}
				n.attrs[a.Name.Local] = a.Value
				n.order = append(n.order, a.Name.Local)
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, errors.New("more than one root element")
				}
				root = n
			} else {
				p := stack[len(stack)-1]
				if strings.TrimSpace(p.text) != "" {
					return nil, fmt.Errorf("element %s: mixed content", p.name)
				}
				p.children = append(p.children, n)
			}
			if len(stack) > 12 {
				return nil, errors.New("nested too deeply")
			}
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if strings.TrimSpace(string(t)) != "" {
					return nil, errors.New("text outside the root element")
				}
				continue
			}
			n := stack[len(stack)-1]
			if len(n.children) > 0 && strings.TrimSpace(string(t)) != "" {
				return nil, fmt.Errorf("element %s: mixed content", n.name)
			}
			n.text += string(t)
		case xml.ProcInst:
			if t.Target != "xml" {
				return nil, fmt.Errorf("processing instruction %s refused", t.Target)
			}
		case xml.Directive:
			return nil, errors.New("DOCTYPE and other directives are refused")
		case xml.Comment:
			// ignored
		}
	}
	if root == nil {
		return nil, errors.New("no root element")
	}
	return root, nil
}

func (n *node) only(attrs ...string) error {
	ok := map[string]bool{}
	for _, a := range attrs {
		ok[a] = true
	}
	for _, a := range n.order {
		if !ok[a] {
			return fmt.Errorf("element %s: attribute %s refused", n.name, a)
		}
	}
	return nil
}

func (n *node) leafText() (string, error) {
	if len(n.children) > 0 {
		return "", fmt.Errorf("element %s: must hold text only", n.name)
	}
	if len(n.attrs) > 0 {
		return "", fmt.Errorf("element %s: takes no attributes", n.name)
	}
	return strings.TrimSpace(n.text), nil
}

func (n *node) noText() error {
	if strings.TrimSpace(n.text) != "" {
		return fmt.Errorf("element %s: text refused", n.name)
	}
	return nil
}

func checkText(field, s string, max int) error {
	if len([]rune(s)) > max {
		return fmt.Errorf("%s: longer than %d characters", field, max)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '"' || r == '<' || r == '>' || r == '&' || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029' || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return fmt.Errorf("%s: character %U refused", field, r)
		}
	}
	return nil
}

// topOrder is the canonical order of SiPolicy's children (the order of
// Microsoft's example policies). Each appears exactly once except Settings.
var topOrder = []string{"VersionEx", "PlatformID", "Rules", "EKUs", "FileRules", "Signers", "SigningScenarios",
	"UpdatePolicySigners", "CiSigners", "HvciOptions", "BasePolicyID", "PolicyID", "Settings"}

// ParseSiPolicy reads and validates one policy document (schema subset and
// value rules; the semantic invariants are in CheckBase / CheckSupplemental).
func ParseSiPolicy(data []byte, max int) (*SiPolicy, error) {
	if len(data) == 0 {
		return nil, errors.New("empty policy XML")
	}
	if len(data) > max {
		return nil, fmt.Errorf("policy XML larger than %d bytes", max)
	}
	root, err := parseTree(data)
	if err != nil {
		return nil, err
	}
	if root.name != "SiPolicy" {
		return nil, fmt.Errorf("root element %s, want SiPolicy", root.name)
	}
	if err := root.only("PolicyType"); err != nil {
		return nil, err
	}
	if err := root.noText(); err != nil {
		return nil, err
	}
	p := &SiPolicy{PolicyType: root.attrs["PolicyType"]}
	if p.PolicyType != TypeBase && p.PolicyType != TypeSupplemental {
		return nil, fmt.Errorf("PolicyType %q, want %q or %q", p.PolicyType, TypeBase, TypeSupplemental)
	}
	pos := 0
	seen := map[string]bool{}
	for _, c := range root.children {
		i := pos
		for i < len(topOrder) && topOrder[i] != c.name {
			i++
		}
		if i == len(topOrder) {
			if indexOf(topOrder, c.name) >= 0 {
				return nil, fmt.Errorf("element %s out of order", c.name)
			}
			return nil, fmt.Errorf("element %s refused", c.name)
		}
		if seen[c.name] {
			return nil, fmt.Errorf("element %s repeated", c.name)
		}
		seen[c.name] = true
		pos = i
		if err := p.readTop(c); err != nil {
			return nil, err
		}
	}
	for _, req := range topOrder {
		if req != "Settings" && !seen[req] {
			return nil, fmt.Errorf("element %s missing", req)
		}
	}
	if err := p.checkRefs(); err != nil {
		return nil, err
	}
	return p, nil
}

func indexOf(ss []string, s string) int {
	for i, v := range ss {
		if v == s {
			return i
		}
	}
	return -1
}

func (p *SiPolicy) readTop(c *node) error {
	switch c.name {
	case "VersionEx", "PlatformID", "BasePolicyID", "PolicyID", "HvciOptions":
		v, err := c.leafText()
		if err != nil {
			return err
		}
		switch c.name {
		case "VersionEx":
			if !versionRe.MatchString(v) || !versionInRange(v) {
				return fmt.Errorf("VersionEx %q: want a.b.c.d, each 0-65535", v)
			}
			p.Version = v
		case "PlatformID":
			p.PlatformID = v
		case "BasePolicyID":
			if !guidRe.MatchString(v) {
				return fmt.Errorf("BasePolicyID %q: not an upper-case braced GUID", v)
			}
			p.BasePolicyID = v
		case "PolicyID":
			if !guidRe.MatchString(v) {
				return fmt.Errorf("PolicyID %q: not an upper-case braced GUID", v)
			}
			p.PolicyID = v
		case "HvciOptions":
			if v != "0" {
				return fmt.Errorf("HvciOptions %q: only 0 is accepted", v)
			}
		}
	case "Rules":
		if err := c.only(); err != nil {
			return err
		}
		for _, r := range c.children {
			if r.name != "Rule" || len(r.children) != 1 || r.children[0].name != "Option" || len(r.attrs) > 0 {
				return errors.New("Rules: only <Rule><Option>..</Option></Rule> is accepted")
			}
			o, err := r.children[0].leafText()
			if err != nil {
				return err
			}
			if indexOf(baseOptions, o) < 0 {
				return fmt.Errorf("rule option %q refused", o)
			}
			if indexOf(p.Options, o) >= 0 {
				return fmt.Errorf("rule option %q repeated", o)
			}
			p.Options = append(p.Options, o)
		}
	case "EKUs", "UpdatePolicySigners":
		if len(c.children) > 0 || len(c.attrs) > 0 || c.noText() != nil {
			return fmt.Errorf("%s must be empty", c.name)
		}
	case "FileRules":
		if err := c.only(); err != nil {
			return err
		}
		if len(c.children) > maxRules {
			return fmt.Errorf("more than %d file rules", maxRules)
		}
		for _, r := range c.children {
			fr, err := readFileRule(r)
			if err != nil {
				return err
			}
			p.FileRules = append(p.FileRules, fr)
		}
	case "Signers":
		if err := c.only(); err != nil {
			return err
		}
		if len(c.children) > maxSigners {
			return fmt.Errorf("more than %d signers", maxSigners)
		}
		for _, s := range c.children {
			sg, err := readSigner(s)
			if err != nil {
				return err
			}
			p.Signers = append(p.Signers, sg)
		}
	case "SigningScenarios":
		if err := c.only(); err != nil {
			return err
		}
		for _, s := range c.children {
			sc, err := readScenario(s)
			if err != nil {
				return err
			}
			p.Scenarios = append(p.Scenarios, sc)
		}
	case "CiSigners":
		if err := c.only(); err != nil {
			return err
		}
		for _, s := range c.children {
			if s.name != "CiSigner" || len(s.children) > 0 || s.noText() != nil {
				return errors.New("CiSigners: only <CiSigner SignerId=..> is accepted")
			}
			if err := s.only("SignerId"); err != nil {
				return err
			}
			p.CiSigners = append(p.CiSigners, s.attrs["SignerId"])
		}
	case "Settings":
		if err := c.only(); err != nil {
			return err
		}
		if len(c.children) > maxSettings {
			return fmt.Errorf("more than %d settings", maxSettings)
		}
		for _, s := range c.children {
			st, err := readSetting(s)
			if err != nil {
				return err
			}
			p.Settings = append(p.Settings, st)
		}
	}
	return nil
}

func versionInRange(v string) bool {
	for _, part := range strings.Split(v, ".") {
		n, err := strconv.Atoi(part)
		if err != nil || n > 65535 {
			return false
		}
	}
	return true
}

func readFileRule(r *node) (FileRule, error) {
	fr := FileRule{Kind: r.name}
	if len(r.children) > 0 || r.noText() != nil {
		return fr, fmt.Errorf("file rule %s: must be empty", r.name)
	}
	switch r.name {
	case "Allow", "Deny":
		if err := r.only("ID", "FriendlyName", "FileName", "FilePath", "Hash"); err != nil {
			return fr, err
		}
	case "FileAttrib":
		if err := r.only("ID", "FriendlyName", "FileName", "MinimumFileVersion", "ProductName"); err != nil {
			return fr, err
		}
	default:
		return fr, fmt.Errorf("file rule element %s refused", r.name)
	}
	a := r.attrs
	fr.ID, fr.FriendlyName, fr.FileName, fr.FilePath, fr.Hash = a["ID"], a["FriendlyName"], a["FileName"], a["FilePath"], a["Hash"]
	fr.MinimumFileVersion, fr.ProductName = a["MinimumFileVersion"], a["ProductName"]
	if !idRe.MatchString(fr.ID) {
		return fr, fmt.Errorf("file rule ID %q refused", fr.ID)
	}
	if err := checkText("FriendlyName", fr.FriendlyName, maxText); err != nil {
		return fr, fmt.Errorf("%s: %v", fr.ID, err)
	}
	if fr.ProductName != "" {
		if err := checkText("ProductName", fr.ProductName, maxText); err != nil {
			return fr, fmt.Errorf("%s: %v", fr.ID, err)
		}
	}
	if fr.MinimumFileVersion != "" && (!versionRe.MatchString(fr.MinimumFileVersion) || !versionInRange(fr.MinimumFileVersion)) {
		return fr, fmt.Errorf("%s: MinimumFileVersion %q refused", fr.ID, fr.MinimumFileVersion)
	}
	switch fr.Kind {
	case "Allow", "Deny":
		n := 0
		for _, v := range []string{fr.FileName, fr.FilePath, fr.Hash} {
			if v != "" {
				n++
			}
		}
		if n != 1 {
			return fr, fmt.Errorf("%s: exactly one of FileName, FilePath or Hash", fr.ID)
		}
		switch {
		case fr.Hash != "":
			if !hashRe.MatchString(fr.Hash) {
				return fr, fmt.Errorf("%s: Hash must be 64 or 40 upper-case hex digits (Authenticode SHA-256 or SHA-1)", fr.ID)
			}
		case fr.FilePath != "":
			if fr.Kind == "Deny" {
				return fr, fmt.Errorf("%s: path deny rules are refused", fr.ID)
			}
			if err := CheckRulePath(fr.FilePath); err != nil {
				return fr, fmt.Errorf("%s: %v", fr.ID, err)
			}
		case fr.FileName == "*":
			if fr.Kind != "Allow" || fr.ID != kernelAllowAllID {
				return fr, fmt.Errorf("%s: FileName=\"*\" is accepted only as %s", fr.ID, kernelAllowAllID)
			}
		default:
			return fr, fmt.Errorf("%s: a FileName rule without a signer is refused", fr.ID)
		}
	case "FileAttrib":
		if fr.FileName == "" && fr.ProductName == "" {
			return fr, fmt.Errorf("%s: FileAttrib needs FileName or ProductName", fr.ID)
		}
		if fr.FileName != "" && !fileNameRe.MatchString(fr.FileName) {
			return fr, fmt.Errorf("%s: FileName %q refused", fr.ID, fr.FileName)
		}
		if fr.MinimumFileVersion == "" {
			return fr, fmt.Errorf("%s: FileAttrib needs MinimumFileVersion", fr.ID)
		}
	}
	return fr, nil
}

// CheckRulePath validates an allow FilePath (APP-CONTROL.md 3): an
// admin-writable prefix, no user-writable component, no "..", no wildcard
// except a final \*.
func CheckRulePath(p string) error {
	if len(p) > 260 {
		return errors.New("path longer than 260 characters")
	}
	if !pathCharRe.MatchString(p) {
		return fmt.Errorf("path %q has characters outside the accepted set", p)
	}
	ok := false
	for _, pre := range allowedPathPrefixes {
		if strings.HasPrefix(strings.ToLower(p), strings.ToLower(pre)) && len(p) > len(pre) {
			ok = true
		}
	}
	if p == AgentStatePath {
		ok = true // the agent's own protected state folder (base template only)
	}
	if !ok {
		return fmt.Errorf("path %q: must start with %s", p, strings.Join(allowedPathPrefixes, ", "))
	}
	low := strings.ToLower(p) + `\`
	for _, bad := range forbiddenPathParts {
		if strings.Contains(low, bad) && p != AgentStatePath {
			return fmt.Errorf("path %q: user-writable location", p)
		}
	}
	for _, part := range strings.Split(p, `\`) {
		if part == ".." || part == "." {
			return fmt.Errorf("path %q: relative component", p)
		}
		if strings.Contains(part, "%") && part != "%OSDRIVE%" && part != "%WINDIR%" {
			return fmt.Errorf("path %q: only the %%OSDRIVE%% and %%WINDIR%% macros are accepted", p)
		}
	}
	if strings.Contains(p, `\\`) {
		return fmt.Errorf("path %q: empty component", p)
	}
	return nil
}

func readSigner(s *node) (Signer, error) {
	sg := Signer{}
	if s.name != "Signer" {
		return sg, fmt.Errorf("Signers: element %s refused", s.name)
	}
	if err := s.only("ID", "Name"); err != nil {
		return sg, err
	}
	if err := s.noText(); err != nil {
		return sg, err
	}
	sg.ID, sg.Name = s.attrs["ID"], s.attrs["Name"]
	if !idRe.MatchString(sg.ID) {
		return sg, fmt.Errorf("signer ID %q refused", sg.ID)
	}
	if sg.Name == "" {
		return sg, fmt.Errorf("signer %s: Name required", sg.ID)
	}
	if err := checkText("signer Name", sg.Name, maxText); err != nil {
		return sg, fmt.Errorf("%s: %v", sg.ID, err)
	}
	stage := 0 // 0 CertRoot, 1 CertPublisher, 2 FileAttribRef
	for _, c := range s.children {
		if len(c.children) > 0 || c.noText() != nil {
			return sg, fmt.Errorf("signer %s: %s must be empty", sg.ID, c.name)
		}
		switch c.name {
		case "CertRoot":
			if stage != 0 || sg.RootType != "" {
				return sg, fmt.Errorf("signer %s: CertRoot repeated or out of order", sg.ID)
			}
			if err := c.only("Type", "Value"); err != nil {
				return sg, err
			}
			sg.RootType, sg.RootValue = c.attrs["Type"], c.attrs["Value"]
			switch sg.RootType {
			case "TBS":
				if !tbsRe.MatchString(sg.RootValue) {
					return sg, fmt.Errorf("signer %s: TBS value must be upper-case hex", sg.ID)
				}
			case "Wellknown":
				if !wkRe.MatchString(sg.RootValue) {
					return sg, fmt.Errorf("signer %s: well-known root must be two hex digits", sg.ID)
				}
			default:
				return sg, fmt.Errorf("signer %s: CertRoot Type %q refused", sg.ID, sg.RootType)
			}
			stage = 1
		case "CertPublisher":
			if stage != 1 || sg.Publisher != "" {
				return sg, fmt.Errorf("signer %s: CertPublisher repeated or out of order", sg.ID)
			}
			if err := c.only("Value"); err != nil {
				return sg, err
			}
			sg.Publisher = c.attrs["Value"]
			if sg.Publisher == "" {
				return sg, fmt.Errorf("signer %s: empty CertPublisher", sg.ID)
			}
			if err := checkText("CertPublisher", sg.Publisher, maxText); err != nil {
				return sg, fmt.Errorf("%s: %v", sg.ID, err)
			}
			stage = 2
		case "FileAttribRef":
			if stage == 0 {
				return sg, fmt.Errorf("signer %s: FileAttribRef before CertRoot", sg.ID)
			}
			if err := c.only("RuleID"); err != nil {
				return sg, err
			}
			sg.FileAttrib = append(sg.FileAttrib, c.attrs["RuleID"])
			stage = 2
		default:
			return sg, fmt.Errorf("signer %s: element %s refused", sg.ID, c.name)
		}
	}
	if sg.RootType == "" {
		return sg, fmt.Errorf("signer %s: CertRoot missing", sg.ID)
	}
	if sg.RootType == "TBS" && sg.Publisher == "" {
		return sg, fmt.Errorf("signer %s: a TBS signer needs CertPublisher (no whole-CA rules)", sg.ID)
	}
	return sg, nil
}

func readScenario(s *node) (Scenario, error) {
	sc := Scenario{}
	if s.name != "SigningScenario" {
		return sc, fmt.Errorf("SigningScenarios: element %s refused", s.name)
	}
	if err := s.only("Value", "ID", "FriendlyName"); err != nil {
		return sc, err
	}
	v, err := strconv.Atoi(s.attrs["Value"])
	if err != nil || (v != ScenarioKernel && v != ScenarioUser) {
		return sc, fmt.Errorf("SigningScenario Value %q: want 131 or 12", s.attrs["Value"])
	}
	sc.Value, sc.ID, sc.FriendlyName = v, s.attrs["ID"], s.attrs["FriendlyName"]
	if !idRe.MatchString(sc.ID) {
		return sc, fmt.Errorf("SigningScenario ID %q refused", sc.ID)
	}
	if err := checkText("FriendlyName", sc.FriendlyName, maxText); err != nil {
		return sc, err
	}
	if len(s.children) != 1 || s.children[0].name != "ProductSigners" || len(s.children[0].attrs) > 0 {
		return sc, fmt.Errorf("SigningScenario %s: exactly one ProductSigners", sc.ID)
	}
	ps := s.children[0]
	order := []string{"AllowedSigners", "DeniedSigners", "FileRulesRef"}
	pos := -1
	for _, c := range ps.children {
		i := indexOf(order, c.name)
		if i <= pos {
			return sc, fmt.Errorf("SigningScenario %s: %s refused, repeated or out of order", sc.ID, c.name)
		}
		pos = i
		if len(c.attrs) > 0 || c.noText() != nil {
			return sc, fmt.Errorf("SigningScenario %s: %s takes no attributes or text", sc.ID, c.name)
		}
		child, attr := map[string]string{"AllowedSigners": "AllowedSigner", "DeniedSigners": "DeniedSigner", "FileRulesRef": "FileRuleRef"}[c.name],
			map[string]string{"AllowedSigners": "SignerId", "DeniedSigners": "SignerId", "FileRulesRef": "RuleID"}[c.name]
		for _, r := range c.children {
			if r.name != child || len(r.children) > 0 || r.noText() != nil {
				return sc, fmt.Errorf("SigningScenario %s: %s may hold only %s", sc.ID, c.name, child)
			}
			if err := r.only(attr); err != nil {
				return sc, err
			}
			ref := r.attrs[attr]
			switch c.name {
			case "AllowedSigners":
				sc.Allowed = append(sc.Allowed, ref)
			case "DeniedSigners":
				sc.Denied = append(sc.Denied, ref)
			default:
				sc.FileRuleRefs = append(sc.FileRuleRefs, ref)
			}
		}
	}
	return sc, nil
}

func readSetting(s *node) (Setting, error) {
	st := Setting{}
	if s.name != "Setting" {
		return st, fmt.Errorf("Settings: element %s refused", s.name)
	}
	if err := s.only("Provider", "Key", "ValueName"); err != nil {
		return st, err
	}
	if s.attrs["Provider"] != "PolicyInfo" || s.attrs["Key"] != "Information" {
		return st, errors.New("Settings: only PolicyInfo/Information settings are accepted")
	}
	st.ValueName = s.attrs["ValueName"]
	if st.ValueName != "Name" && st.ValueName != "Id" {
		return st, fmt.Errorf("Settings: ValueName %q refused (Name or Id)", st.ValueName)
	}
	if len(s.children) != 1 || s.children[0].name != "Value" || len(s.children[0].children) != 1 || s.children[0].children[0].name != "String" {
		return st, errors.New("Settings: <Value><String>..</String></Value> expected")
	}
	v, err := s.children[0].children[0].leafText()
	if err != nil {
		return st, err
	}
	if !settingRe.MatchString(v) {
		return st, fmt.Errorf("Settings %s: value %q refused", st.ValueName, v)
	}
	st.Value = v
	return st, nil
}

// checkRefs: unique IDs and every reference resolves to the right kind.
func (p *SiPolicy) checkRefs() error {
	rules := map[string]FileRule{}
	for _, r := range p.FileRules {
		if _, dup := rules[r.ID]; dup {
			return fmt.Errorf("file rule ID %s repeated", r.ID)
		}
		rules[r.ID] = r
	}
	signers := map[string]Signer{}
	for _, s := range p.Signers {
		if _, dup := signers[s.ID]; dup {
			return fmt.Errorf("signer ID %s repeated", s.ID)
		}
		if _, dup := rules[s.ID]; dup {
			return fmt.Errorf("ID %s used for a rule and a signer", s.ID)
		}
		for _, ref := range s.FileAttrib {
			if r, ok := rules[ref]; !ok || r.Kind != "FileAttrib" {
				return fmt.Errorf("signer %s: FileAttribRef %s does not name a FileAttrib", s.ID, ref)
			}
		}
		signers[s.ID] = s
	}
	scen := map[int]bool{}
	for _, sc := range p.Scenarios {
		if scen[sc.Value] {
			return fmt.Errorf("SigningScenario %d repeated", sc.Value)
		}
		scen[sc.Value] = true
		for _, ref := range append(append([]string{}, sc.Allowed...), sc.Denied...) {
			if _, ok := signers[ref]; !ok {
				return fmt.Errorf("SigningScenario %s: signer %s not defined", sc.ID, ref)
			}
		}
		for _, ref := range sc.FileRuleRefs {
			r, ok := rules[ref]
			if !ok || r.Kind == "FileAttrib" {
				return fmt.Errorf("SigningScenario %s: FileRuleRef %s does not name an Allow or Deny rule", sc.ID, ref)
			}
		}
	}
	for _, ref := range p.CiSigners {
		if _, ok := signers[ref]; !ok {
			return fmt.Errorf("CiSigner %s not defined", ref)
		}
	}
	return nil
}

func (p *SiPolicy) has(opt string) bool { return indexOf(p.Options, opt) >= 0 }

func (p *SiPolicy) scenario(v int) *Scenario {
	for i := range p.Scenarios {
		if p.Scenarios[i].Value == v {
			return &p.Scenarios[i]
		}
	}
	return nil
}

func (p *SiPolicy) rule(id string) *FileRule {
	for i := range p.FileRules {
		if p.FileRules[i].ID == id {
			return &p.FileRules[i]
		}
	}
	return nil
}

func (p *SiPolicy) signer(id string) *Signer {
	for i := range p.Signers {
		if p.Signers[i].ID == id {
			return &p.Signers[i]
		}
	}
	return nil
}

// Audit reports whether the policy is in audit mode.
func (p *SiPolicy) Audit() bool { return p.has(OptAuditMode) }

// CheckBase enforces the base-policy invariants (APP-CONTROL.md 8.1).
func (p *SiPolicy) CheckBase(audit bool) error {
	if p.PolicyType != TypeBase {
		return errors.New("base policy: PolicyType is not Base Policy")
	}
	if p.PolicyID != BasePolicyID || p.BasePolicyID != BasePolicyID {
		return fmt.Errorf("base policy: PolicyID and BasePolicyID must both be the SecurityIQ base ID %s", BasePolicyID)
	}
	if p.PlatformID != WindowsPlatformID {
		return fmt.Errorf("base policy: PlatformID must be %s", WindowsPlatformID)
	}
	for _, o := range baseOptions {
		if o == OptAuditMode {
			continue
		}
		if !p.has(o) {
			return fmt.Errorf("base policy: required option %q missing", o)
		}
	}
	if p.Audit() != audit {
		return fmt.Errorf("base policy: audit mode option %v does not match the section's mode", p.Audit())
	}
	k := p.scenario(ScenarioKernel)
	if k == nil || len(k.Allowed) > 0 || len(k.Denied) > 0 || len(k.FileRuleRefs) != 1 || k.FileRuleRefs[0] != kernelAllowAllID {
		return fmt.Errorf("base policy: the kernel scenario must hold exactly the allow-all rule %s (drivers are never restricted)", kernelAllowAllID)
	}
	if r := p.rule(kernelAllowAllID); r == nil || r.Kind != "Allow" || r.FileName != "*" {
		return errors.New("base policy: kernel allow-all rule missing")
	}
	u := p.scenario(ScenarioUser)
	if u == nil {
		return errors.New("base policy: user-mode scenario missing")
	}
	if len(p.Scenarios) != 2 {
		return errors.New("base policy: exactly the kernel and user-mode scenarios")
	}
	// Microsoft roots allowed in user mode.
	for _, root := range microsoftRoots {
		found := false
		for _, id := range u.Allowed {
			if s := p.signer(id); s != nil && s.RootType == "Wellknown" && s.RootValue == root && s.Publisher == "" && len(s.FileAttrib) == 0 {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("base policy: Microsoft well-known root %s is not allowed in user mode", root)
		}
	}
	// The SecurityIQ path rules.
	for _, want := range []string{AgentInstallPath, AgentStatePath} {
		found := false
		for _, id := range u.FileRuleRefs {
			if r := p.rule(id); r != nil && r.Kind == "Allow" && r.FilePath == want {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("base policy: SecurityIQ path rule %s missing", want)
		}
	}
	for _, id := range u.FileRuleRefs {
		if r := p.rule(id); r != nil && r.FileName == "*" {
			return errors.New("base policy: an allow-all rule in user mode is refused")
		}
	}
	// Denies never hit Microsoft or the agent.
	for _, id := range u.Denied {
		s := p.signer(id)
		if s.RootType == "Wellknown" {
			return fmt.Errorf("base policy: deny signer %s names a well-known root", id)
		}
		if strings.Contains(strings.ToLower(s.Publisher), "microsoft") {
			return fmt.Errorf("base policy: deny signer %s names a Microsoft publisher", id)
		}
		if indexOf(u.Allowed, id) >= 0 {
			return fmt.Errorf("base policy: signer %s both allowed and denied", id)
		}
	}
	for _, id := range u.FileRuleRefs {
		r := p.rule(id)
		if r.Kind == "Deny" && r.Hash == "" {
			return fmt.Errorf("base policy: deny rule %s must be a hash rule", id)
		}
	}
	return p.checkCiSigners(u)
}

// CheckSupplemental enforces the supplemental-policy invariants.
func (p *SiPolicy) CheckSupplemental() error {
	if p.PolicyType != TypeSupplemental {
		return errors.New("supplemental policy: PolicyType is not Supplemental Policy")
	}
	if p.PolicyID != SupplementalPolicyID || p.BasePolicyID != BasePolicyID {
		return fmt.Errorf("supplemental policy: PolicyID must be %s and BasePolicyID %s", SupplementalPolicyID, BasePolicyID)
	}
	if p.PlatformID != WindowsPlatformID {
		return fmt.Errorf("supplemental policy: PlatformID must be %s", WindowsPlatformID)
	}
	if len(p.Options) != 1 || p.Options[0] != OptUnsigned {
		return fmt.Errorf("supplemental policy: only the option %q is accepted", OptUnsigned)
	}
	if len(p.Scenarios) != 1 || p.Scenarios[0].Value != ScenarioUser {
		return errors.New("supplemental policy: exactly one user-mode scenario")
	}
	u := &p.Scenarios[0]
	if len(u.Denied) > 0 {
		return errors.New("supplemental policy: deny signers are refused (deny rules live in the base)")
	}
	for _, id := range u.FileRuleRefs {
		r := p.rule(id)
		if r.Kind != "Allow" || r.FileName == "*" {
			return fmt.Errorf("supplemental policy: rule %s must be a hash or path allow rule", id)
		}
	}
	for _, r := range p.FileRules {
		if r.Kind == "Deny" {
			return fmt.Errorf("supplemental policy: deny rule %s refused", r.ID)
		}
	}
	for _, id := range u.Allowed {
		if s := p.signer(id); s.RootType != "TBS" {
			return fmt.Errorf("supplemental policy: signer %s must be a publisher (TBS) signer", id)
		}
	}
	return p.checkCiSigners(u)
}

// checkCiSigners: CiSigners lists exactly the user-mode signers.
func (p *SiPolicy) checkCiSigners(u *Scenario) error {
	want := append(append([]string{}, u.Allowed...), u.Denied...)
	got := append([]string{}, p.CiSigners...)
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(want, ",") != strings.Join(got, ",") {
		return errors.New("CiSigners must list exactly the user-mode allowed and denied signers")
	}
	return nil
}

// WithMode returns a copy with the audit-mode option set as asked (the
// guardrail audit variant, and the reverse for tests). Nothing else changes.
func (p *SiPolicy) WithMode(audit bool) *SiPolicy {
	cp := *p
	cp.Options = nil
	for _, o := range p.Options {
		if o != OptAuditMode {
			cp.Options = append(cp.Options, o)
		}
	}
	if audit {
		cp.Options = append(cp.Options, OptAuditMode)
	}
	return &cp
}

// Name returns the PolicyInfo Name setting.
func (p *SiPolicy) Name() string {
	for _, s := range p.Settings {
		if s.ValueName == "Name" {
			return s.Value
		}
	}
	return ""
}

// ── Canonical writer ────────────────────────────────────────────────────

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s)) // & < > " ' (and controls, refused earlier)
	return b.String()
}

// Marshal writes the canonical XML (UTF-8, two-space indent, CRLF-free).
// The server's compiler writes the same bytes for the same policy.
func (p *SiPolicy) Marshal() []byte {
	var b strings.Builder
	w := func(indent int, format string, a ...interface{}) {
		b.WriteString(strings.Repeat("  ", indent))
		fmt.Fprintf(&b, format, a...)
		b.WriteString("\n")
	}
	attr := func(name, v string) string {
		if v == "" {
			return ""
		}
		return fmt.Sprintf(` %s="%s"`, name, esc(v))
	}
	w(0, `<?xml version="1.0" encoding="utf-8"?>`)
	w(0, `<SiPolicy xmlns="%s" PolicyType="%s">`, siNamespace, esc(p.PolicyType))
	w(1, `<VersionEx>%s</VersionEx>`, p.Version)
	w(1, `<PlatformID>%s</PlatformID>`, p.PlatformID)
	if len(p.Options) == 0 {
		w(1, `<Rules />`)
	} else {
		w(1, `<Rules>`)
		for _, o := range p.Options {
			w(2, `<Rule>`)
			w(3, `<Option>%s</Option>`, esc(o))
			w(2, `</Rule>`)
		}
		w(1, `</Rules>`)
	}
	w(1, `<EKUs />`)
	if len(p.FileRules) == 0 {
		w(1, `<FileRules />`)
	} else {
		w(1, `<FileRules>`)
		for _, r := range p.FileRules {
			w(2, `<%s%s%s%s%s%s%s%s />`, r.Kind, attr("ID", r.ID), attr("FriendlyName", r.FriendlyName), attr("FileName", r.FileName),
				attr("FilePath", r.FilePath), attr("Hash", r.Hash), attr("MinimumFileVersion", r.MinimumFileVersion), attr("ProductName", r.ProductName))
		}
		w(1, `</FileRules>`)
	}
	if len(p.Signers) == 0 {
		w(1, `<Signers />`)
	} else {
		w(1, `<Signers>`)
		for _, s := range p.Signers {
			w(2, `<Signer ID="%s" Name="%s">`, esc(s.ID), esc(s.Name))
			w(3, `<CertRoot Type="%s" Value="%s" />`, esc(s.RootType), esc(s.RootValue))
			if s.Publisher != "" {
				w(3, `<CertPublisher Value="%s" />`, esc(s.Publisher))
			}
			for _, r := range s.FileAttrib {
				w(3, `<FileAttribRef RuleID="%s" />`, esc(r))
			}
			w(2, `</Signer>`)
		}
		w(1, `</Signers>`)
	}
	w(1, `<SigningScenarios>`)
	for _, sc := range p.Scenarios {
		w(2, `<SigningScenario Value="%d" ID="%s" FriendlyName="%s">`, sc.Value, esc(sc.ID), esc(sc.FriendlyName))
		w(3, `<ProductSigners>`)
		list := func(outer, inner, attrName string, ids []string) {
			if len(ids) == 0 {
				return
			}
			w(4, `<%s>`, outer)
			for _, id := range ids {
				w(5, `<%s %s="%s" />`, inner, attrName, esc(id))
			}
			w(4, `</%s>`, outer)
		}
		list("AllowedSigners", "AllowedSigner", "SignerId", sc.Allowed)
		list("DeniedSigners", "DeniedSigner", "SignerId", sc.Denied)
		list("FileRulesRef", "FileRuleRef", "RuleID", sc.FileRuleRefs)
		w(3, `</ProductSigners>`)
		w(2, `</SigningScenario>`)
	}
	w(1, `</SigningScenarios>`)
	w(1, `<UpdatePolicySigners />`)
	if len(p.CiSigners) == 0 {
		w(1, `<CiSigners />`)
	} else {
		w(1, `<CiSigners>`)
		for _, id := range p.CiSigners {
			w(2, `<CiSigner SignerId="%s" />`, esc(id))
		}
		w(1, `</CiSigners>`)
	}
	w(1, `<HvciOptions>0</HvciOptions>`)
	w(1, `<BasePolicyID>%s</BasePolicyID>`, p.BasePolicyID)
	w(1, `<PolicyID>%s</PolicyID>`, p.PolicyID)
	if len(p.Settings) > 0 {
		w(1, `<Settings>`)
		for _, s := range p.Settings {
			w(2, `<Setting Provider="PolicyInfo" Key="Information" ValueName="%s">`, esc(s.ValueName))
			w(3, `<Value>`)
			w(4, `<String>%s</String>`, esc(s.Value))
			w(3, `</Value>`)
			w(2, `</Setting>`)
		}
		w(1, `</Settings>`)
	}
	w(0, `</SiPolicy>`)
	return []byte(b.String())
}
