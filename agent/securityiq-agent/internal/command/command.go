// Package command defines the closed set of actions the control plane may ask
// an agent to perform, and how the agent verifies a request before acting.
//
// CONTRACT — owned by the core lane.
//
// There is no RUN_COMMAND, no EXECUTE_SCRIPT and no shell. This mirrors the
// server's ACTION_CATALOGUE (services/security-api/src/modules/response/
// action-catalogue.ts): an agent with a generic execution primitive is a
// fleet-wide remote-code-execution platform, whatever controls sit in front.
//
// Every command is:
//   - one of the Types below, with parameters checked against its Spec;
//   - signed by the control-plane command key (Ed25519), separate from TLS;
//   - bound to this device and to a decision-gate approval reference;
//   - short-lived (ExpiresAt), and executed at most once (ID replay check).
//
// Adding a Type: add the Spec here, the matching entry in the server
// catalogue, the proto enum value, and a test. All in one commit.
package command

import (
	"errors"
	"fmt"
	"github.com/securityiq/agent/internal/command/pathsafe"
	"github.com/securityiq/agent/internal/sigkey"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Type is a command name. Names that exist in the server catalogue keep the
// server's spelling exactly.
type Type string

const (
	// Response actions — server catalogue, mode edr_delegate.
	TerminateProcess Type = "TERMINATE_PROCESS"
	BlockProcess     Type = "BLOCK_PROCESS"
	QuarantineFile   Type = "QUARANTINE_FILE"
	BlockHash        Type = "BLOCK_HASH"
	IsolateEndpoint  Type = "ISOLATE_ENDPOINT"

	// Reversals of the reversible response actions above.
	UnblockProcess   Type = "UNBLOCK_PROCESS"
	RestoreFile      Type = "RESTORE_FILE"
	UnblockHash      Type = "UNBLOCK_HASH"
	ReleaseIsolation Type = "RELEASE_ISOLATION"

	// Agent operations — need server catalogue entries before first use.
	RunApprovedQuery Type = "RUN_APPROVED_QUERY" // query id from the approved catalogue, never SQL text
	CollectArtefact  Type = "COLLECT_ARTEFACT"   // artefact id from the approved catalogue
	ScanPath         Type = "SCAN_PATH"
	// ScanDevice runs an on-demand quick or full scan whose roots the
	// device chooses from its own signed prevent policy (decision 15):
	// scope "quick" (drop locations) or "full" (schedule paths, else every
	// local fixed volume). No path is ever sent.
	ScanDevice     Type = "SCAN_DEVICE"
	InstallPatches Type = "INSTALL_PATCHES" // patch ids from the approved catalogue
	RefreshPolicy  Type = "REFRESH_POLICY"

	// Software from the approved, signed package catalogue (decision 4).
	InstallSoftware   Type = "INSTALL_SOFTWARE"
	UninstallSoftware Type = "UNINSTALL_SOFTWARE"

	// Point the operating system's DNS client at the webfilter resolver, and
	// undo it (decision 14; rule 7: system DNS changes only in a command).
	ApplyDNSFilter  Type = "APPLY_DNS_FILTER"
	RemoveDNSFilter Type = "REMOVE_DNS_FILTER"

	// Device control (decision 14 batch F1, docs/agent/DEVICE-CONTROL.md):
	// enforce the signed devicecontrol section whose SHA-256 the command
	// names, undo all enforcement (break glass), and a time-limited,
	// two-person-approved allow for one device, and its early end.
	ApplyDeviceControl     Type = "APPLY_DEVICE_CONTROL"
	RemoveDeviceControl    Type = "REMOVE_DEVICE_CONTROL"
	AllowDeviceTemporarily Type = "ALLOW_DEVICE_TEMPORARILY"
	RevokeDeviceException  Type = "REVOKE_DEVICE_EXCEPTION"
	// Enforce a configuration baseline from the fixed remediation catalogue
	// of the config module, and restore what was there before (decision 14,
	// batch F3; docs/agent/CONFIG-ENFORCEMENT.md).
	ApplyConfigBaseline Type = "APPLY_CONFIG_BASELINE"
	RevertConfig        Type = "REVERT_CONFIG"

	// Enforce the managed host-firewall rule set from the signed `firewall`
	// policy section whose SHA-256 the command names, and remove it
	// (decision 14, batch F2; rule 7: firewall changes only in a command).
	ApplyFirewallPolicy  Type = "APPLY_FIREWALL_POLICY"
	RemoveFirewallPolicy Type = "REMOVE_FIREWALL_POLICY"

	// Arm and disarm endpoint DLP blocking for the signed `dlp` section whose
	// SHA-256 the command names (decision 15, docs/agent/scope/netdata.md;
	// rule 7: without it the dlp module only audits).
	ApplyDLPPolicy  Type = "APPLY_DLP_POLICY"
	RemoveDLPPolicy Type = "REMOVE_DLP_POLICY"
	// View-only remote assistance (decision 14, batch D2;
	// docs/agent/REMOTE-ASSISTANCE.md): ask the logged-in user to share
	// their screen with a named technician through a named relay until
	// endsAt, and end that session. Nothing is shared without the user's
	// consent on the device; there is no input, file or command path.
	StartAssistSession Type = "START_ASSIST_SESSION"
	EndAssistSession   Type = "END_ASSIST_SESSION"
	// Run one patch assessment now instead of waiting for the schedule
	// (decision 15, scope lane itops): read-only, no parameters; the result
	// is a patch_status assessment with reason "on_demand".
	AssessPatches Type = "ASSESS_PATCHES"
	// Read the container images stored on a Linux host (docker overlay2 and
	// containers-storage image stores) and report their OS packages for
	// CVE matching (decision 15; docs/agent/CONTRACTS.md "Container image
	// inventory"). Read-only: no daemon is contacted, nothing is run.
	CollectContainerImages Type = "COLLECT_CONTAINER_IMAGES"

	// Agent control and guardrails (lane agentctl,
	// docs/agent/AGENT-CONTROL-GUARDRAILS.md). Owned by the core-registered
	// agentctl module (internal/guard).
	//
	// SetSafeMode turns monitoring-only safe mode on or off for this device
	// (state "on" | "off"). It only ever removes enforcement (isolation in
	// force is kept), so no approval at the agent.
	SetSafeMode Type = "SET_SAFE_MODE"
	// ResetCircuitBreaker returns a module tripped to audit-only by a
	// circuit breaker to enforcing ("all" for every tripped module). A
	// breaker never recovers by itself.
	ResetCircuitBreaker Type = "RESET_CIRCUIT_BREAKER"
	// RollbackAgentUpdate refuses one staged or installed agent binary
	// (version and SHA-256): the staged copy is removed and rejected, an
	// installed one is replaced by the binary this device ran before it. It
	// never installs an older release from the server (SR-07).
	RollbackAgentUpdate Type = "ROLLBACK_AGENT_UPDATE"
	// SetUninstallCode stores the verifier of this device's offline
	// break-glass uninstall code (PBKDF2, never the code) and its generation.
	SetUninstallCode Type = "SET_UNINSTALL_CODE"

	// App Control (decision 17, SME EPP-01; docs/agent/APP-CONTROL.md):
	// apply the SecurityIQ Windows App Control policy pair from the signed
	// `appcontrol` section whose SHA-256 the command names, in the mode it
	// names, and remove that pair (rule 7: policies change only in a
	// command).
	ApplyAppControlPolicy  Type = "APPLY_APP_CONTROL_POLICY"
	RemoveAppControlPolicy Type = "REMOVE_APP_CONTROL_POLICY"

	// BitLocker (decision 17, SME MGT-02.1; docs/agent/BITLOCKER-RANSOMWARE.md 2):
	// escrow the recovery password protectors of a volume to the control
	// plane, rotate a viewed recovery password (new protector escrowed
	// before the old one is deleted), and turn BitLocker on (TPM plus a
	// recovery password, escrow first; two-person approval).
	EscrowBitLockerKey Type = "ESCROW_BITLOCKER_KEY"
	RotateBitLockerKey Type = "ROTATE_BITLOCKER_KEY"
	EnableBitLocker    Type = "ENABLE_BITLOCKER"
)

// BitLocker command parameters are catalogue ids: `volume` is the drive
// letter in lower case without the colon ("c"), `protectorId` a protector
// GUID in lower case without braces, `addProtector` only "yes". The
// bitlocker module (and the server) check these shapes on top of the kind.
var (
	BitLockerVolumeRe    = regexp.MustCompile(`^[a-z]$`)
	BitLockerProtectorRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// AppControlModes are the APPLY_APP_CONTROL_POLICY modes. The module refuses
// a mode that differs from the section's; the guard gates only enforce.
var AppControlModes = []string{"audit", "enforce"}

// SafeModeStates are the SET_SAFE_MODE states.
var SafeModeStates = []string{"on", "off"}

// GuardOverrideParam is the optional parameter that carries a two-person
// override of a protected-asset guardrail (AGENT-CONTROL-GUARDRAILS.md C.2).
// The control plane adds it only after the override was approved; the
// agent's guard refuses the protected command without it.
const GuardOverrideParam = "guardOverride"

// ParamKind constrains a parameter value.
type ParamKind string

const (
	KindPID  ParamKind = "pid"
	KindName ParamKind = "process_name"
	// KindLocalPath is an absolute path on a local volume of this device:
	// pathsafe.Local. UNC, device and namespace paths, network drives,
	// relative paths and '..' are refused (security review SR-04). It
	// replaced "abs_path", which accepted UNC paths.
	KindLocalPath ParamKind = "local_abs_path"
	KindSHA256    ParamKind = "sha256"
	KindCatalogID ParamKind = "catalog_id"
	KindIDList    ParamKind = "catalog_id_list"
	// KindUnixTime is a Unix timestamp in seconds (e.g. a block's expiry).
	KindUnixTime ParamKind = "unix_time"
	// KindUSBDevice is "vvvv:pppp" or "vvvv:pppp:serial": USB vendor and
	// product id (lowercase hex) and an optional serial of
	// [A-Za-z0-9._-]{1,64}.
	KindUSBDevice ParamKind = "usb_device_id"
	// KindConfigItems is a list of configuration baseline items:
	// `id=mode[,name:value]*` joined by ';' (CONFIG-ENFORCEMENT.md section 4).
	// Only the syntax is checked here: ids are catalogue ids resolved by the
	// config module against its fixed catalogue, values are bounded decimal
	// integers. No path, name of a setting or command can be expressed.
	KindConfigItems ParamKind = "config_items"
	// KindPrincipal is an account name shown to a user (the technician of
	// a remote-assistance session): local@domain, ASCII, at most 255 bytes.
	KindPrincipal ParamKind = "principal"
	// KindDisplayText is short text shown to a user and never interpreted:
	// 1-200 code points of letters, marks, numbers, dashes (Pd), spaces
	// and the punctuation in DisplayTextPunctuation, with at least one non-space.
	// No control, format (bidirectional override) or other separator
	// characters, so it cannot reorder or hide text in a prompt.
	KindDisplayText ParamKind = "display_text"
)

// DisplayTextPunctuation is the punctuation KindDisplayText allows.
const DisplayTextPunctuation = ".,:;!?'\"()[]/#&+-_@%*="

// MaxDisplayTextRunes bounds KindDisplayText.
const MaxDisplayTextRunes = 200

// Param declares one parameter.
type Param struct {
	Name     string
	Kind     ParamKind
	Required bool
}

// Spec declares what a command needs and how dangerous it is.
type Spec struct {
	Type       Type
	Params     []Param
	Reversible bool
	ReversedBy Type
	// NeedsApproval: the command must carry a decision-gate approval reference.
	NeedsApproval bool
}

var catalogue = map[Type]Spec{
	TerminateProcess: {Type: TerminateProcess, NeedsApproval: true,
		Params: []Param{{"pid", KindPID, true}, {"processName", KindName, true}, {"guardOverride", KindCatalogID, false}}},
	// expiresAt (optional): the block lifts itself at that time, so a block
	// set during an investigation cannot outlive it by accident. Decision 1.
	BlockProcess: {Type: BlockProcess, NeedsApproval: true, Reversible: true, ReversedBy: UnblockProcess,
		Params: []Param{{"processName", KindName, true}, {"expiresAt", KindUnixTime, false}, {"guardOverride", KindCatalogID, false}}},
	QuarantineFile: {Type: QuarantineFile, NeedsApproval: true, Reversible: true, ReversedBy: RestoreFile,
		Params: []Param{{"path", KindLocalPath, true}, {"sha256", KindSHA256, false}, {"guardOverride", KindCatalogID, false}}},
	BlockHash: {Type: BlockHash, NeedsApproval: true, Reversible: true, ReversedBy: UnblockHash,
		Params: []Param{{"sha256", KindSHA256, true}, {"expiresAt", KindUnixTime, false}, {"guardOverride", KindCatalogID, false}}},
	// guardOverride (optional, all five above): a two-person override of a
	// protected-asset guardrail; see GuardOverrideParam.
	IsolateEndpoint: {Type: IsolateEndpoint, NeedsApproval: true, Reversible: true, ReversedBy: ReleaseIsolation,
		Params: []Param{{"guardOverride", KindCatalogID, false}}},

	UnblockProcess:   {Type: UnblockProcess, NeedsApproval: true, Params: []Param{{"processName", KindName, true}}},
	RestoreFile:      {Type: RestoreFile, NeedsApproval: true, Params: []Param{{"quarantineId", KindCatalogID, true}}},
	UnblockHash:      {Type: UnblockHash, NeedsApproval: true, Params: []Param{{"sha256", KindSHA256, true}}},
	ReleaseIsolation: {Type: ReleaseIsolation, NeedsApproval: true},

	RunApprovedQuery: {Type: RunApprovedQuery, Params: []Param{{"queryId", KindCatalogID, true}}},
	CollectArtefact:  {Type: CollectArtefact, NeedsApproval: true, Params: []Param{{"artefactId", KindCatalogID, true}}},
	ScanPath:         {Type: ScanPath, Params: []Param{{"path", KindLocalPath, true}}},
	// scope is "quick" or "full" (ScanScopes); prevent refuses anything else.
	// Read-only like SCAN_PATH, so no approval.
	ScanDevice:     {Type: ScanDevice, Params: []Param{{"scope", KindCatalogID, true}}},
	InstallPatches: {Type: InstallPatches, NeedsApproval: true, Params: []Param{{"patchIds", KindIDList, true}}},
	RefreshPolicy:  {Type: RefreshPolicy},

	// softwareId is a catalogue id; the package itself is a signed artefact.
	// No installer path, URL or command line is ever sent (rule 1).
	InstallSoftware:   {Type: InstallSoftware, NeedsApproval: true, Params: []Param{{"softwareId", KindCatalogID, true}}},
	UninstallSoftware: {Type: UninstallSoftware, NeedsApproval: true, Params: []Param{{"softwareId", KindCatalogID, true}}},

	// No parameters: the resolver address comes from the signed webfilter
	// policy, never from the command. No approval: DNS client configuration
	// only, reversible, like SCAN_PATH (ZTNA-SWG-DESIGN.md 5.2).
	ApplyDNSFilter:  {Type: ApplyDNSFilter, Reversible: true, ReversedBy: RemoveDNSFilter},
	RemoveDNSFilter: {Type: RemoveDNSFilter},

	// policySha256 is the SHA-256 of the exact signed devicecontrol section
	// to enforce; the rules come from that section, never from the command.
	// No approval: the policy edit is the audited config:write change, and
	// rule 7 needs a command (DEVICE-CONTROL.md section 3).
	ApplyDeviceControl: {Type: ApplyDeviceControl, Reversible: true, ReversedBy: RemoveDeviceControl,
		Params: []Param{{"policySha256", KindSHA256, true}}},
	// Break glass: removes restrictions only, so no approval.
	RemoveDeviceControl: {Type: RemoveDeviceControl},
	// A temporary exception: requested by one person, approved by another
	// (gated agent operation), single use, lifted by the agent at expiresAt.
	AllowDeviceTemporarily: {Type: AllowDeviceTemporarily, NeedsApproval: true, Reversible: true, ReversedBy: RevokeDeviceException,
		Params: []Param{{"device", KindUSBDevice, true}, {"expiresAt", KindUnixTime, true}}},
	// Ending an exception early only tightens, so no approval.
	RevokeDeviceException: {Type: RevokeDeviceException, Params: []Param{{"device", KindUSBDevice, true}}},
	// The device's whole baseline. Not NeedsApproval for the type: low-impact
	// items need none. High-impact items need approval_ref (a passed
	// decision-gate evaluation of exactly these params); the config module
	// refuses them without one and the server issues them only from an
	// approved response action. Reversible through REVERT_CONFIG, which
	// restores the values the agent recorded before changing them.
	ApplyConfigBaseline: {Type: ApplyConfigBaseline, Reversible: true, ReversedBy: RevertConfig,
		Params: []Param{{"items", KindConfigItems, true}, {"baselineId", KindCatalogID, false}, {"baselineVersion", KindCatalogID, false}}},
	// remediationIds empty: every change the agent recorded.
	RevertConfig: {Type: RevertConfig, Params: []Param{{"remediationIds", KindIDList, false}}},

	// policySha256 binds the command to one exact `firewall` section: the
	// module applies its verified candidate only if the section's SHA-256
	// equals it, so a command never enforces a document the server did not
	// mean. The rules themselves come from signed policy, never from the
	// command. No decision-gate approval at the agent: the control plane
	// requires a second person for rollouts to more than one device
	// (docs/agent/HOST-FIREWALL.md section 8).
	ApplyFirewallPolicy: {Type: ApplyFirewallPolicy, Reversible: true, ReversedBy: RemoveFirewallPolicy,
		Params: []Param{{"policySha256", KindSHA256, true}, {"guardOverride", KindCatalogID, false}}},
	RemoveFirewallPolicy: {Type: RemoveFirewallPolicy},
	ApplyDLPPolicy:       {Type: ApplyDLPPolicy, Reversible: true, ReversedBy: RemoveDLPPolicy, Params: []Param{{"policySha256", KindSHA256, true}}},
	RemoveDLPPolicy:      {Type: RemoveDLPPolicy},

	// The control plane binds the session to the device (device_id), the
	// technician, the relay (an access gateway named in the signed assist
	// policy section, whose certificate is pinned) and the hard end. No
	// decision-gate approval at the agent: the end user's consent on the
	// device is the gate, and the control plane can require a second
	// person before it signs. The module answers accepted and completes
	// when the session ends.
	StartAssistSession: {Type: StartAssistSession, Reversible: true, ReversedBy: EndAssistSession,
		Params: []Param{{"sessionId", KindCatalogID, true}, {"relayId", KindCatalogID, true}, {"technician", KindPrincipal, true},
			{"reason", KindDisplayText, true}, {"ticket", KindDisplayText, false}, {"endsAt", KindUnixTime, true}}},
	// Ending a session only removes access, so no approval.
	EndAssistSession: {Type: EndAssistSession, Params: []Param{{"sessionId", KindCatalogID, true}}},
	// Read-only: lists missing updates, installs nothing, changes nothing on
	// the device, so no approval (like SCAN_PATH). No parameters: which
	// package manager is asked is the patch module's own choice.
	AssessPatches: {Type: AssessPatches},
	// scanId is the server's container scan key (cis-<24 hex>); it only
	// correlates the reported inventory. No path, image name or command is
	// ever sent: the module reads its fixed store locations. No approval:
	// read-only, like SCAN_PATH.
	CollectContainerImages: {Type: CollectContainerImages, Params: []Param{{"scanId", KindCatalogID, true}}},

	// Agent control and guardrails (lane agentctl). None needs approval at
	// the agent: safe mode and a breaker reset change only the agent's own
	// enforcement switches (safe mode only ever removes enforcement), a
	// rollback only refuses a binary, and the code verifier is agent state.
	// The control plane requires a second person for safe mode on more than
	// one device (blast radius) and issues the other three itself.
	SetSafeMode: {Type: SetSafeMode, Reversible: true, ReversedBy: SetSafeMode,
		Params: []Param{{"state", KindCatalogID, true}, {"reason", KindDisplayText, true}}},
	ResetCircuitBreaker: {Type: ResetCircuitBreaker, Params: []Param{{"module", KindCatalogID, true}}},
	RollbackAgentUpdate: {Type: RollbackAgentUpdate, Params: []Param{{"version", KindCatalogID, true}, {"sha256", KindSHA256, true}}},
	SetUninstallCode: {Type: SetUninstallCode,
		Params: []Param{{"codeVerifier", KindSHA256, true}, {"generation", KindCatalogID, true}}},

	// App Control (decision 17). policySha256 binds the command to one exact
	// signed `appcontrol` section (the policy XML comes from signed policy,
	// never from the command); mode repeats the section's mode so the guard
	// can gate enforce mode on a protected device (guardOverride) and in
	// safe mode without reading policy. No decision-gate approval at the
	// agent: the control plane requires a second person for enforce mode
	// and for more than five devices, and issues both only from a rollout.
	ApplyAppControlPolicy: {Type: ApplyAppControlPolicy, Reversible: true, ReversedBy: RemoveAppControlPolicy,
		Params: []Param{{"policySha256", KindSHA256, true}, {"mode", KindCatalogID, true}, {"guardOverride", KindCatalogID, false}}},
	// Removing only relaxes; never gated.
	RemoveAppControlPolicy: {Type: RemoveAppControlPolicy},

	// BitLocker (decision 17, SME MGT-02.1). Escrow only copies a recovery
	// password to the control plane over mTLS in a sealed message; adding
	// a protector needs addProtector=yes AND the policy's
	// allow_add_protector. Rotation adds and escrows a new recovery
	// password before it deletes the viewed one. ENABLE_BITLOCKER starts
	// encryption only after every escrow was acknowledged; it cannot be
	// undone cleanly, so it needs a second person (decision-gate approval).
	EscrowBitLockerKey: {Type: EscrowBitLockerKey,
		Params: []Param{{"volume", KindCatalogID, false}, {"addProtector", KindCatalogID, false}}},
	RotateBitLockerKey: {Type: RotateBitLockerKey,
		Params: []Param{{"volume", KindCatalogID, true}, {"protectorId", KindCatalogID, true}}},
	EnableBitLocker: {Type: EnableBitLocker, NeedsApproval: true,
		Params: []Param{{"volume", KindCatalogID, true}}},
}

// ScanScopes are the SCAN_DEVICE scopes (decision 15).
var ScanScopes = []string{"quick", "full"}

// Lookup returns the spec for t.
func Lookup(t Type) (Spec, bool) {
	s, ok := catalogue[t]
	return s, ok
}

// Types lists the catalogue, for tests and the `tables`-style CLI listing.
func Types() []Type {
	out := make([]Type, 0, len(catalogue))
	for t := range catalogue {
		out = append(out, t)
	}
	return out
}

// Command is one signed instruction for one device.
type Command struct {
	ID          string            `json:"id"`
	Type        Type              `json:"type"`
	DeviceID    string            `json:"device_id"`
	Params      map[string]string `json:"params,omitempty"`
	ApprovalRef string            `json:"approval_ref,omitempty"`
	IssuedAt    time.Time         `json:"issued_at"`
	ExpiresAt   time.Time         `json:"expires_at"`
	Signature   []byte            `json:"signature,omitempty"`
}

// SigningDomain separates command signatures from every other use of the key.
const SigningDomain = "securityiq-command-v1"

// SigningBytes is the canonical byte string the control plane signs. It is a
// sequence of length-prefixed fields, `<decimal byte length>:<bytes>\n`, in
// this order:
//
//	SigningDomain, id, type, device_id, approval_ref,
//	issued_at (Unix seconds), expires_at (Unix seconds),
//	number of params, then for each param sorted by key: key, value
//
// JSON is deliberately not used: Go and TypeScript serialise it differently
// (HTML escaping, timestamp precision), and a signature must not depend on
// which language produced it. docs/agent/WIRE.md has a worked example.
func (c Command) SigningBytes() []byte {
	var b strings.Builder
	field := func(s string) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte('\n')
	}
	field(SigningDomain)
	field(c.ID)
	field(string(c.Type))
	field(c.DeviceID)
	field(c.ApprovalRef)
	field(strconv.FormatInt(c.IssuedAt.Unix(), 10))
	field(strconv.FormatInt(c.ExpiresAt.Unix(), 10))
	keys := make([]string, 0, len(c.Params))
	for k := range c.Params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	field(strconv.Itoa(len(keys)))
	for _, k := range keys {
		field(k)
		field(c.Params[k])
	}
	return []byte(b.String())
}

// Status is the outcome reported back for a command.
type Status string

const (
	Succeeded   Status = "succeeded"
	Failed      Status = "failed"
	Rejected    Status = "rejected"    // failed verification; nothing was attempted
	Unsupported Status = "unsupported" // valid, but no module on this platform handles it
	// Accepted means the work started and will outlast the command deadline
	// (a patch install). The module reports the final status later, with the
	// same command id, through module.Runtime.CompleteCommand. Decision 3.
	Accepted Status = "accepted"
)

// Result is reported for every command received, including rejected ones.
type Result struct {
	CommandID  string    `json:"command_id"`
	Type       Type      `json:"type"`
	Status     Status    `json:"status"`
	Detail     string    `json:"detail,omitempty"`
	Module     string    `json:"module,omitempty"`
	FinishedAt time.Time `json:"finished_at"`
	// Output carries structured results (query rows, artefact refs).
	Output map[string]interface{} `json:"output,omitempty"`
}

// Verifier checks commands before any module sees them.
type Verifier struct {
	DeviceID string
	// ServerKey verifies the control plane's command-key signatures: one
	// sigkey.PublicKey (Ed25519 or P-256), or the agent's key ring, which
	// accepts the old and new key during a rotation's grace period. nil
	// verifies nothing.
	ServerKey sigkey.Verifier
	Now       func() time.Time
	// Seen returns true if id was already executed; it must also record id.
	// Backed by durable state so a restart cannot replay a command.
	Seen func(id string) bool
	// MaxLifetime caps ExpiresAt - IssuedAt regardless of what the server sent.
	MaxLifetime time.Duration
}

// ErrRejected wraps every verification failure.
var ErrRejected = errors.New("command rejected")

// Verify returns nil only if the command may be executed. The order matters:
// signature first, so nothing about an unsigned command is trusted.
func (v *Verifier) Verify(c Command) error {
	reject := func(format string, a ...interface{}) error {
		return fmt.Errorf("%w: %s", ErrRejected, fmt.Sprintf(format, a...))
	}
	if !sigkey.Usable(v.ServerKey) {
		return reject("no server command key configured")
	}
	if !v.ServerKey.Verify(c.SigningBytes(), c.Signature) {
		return reject("bad signature")
	}
	if c.DeviceID != v.DeviceID {
		return reject("command is for device %q", c.DeviceID)
	}
	spec, ok := Lookup(c.Type)
	if !ok {
		return reject("unknown command type %q", c.Type)
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	t := now()
	maxLife := v.MaxLifetime
	if maxLife <= 0 {
		maxLife = 15 * time.Minute
	}
	switch {
	case c.IssuedAt.IsZero() || c.ExpiresAt.IsZero():
		return reject("issued_at and expires_at are required")
	case c.ExpiresAt.Sub(c.IssuedAt) > maxLife:
		return reject("lifetime exceeds %s", maxLife)
	case t.After(c.ExpiresAt):
		return reject("expired at %s", c.ExpiresAt.Format(time.RFC3339))
	case c.IssuedAt.After(t.Add(2 * time.Minute)):
		return reject("issued in the future")
	}
	if spec.NeedsApproval && c.ApprovalRef == "" {
		return reject("%s requires an approval reference", c.Type)
	}
	if err := checkParams(spec, c.Params); err != nil {
		return reject("%v", err)
	}
	if c.ID == "" {
		return reject("id is required")
	}
	if v.Seen != nil && v.Seen(c.ID) {
		return reject("command %s already executed", c.ID)
	}
	return nil
}

var (
	sha256Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	catalogIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	procNameRe  = regexp.MustCompile(`^[^/\\:*?"<>|\x00-\x1f]{1,255}$`)
	usbDeviceRe = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?$`)
	principalRe = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$`)
)

func checkParams(spec Spec, params map[string]string) error {
	declared := map[string]Param{}
	for _, p := range spec.Params {
		declared[p.Name] = p
		v, present := params[p.Name]
		if !present || v == "" {
			if p.Required {
				return fmt.Errorf("missing parameter %q", p.Name)
			}
			continue
		}
		if err := checkKind(p.Kind, v); err != nil {
			return fmt.Errorf("parameter %q: %v", p.Name, err)
		}
	}
	for name := range params {
		if _, ok := declared[name]; !ok {
			return fmt.Errorf("undeclared parameter %q", name)
		}
	}
	return nil
}

func checkKind(k ParamKind, v string) error {
	switch k {
	case KindPID:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 4 { // 0–4 are kernel/system processes on every platform we ship
			return errors.New("must be a user-space process id")
		}
	case KindName:
		if !procNameRe.MatchString(v) {
			return errors.New("must be a bare executable name")
		}
	case KindLocalPath:
		if err := checkLocalPath(v); err != nil {
			return err
		}
	case KindSHA256:
		if !sha256Re.MatchString(v) {
			return errors.New("must be lowercase hex SHA-256")
		}
	case KindCatalogID:
		if !catalogIDRe.MatchString(v) {
			return errors.New("must be a catalogue id")
		}
	case KindIDList:
		for _, id := range strings.Split(v, ",") {
			if !catalogIDRe.MatchString(id) {
				return fmt.Errorf("%q is not a catalogue id", id)
			}
		}
	case KindUnixTime:
		n, err := strconv.ParseInt(v, 10, 64)
		// 2001-09-09 .. 2286-11-20: rejects milliseconds and nonsense.
		if err != nil || n < 1_000_000_000 || n > 9_999_999_999 {
			return errors.New("must be a Unix time in seconds")
		}
	case KindUSBDevice:
		if !usbDeviceRe.MatchString(v) {
			return errors.New("must be vvvv:pppp or vvvv:pppp:serial")
		}
	case KindConfigItems:
		if err := checkConfigItems(v); err != nil {
			return err
		}
	case KindPrincipal:
		if !principalRe.MatchString(v) {
			return errors.New("must be an account name local@domain")
		}
	case KindDisplayText:
		if err := CheckDisplayText(v); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown parameter kind %q", k)
	}
	return nil
}

// CheckDisplayText is the KindDisplayText rule.
func CheckDisplayText(v string) error {
	if !utf8.ValidString(v) {
		return errors.New("must be valid UTF-8")
	}
	n, visible := 0, false
	for _, r := range v {
		n++
		switch {
		case r == ' ':
		case unicode.IsLetter(r), unicode.IsMark(r), unicode.IsNumber(r), unicode.Is(unicode.Pd, r),
			strings.ContainsRune(DisplayTextPunctuation, r):
			visible = true
		default:
			return fmt.Errorf("character %U is not allowed in display text", r)
		}
	}
	if n == 0 || n > MaxDisplayTextRunes || !visible {
		return fmt.Errorf("must be 1-%d characters with at least one that is not a space", MaxDisplayTextRunes)
	}
	return nil
}

// Limits of KindConfigItems (mirrored in the server's wire/catalogue.ts).
const (
	MaxConfigItems       = 64
	MaxConfigItemParams  = 8
	MaxConfigItemsLength = 4096
)

var (
	configModeRe  = regexp.MustCompile(`^(audit|enforce_once|enforce_continuous)$`)
	configNameRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	configValueRe = regexp.MustCompile(`^[0-9]{1,9}$`)
)

// ConfigItem is one parsed baseline item.
type ConfigItem struct {
	ID     string
	Mode   string
	Params map[string]int
}

// ParseConfigItems parses a KindConfigItems value. The config module uses it
// on verified commands; checkKind uses it to verify them.
func ParseConfigItems(v string) ([]ConfigItem, error) {
	if v == "" || len(v) > MaxConfigItemsLength {
		return nil, fmt.Errorf("must be 1-%d bytes of baseline items", MaxConfigItemsLength)
	}
	parts := strings.Split(v, ";")
	if len(parts) > MaxConfigItems {
		return nil, fmt.Errorf("at most %d items", MaxConfigItems)
	}
	seen := map[string]bool{}
	out := make([]ConfigItem, 0, len(parts))
	for _, part := range parts {
		fields := strings.Split(part, ",")
		head := strings.SplitN(fields[0], "=", 2)
		if len(head) != 2 || !catalogIDRe.MatchString(head[0]) || !configModeRe.MatchString(head[1]) {
			return nil, fmt.Errorf("item %q must be <catalogue id>=audit|enforce_once|enforce_continuous", fields[0])
		}
		if seen[head[0]] {
			return nil, fmt.Errorf("item %q appears twice", head[0])
		}
		seen[head[0]] = true
		if len(fields)-1 > MaxConfigItemParams {
			return nil, fmt.Errorf("item %q: at most %d parameters", head[0], MaxConfigItemParams)
		}
		it := ConfigItem{ID: head[0], Mode: head[1], Params: map[string]int{}}
		for _, f := range fields[1:] {
			kv := strings.SplitN(f, ":", 2)
			if len(kv) != 2 || !configNameRe.MatchString(kv[0]) || !configValueRe.MatchString(kv[1]) {
				return nil, fmt.Errorf("item %q: parameter %q must be <name>:<decimal integer>", head[0], f)
			}
			if _, dup := it.Params[kv[0]]; dup {
				return nil, fmt.Errorf("item %q: parameter %q appears twice", head[0], kv[0])
			}
			n, _ := strconv.Atoi(kv[1])
			it.Params[kv[0]] = n
		}
		out = append(out, it)
	}
	return out, nil
}

func checkConfigItems(v string) error {
	_, err := ParseConfigItems(v)
	return err
}

// checkLocalPath is pathsafe.Local; a variable so tests can check Windows
// rules on any OS.
var checkLocalPath = pathsafe.Local
