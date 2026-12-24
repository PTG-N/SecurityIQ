// Package events defines the streamed telemetry contract between agent
// modules and the control plane.
//
// CONTRACT — owned by the core lane. Every module emits this type and nothing
// else. Field names and JSON tags map one-to-one onto the server's canonical
// `security_event` columns (services/security-api/src/entities/
// security-event.entity.ts), so the existing detection, hunting and
// correlation engines read agent telemetry without a new model.
//
// Rules for changing this file:
//   - Add fields; never rename or remove one. Old agents stay in the fleet
//     for weeks after a release.
//   - A new Type constant needs a matching entry in docs/agent/CONTRACTS.md.
//   - Bump SchemaVersion on any change, and add the field to the proto
//     contract (proto/securityiq/agent/v1/agent.proto) in the same commit.
package events

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// SchemaVersion versions the event contract. Recorded on every batch.
const SchemaVersion = "2.12.0"

// Source is the value written to security_event.source for agent telemetry.
const Source = "AGENT"

// Type names what happened. A closed set: unknown types are rejected by
// Validate, so a typo in one module cannot create a silent new category.
type Type string

const (
	// Process
	ProcessStart Type = "process_start"
	ProcessExit  Type = "process_exit"
	ImageLoad    Type = "image_load"

	// File
	FileCreate Type = "file_create"
	FileModify Type = "file_modify"
	FileDelete Type = "file_delete"
	FileRename Type = "file_rename"
	FIMChange  Type = "fim_change"

	// Network
	NetConnect Type = "network_connect"
	NetListen  Type = "network_listen"
	DNSQuery   Type = "dns_query"

	// Registry (Windows)
	RegistrySet    Type = "registry_set"
	RegistryDelete Type = "registry_delete"

	// Identity
	Logon  Type = "logon"
	Logoff Type = "logoff"

	// Devices. device_blocked and device_disconnect require device (schema
	// 2.4.0, decision 14 batch F1, docs/agent/DEVICE-CONTROL.md);
	// device_connect validates device when present (macOS mount events from
	// telemetry carry none).
	DeviceConnect    Type = "device_connect"
	DeviceBlocked    Type = "device_blocked"
	DeviceDisconnect Type = "device_disconnect"

	// Agent verdicts and actions
	Detection      Type = "detection"
	ScanResult     Type = "scan_result"
	ResponseAction Type = "response_action"
	PatchStatus    Type = "patch_status"
	PolicyDrift    Type = "policy_drift"
	// InventoryChange: a row added, removed or changed between two inventory
	// sweeps. raw_event carries table, change, key, before, after.
	InventoryChange Type = "inventory_change"
	// InventorySnapshot: one part of a full software inventory (decision 14,
	// CVE matching). raw_event carries snapshot_id, part, parts, os and rows;
	// see docs/agent/CONTRACTS.md "Software inventory snapshot".
	InventorySnapshot Type = "inventory_snapshot"

	// Private access and web filtering (decision 14, batch Z;
	// docs/agent/ZTNA-SWG-DESIGN.md). Both require network: the target of
	// the connection, or the name that was blocked.
	AccessConnection Type = "access_connection"
	WebBlock         Type = "web_block"

	// Configuration enforcement (decision 14, batch F3;
	// docs/agent/CONFIG-ENFORCEMENT.md). Both require rule.rule_id: the
	// posture check the remediation fixes. config_change reports one item of
	// APPLY_CONFIG_BASELINE or REVERT_CONFIG (or a drift re-apply);
	// config_drift reports a baseline item whose check stopped passing.
	ConfigChange Type = "config_change"
	ConfigDrift  Type = "config_drift"

	// Host firewall management (decision 14, batch F2;
	// docs/agent/HOST-FIREWALL.md). firewall_block requires network: the
	// blocked (or, in audit mode, would-be blocked) connection.
	// firewall_status reports the managed rule set's state changes.
	FirewallBlock  Type = "firewall_block"
	FirewallStatus Type = "firewall_status"

	// Digital experience monitoring (decision 14, batch D1;
	// docs/agent/EXPERIENCE.md). experience_sample is one device-health and
	// network aggregate per report interval; experience_probe is one round
	// of synthetic probes to the policy-listed targets. Neither needs a
	// payload object: the aggregates are in raw_event. The server stores
	// them as rollups, never in security_event.
	ExperienceSample Type = "experience_sample"
	ExperienceProbe  Type = "experience_probe"
	// Remote assistance, view only (decision 14, batch D2;
	// docs/agent/REMOTE-ASSISTANCE.md). All three require command_id: the
	// START_ASSIST_SESSION command the session belongs to.
	// assist_session_consent reports the user's answer, assist_session_start
	// the stream opening, assist_session_end how and why it ended.
	AssistSessionConsent Type = "assist_session_consent"
	AssistSessionStart   Type = "assist_session_start"
	AssistSessionEnd     Type = "assist_session_end"

	// Endpoint data loss prevention (decision 15; schema 2.10.0,
	// docs/agent/scope/netdata.md). dlp_match requires file.file_path: the
	// inspected file. raw_event carries the channel, detector ids and match
	// COUNTS and the action taken; never content, a matched value or a
	// snippet.
	DLPMatch Type = "dlp_match"
	// ContainerInventory (schema 2.9.0, decision 15): one part of the
	// container-image inventory a COLLECT_CONTAINER_IMAGES command produced
	// (raw_event.kind image or summary; docs/agent/CONTRACTS.md "Container
	// image inventory"). Not telemetry: the server stores it for CVE
	// matching, never in security_event.
	ContainerInventory Type = "container_inventory"

	// App Control (SME EPP-01, decision 17; schema 2.11.0;
	// docs/agent/APP-CONTROL.md). app_control_event requires
	// file.file_path: the program App Control blocked (response_status
	// blocked, enforce mode) or would have blocked (detected, audit mode).
	// app_control_status reports the SecurityIQ policy's state changes.
	AppControlEvent  Type = "app_control_event"
	AppControlStatus Type = "app_control_status"

	// BitLocker (SME MGT-02.1, decision 17; schema 2.12.0;
	// docs/agent/BITLOCKER-RANSOMWARE.md 2). bitlocker_status reports one
	// volume (raw_event.volume, a drive letter such as "C:"): protection,
	// method, protector ids and types, never a password. bitlocker_escrow
	// reports one escrow outcome (raw_event.protector_id and the command).
	// Validate refuses either when any raw_event string looks like a
	// BitLocker recovery password (eight groups of six digits).
	BitLockerStatus Type = "bitlocker_status"
	BitLockerEscrow Type = "bitlocker_escrow"

	// Agent self-reporting
	AgentHealth Type = "agent_health"
	AgentTamper Type = "agent_tamper"
)

var knownTypes = map[Type]bool{
	ProcessStart: true, ProcessExit: true, ImageLoad: true,
	FileCreate: true, FileModify: true, FileDelete: true, FileRename: true, FIMChange: true,
	NetConnect: true, NetListen: true, DNSQuery: true,
	RegistrySet: true, RegistryDelete: true,
	Logon: true, Logoff: true,
	DeviceConnect: true, DeviceBlocked: true, DeviceDisconnect: true,
	Detection: true, ScanResult: true, ResponseAction: true, PatchStatus: true, PolicyDrift: true,
	InventoryChange: true, InventorySnapshot: true,
	AccessConnection: true, WebBlock: true,
	ConfigChange: true, ConfigDrift: true,
	FirewallBlock: true, FirewallStatus: true,
	ExperienceSample: true, ExperienceProbe: true, DLPMatch: true,
	AssistSessionConsent: true, AssistSessionStart: true, AssistSessionEnd: true,
	ContainerInventory: true,
	AppControlEvent:    true, AppControlStatus: true,
	BitLockerStatus: true, BitLockerEscrow: true,
	AgentHealth: true, AgentTamper: true,
}

// Known reports whether t is part of the contract.
func Known(t Type) bool { return knownTypes[t] }

// Severity matches the server's Severity union.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// ResponseStatus matches the server's EventResponseStatus union. Empty means
// no response layer was consulted, which is different from "none".
type ResponseStatus string

const (
	RespNone        ResponseStatus = "none"
	RespDetected    ResponseStatus = "detected"
	RespBlocked     ResponseStatus = "blocked"
	RespQuarantined ResponseStatus = "quarantined"
	RespIsolated    ResponseStatus = "isolated"
	RespAllowed     ResponseStatus = "allowed"
	RespFailed      ResponseStatus = "failed"
)

// Process describes the acting process. Zero values mean "not observed",
// never "observed as empty".
type Process struct {
	PID        int64     `json:"pid,omitempty"`
	PPID       int64     `json:"ppid,omitempty"`
	Name       string    `json:"process_name,omitempty"`
	Path       string    `json:"process_path,omitempty"`
	CmdLine    string    `json:"command_line,omitempty"`
	SHA256     string    `json:"process_sha256,omitempty"`
	ParentName string    `json:"parent_name,omitempty"`
	ParentPath string    `json:"parent_path,omitempty"`
	StartTime  time.Time `json:"process_start_time,omitempty"`
	Signer     string    `json:"signer,omitempty"`
}

// Network describes one connection or lookup.
type Network struct {
	Protocol  string `json:"protocol,omitempty"`
	Direction string `json:"direction,omitempty"` // inbound | outbound
	SrcIP     string `json:"source_ip,omitempty"`
	SrcPort   int    `json:"source_port,omitempty"`
	DstIP     string `json:"destination_ip,omitempty"`
	DstPort   int    `json:"destination_port,omitempty"`
	Domain    string `json:"domain,omitempty"`
}

// File describes the file acted on.
type File struct {
	Path    string `json:"file_path,omitempty"`
	OldPath string `json:"old_file_path,omitempty"`
	SHA256  string `json:"file_hash,omitempty"`
	Size    int64  `json:"file_size,omitempty"`
}

// Registry describes a Windows registry change.
type Registry struct {
	Key   string `json:"registry_key,omitempty"`
	Value string `json:"registry_value,omitempty"`
	Data  string `json:"registry_data,omitempty"`
}

// Device describes a removable or peripheral device (device control).
// VendorID and ProductID are four lowercase hex digits when known.
type Device struct {
	VendorID   string `json:"vendor_id,omitempty"`
	ProductID  string `json:"product_id,omitempty"`
	Serial     string `json:"serial,omitempty"`
	Class      string `json:"device_class"`
	Bus        string `json:"bus"`
	Name       string `json:"name,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
	MountPoint string `json:"mount_point,omitempty"`
}

// DeviceClasses is the closed set of Device.Class values.
var DeviceClasses = map[string]bool{
	"mass_storage": true, "mtp": true, "cd_dvd": true, "bluetooth": true,
	"printer": true, "audio": true, "video": true, "smart_card": true, "network": true,
	"hid": true, "hub": true, "other": true,
}

// DeviceBuses is the closed set of Device.Bus values.
var DeviceBuses = map[string]bool{
	"usb": true, "bluetooth": true, "thunderbolt": true, "pci": true, "sata": true, "scsi": true, "other": true,
}

// Rule attributes an event to the rule that raised it, where one did.
type Rule struct {
	ID             string `json:"rule_id,omitempty"`
	Description    string `json:"rule_description,omitempty"`
	MitreTechnique string `json:"mitre_technique,omitempty"`
	MitreTactic    string `json:"mitre_tactic,omitempty"`
}

// Event is one observation from one device.
type Event struct {
	ID         string    `json:"event_key"`
	Type       Type      `json:"event_type"`
	Severity   Severity  `json:"severity"`
	OccurredAt time.Time `json:"occurred_at"`
	DeviceID   string    `json:"device_id"`
	Hostname   string    `json:"hostname,omitempty"`
	User       string    `json:"user_name,omitempty"`
	Module     string    `json:"module"`

	Process  *Process  `json:"process,omitempty"`
	Network  *Network  `json:"network,omitempty"`
	File     *File     `json:"file,omitempty"`
	Registry *Registry `json:"registry,omitempty"`
	Rule     *Rule     `json:"rule,omitempty"`
	// Device is the device a device_* event is about (schema 2.4.0).
	Device *Device `json:"device,omitempty"`

	ResponseStatus ResponseStatus `json:"response_status,omitempty"`
	// CommandID links a response_action event to the command that caused it.
	CommandID string `json:"command_id,omitempty"`
	// Automatic marks a response_action the agent took by itself under
	// policy, without a command (decision 10, automatic quarantine). Its
	// CommandID is AutoCommandPrefix + the action's own id (for a
	// quarantine, "auto-<quarantine id>"), so it never matches a server
	// command. raw_event.automatic repeats it for servers that store only
	// the security_event columns.
	Automatic bool `json:"automatic,omitempty"`

	// Raw keeps the sensor's own payload so nothing is lost in translation.
	Raw map[string]interface{} `json:"raw_event,omitempty"`
}

// AutoCommandPrefix starts the command_id of every automatic
// response_action, and only of those.
const AutoCommandPrefix = "auto-"

// NewID returns a sortable, collision-resistant event key:
// 16 hex chars of nanosecond time + 16 hex chars of randomness.
func NewID(now time.Time) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%016x%s", uint64(now.UnixNano()), hex.EncodeToString(b[:]))
}

var (
	sha256Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	usbIDRe     = regexp.MustCompile(`^[0-9a-f]{4}$`)
	techniqueRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
)

// Validate enforces the contract before an event leaves the device. A module
// that emits an invalid event has a bug; the runtime drops the event and
// reports the module as degraded rather than shipping bad evidence.
func (e *Event) Validate() error {
	var errs []string
	if e.ID == "" {
		errs = append(errs, "event_key is required")
	}
	if !Known(e.Type) {
		errs = append(errs, fmt.Sprintf("unknown event_type %q", e.Type))
	}
	switch e.Severity {
	case SevCritical, SevHigh, SevMedium, SevLow, SevInfo:
	default:
		errs = append(errs, fmt.Sprintf("invalid severity %q", e.Severity))
	}
	if e.OccurredAt.IsZero() {
		errs = append(errs, "occurred_at is required")
	}
	if e.DeviceID == "" {
		errs = append(errs, "device_id is required")
	}
	if e.Module == "" {
		errs = append(errs, "module is required")
	}
	if e.File != nil && e.File.SHA256 != "" && !sha256Re.MatchString(e.File.SHA256) {
		errs = append(errs, "file_hash must be lowercase hex SHA-256")
	}
	if e.Process != nil && e.Process.SHA256 != "" && !sha256Re.MatchString(e.Process.SHA256) {
		errs = append(errs, "process_sha256 must be lowercase hex SHA-256")
	}
	if e.Rule != nil && e.Rule.MitreTechnique != "" && !techniqueRe.MatchString(e.Rule.MitreTechnique) {
		errs = append(errs, "mitre_technique must look like T1059 or T1059.001")
	}
	if e.Type == ResponseAction && e.CommandID == "" {
		errs = append(errs, "response_action events must carry command_id")
	}
	if (e.Type == AssistSessionConsent || e.Type == AssistSessionStart || e.Type == AssistSessionEnd) &&
		(e.CommandID == "" || strings.HasPrefix(e.CommandID, AutoCommandPrefix)) {
		errs = append(errs, string(e.Type)+" events must carry the START_ASSIST_SESSION command_id")
	}
	if e.Automatic {
		if e.Type != ResponseAction {
			errs = append(errs, "only response_action events may be automatic")
		}
		if !strings.HasPrefix(e.CommandID, AutoCommandPrefix) || len(e.CommandID) == len(AutoCommandPrefix) {
			errs = append(errs, "automatic response_action events must carry command_id "+AutoCommandPrefix+"<id>")
		}
	} else if e.Type == ResponseAction && strings.HasPrefix(e.CommandID, AutoCommandPrefix) {
		errs = append(errs, "command_id "+AutoCommandPrefix+"... is reserved for automatic actions")
	}
	// Type-specific payload requirements.
	switch e.Type {
	case ProcessStart, ProcessExit, ImageLoad:
		if e.Process == nil {
			errs = append(errs, string(e.Type)+" requires process")
		}
	case FileCreate, FileModify, FileDelete, FileRename, FIMChange, DLPMatch, AppControlEvent:
		if e.File == nil || e.File.Path == "" {
			errs = append(errs, string(e.Type)+" requires file.file_path")
		}
	case NetConnect, NetListen, DNSQuery, AccessConnection, WebBlock, FirewallBlock:
		if e.Network == nil {
			errs = append(errs, string(e.Type)+" requires network")
		}
	case RegistrySet, RegistryDelete:
		if e.Registry == nil || e.Registry.Key == "" {
			errs = append(errs, string(e.Type)+" requires registry.registry_key")
		}
	case ConfigChange, ConfigDrift:
		if e.Rule == nil || e.Rule.ID == "" {
			errs = append(errs, string(e.Type)+" requires rule.rule_id")
		}
	case DeviceBlocked, DeviceDisconnect:
		if e.Device == nil {
			errs = append(errs, string(e.Type)+" requires device")
		}
	case BitLockerStatus, BitLockerEscrow:
		if v, _ := e.Raw["volume"].(string); !volumeRe.MatchString(v) {
			errs = append(errs, string(e.Type)+" requires raw_event.volume (a drive letter such as C:)")
		}
		if e.Type == BitLockerEscrow {
			if v, _ := e.Raw["protector_id"].(string); v != "" && !protectorIDRe.MatchString(v) {
				errs = append(errs, "bitlocker_escrow raw_event.protector_id must be a {GUID}")
			}
			if e.CommandID == "" {
				errs = append(errs, "bitlocker_escrow requires command_id")
			}
		}
		if holdsRecoveryPassword(e.Raw, 0) {
			errs = append(errs, string(e.Type)+" raw_event holds a value shaped like a BitLocker recovery password")
		}
	}
	if d := e.Device; d != nil {
		if d.VendorID != "" && !usbIDRe.MatchString(d.VendorID) {
			errs = append(errs, "device.vendor_id must be four lowercase hex digits")
		}
		if d.ProductID != "" && !usbIDRe.MatchString(d.ProductID) {
			errs = append(errs, "device.product_id must be four lowercase hex digits")
		}
		if !DeviceClasses[d.Class] {
			errs = append(errs, fmt.Sprintf("invalid device.device_class %q", d.Class))
		}
		if !DeviceBuses[d.Bus] {
			errs = append(errs, fmt.Sprintf("invalid device.bus %q", d.Bus))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

var (
	volumeRe           = regexp.MustCompile(`^[A-Z]:$`)
	protectorIDRe      = regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$`)
	recoveryPasswordRe = regexp.MustCompile(`[0-9]{6}(?:-?[0-9]{6}){7}`)
)

// holdsRecoveryPassword reports whether any string in v (nested maps and
// lists, depth-limited) looks like a BitLocker recovery password.
func holdsRecoveryPassword(v interface{}, depth int) bool {
	if depth > 8 {
		return true // refuse what cannot be checked
	}
	switch x := v.(type) {
	case string:
		return recoveryPasswordRe.MatchString(x)
	case map[string]interface{}:
		for k, y := range x {
			if recoveryPasswordRe.MatchString(k) || holdsRecoveryPassword(y, depth+1) {
				return true
			}
		}
	case []interface{}:
		for _, y := range x {
			if holdsRecoveryPassword(y, depth+1) {
				return true
			}
		}
	case []string:
		for _, y := range x {
			if recoveryPasswordRe.MatchString(y) {
				return true
			}
		}
	}
	return false
}

// Batch is the unit shipped to the control plane.
type Batch struct {
	DeviceID      string  `json:"device_id"`
	SchemaVersion string  `json:"schema_version"`
	AgentVersion  string  `json:"agent_version"`
	Events        []Event `json:"events"`
	Dropped       int     `json:"dropped,omitempty"` // events discarded by the governor or validation
}
