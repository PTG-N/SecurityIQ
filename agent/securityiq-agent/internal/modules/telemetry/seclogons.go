package telemetry

// Mapping of Security event log logon records (4624/4625/4634/4647, parsed
// by sensors/etw/seclog.go) to logon / logoff events, with the noise
// filtering and de-duplication that keep a busy server within budget.
// OS-neutral and unit-tested everywhere; fed by sensor_windows.go.
//
// Rules:
//   - Logons of service identities are dropped, decided by SID, never by
//     name: SYSTEM, LOCAL SERVICE, NETWORK SERVICE (S-1-5-18/19/20) and
//     service/virtual accounts (S-1-5-80/82/83/90/96), on non-interactive
//     logon types; the per-session DWM-n and UMFD-n accounts always; and
//     logon type 5 (service). Logon types 2, 7, 10 and 11 of any other
//     account are never dropped. Failed logons (4625) are never dropped.
//   - Accounts whose name ends in "$" are reported (SR2-05), with
//     raw_event.account_class = "machine"; an interactive or RDP logon by
//     one is severity medium with raw_event.anomaly. Every logon carries account_class (user, service,
//     machine).
//   - Network logons (types 3 and 8) are de-duplicated per user, source
//     address and type for one minute; failed logons per user, source,
//     type and sub-status. repeat_count carries what was suppressed.
//   - Logoff (4634) is reported only for a logon this mapper reported, so
//     the thousands of network-logon logoffs on a file server stay quiet;
//     4647 (user-initiated logoff) is always reported and closes the
//     logon, so its following 4634 is not reported twice.

import (
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/sensors/etw"
)

const (
	secDedupWindow = 60 * time.Second
	secMaxTracked  = 16384
	// failThreshold: the 10th failure of one account from one source in a
	// window is reported at once with its count (SR2-06).
	failThreshold = 10
)

type secLogonMapper struct {
	net     *dedup
	fail    *dedup
	open    *nameTable // reported logon ids (hashed), for logoff
	success bool       // report 4624/4634/4647 (false: failures only)
}

func newSecLogonMapper(success bool) *secLogonMapper {
	fail := newDedup(secDedupWindow, secMaxTracked)
	fail.threshold = failThreshold
	return &secLogonMapper{
		net:     newDedup(secDedupWindow, secMaxTracked),
		fail:    fail,
		open:    newNameTable(secMaxTracked),
		success: success,
	}
}

// Flush returns the summaries of de-duplicated failures and network logons
// whose window has closed (see dedup.flush). Safe to call from another
// goroutine than Map; call it every few seconds.
func (m *secLogonMapper) Flush(now time.Time) []events.Event {
	return append(m.fail.flush(now), m.net.flush(now)...)
}

// failKey keeps failures distinct per target account and per source
// (address and workstation name), status and logon type, so a spray
// across accounts or sources stays one event per pair.
func failKey(e etw.SecEvent) string {
	return strings.ToLower(e.Account()) + "|" + e.IP + "|" + strings.ToLower(e.Workstation) + "|" +
		e.SubStatus + "|" + strconv.Itoa(e.LogonType)
}

var serviceSIDs = map[string]bool{"S-1-5-18": true, "S-1-5-19": true, "S-1-5-20": true}

// virtualAccountPrefixes are SID prefixes the OS assigns to service and
// virtual accounts. Only the OS can issue them, so unlike an account NAME
// they cannot be chosen by an attacker: NT SERVICE\* (S-1-5-80), IIS
// application pools (S-1-5-82), Hyper-V VMs (S-1-5-83), Window Manager
// DWM-n (S-1-5-90) and Font Driver Host UMFD-n (S-1-5-96).
var virtualAccountPrefixes = []string{"S-1-5-80-", "S-1-5-82-", "S-1-5-83-", "S-1-5-90-", "S-1-5-96-"}

// desktopVirtualPrefixes are the virtual accounts every interactive logon
// creates (DWM-n, UMFD-n), with logon type 2: dropped even then.
var desktopVirtualPrefixes = []string{"S-1-5-90-", "S-1-5-96-"}

// Account classes (raw_event.account_class).
const (
	accountUser    = "user"
	accountService = "service" // SYSTEM, LOCAL/NETWORK SERVICE, service and virtual accounts (by SID)
	accountMachine = "machine" // name ends in "$": a computer account, or something named like one
)

func hasPrefixAny(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// accountClass classifies the target account. The SID decides "service":
// it is issued by the OS and cannot be spoofed. A trailing "$" in the NAME
// only marks "machine" for the console: a domain or local admin can create
// a human account called "backdoor$", so the name never decides a drop
// (security review 2, SR2-05). Without a SID (old records), the reserved
// NT AUTHORITY names stand in for it.
func accountClass(e etw.SecEvent) string {
	sid := strings.ToUpper(e.UserSID)
	switch {
	case serviceSIDs[sid] || hasPrefixAny(sid, virtualAccountPrefixes):
		return accountService
	case sid == "" && strings.EqualFold(e.Domain, "NT AUTHORITY"):
		switch strings.ToLower(e.User) {
		case "system", "local service", "network service", "anonymous logon":
			return accountService
		}
	}
	if strings.HasSuffix(e.User, "$") {
		return accountMachine
	}
	return accountUser
}

// interactiveLogon reports logon types a person uses: interactive (2),
// unlock (7), remote interactive / RDP (10) and cached interactive (11).
// These are never dropped as noise, whoever the account is, except the
// desktop's own virtual accounts.
func interactiveLogon(t int) bool { return t == 2 || t == 7 || t == 10 || t == 11 }

// isServiceIdentity reports logons that are the machine talking to itself:
// an OS-issued service or virtual account SID, on a non-interactive logon
// type (or the per-session DWM/UMFD accounts, whatever the type).
// Machine accounts ("name$") are never dropped here: they are reported and
// classified, and network logons are de-duplicated like any other.
func isServiceIdentity(e etw.SecEvent) bool {
	if accountClass(e) != accountService {
		return false
	}
	if hasPrefixAny(strings.ToUpper(e.UserSID), desktopVirtualPrefixes) {
		return true
	}
	return !interactiveLogon(e.LogonType)
}

// logonKey turns a logon id ("0x9c41b2") into a table key.
func logonKey(id string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(id); i++ {
		h ^= uint64(id[i] | 0x20)
		h *= 1099511628211
	}
	if h == 0 {
		h = 1
	}
	return h
}

func isLoopback(ip string) bool {
	return ip == "127.0.0.1" || ip == "::1" || ip == "localhost"
}

// Map returns the event for one Security record, or false to drop it.
func (m *secLogonMapper) Map(e etw.SecEvent, now time.Time) (events.Event, bool) {
	ev, why := m.MapWhy(e, now)
	return ev, why == ""
}

// Reasons MapWhy gives for dropping a record (diagnostics and tests).
const (
	dropFailureRepeat  = "failure_repeat_within_window"
	dropSuccessOff     = "success_not_reported"
	dropServiceLogon   = "service_logon_type"
	dropServiceID      = "service_identity"
	dropNetworkRepeat  = "network_repeat_within_window"
	dropLogoffUnknown  = "logoff_of_unreported_logon"
	dropUnknownEventID = "unknown_event_id"
)

// MapWhy is Map with the reason for a drop ("" when the event is kept).
func (m *secLogonMapper) MapWhy(e etw.SecEvent, now time.Time) (events.Event, string) {
	at := e.Time
	if at.IsZero() {
		at = now
	}
	raw := map[string]interface{}{"sensor": "security_log", "event_id": e.EventID, "record_id": e.RecordID}
	ev := events.Event{OccurredAt: at, User: e.Account(), Raw: raw}
	if e.LogonType != 0 {
		raw["logon_type"] = etw.LogonTypeName(e.LogonType)
		raw["logon_type_id"] = e.LogonType
	}
	if e.LogonID != "" {
		raw["logon_id"] = e.LogonID
	}
	if e.UserSID != "" {
		raw["user_sid"] = e.UserSID
	}
	setSource := func() {
		if e.IP != "" && !isLoopback(e.IP) {
			ev.Network = &events.Network{Direction: "inbound", SrcIP: e.IP, SrcPort: e.Port}
			raw["remote_host"] = e.IP
		}
		if e.Workstation != "" {
			raw["workstation"] = e.Workstation
		}
		if e.AuthPkg != "" {
			raw["auth_package"] = e.AuthPkg
		}
		if e.LogonProc != "" {
			raw["logon_process"] = e.LogonProc
		}
		if e.Process != "" {
			raw["process_path"] = e.Process
		}
	}
	switch e.EventID {
	case etw.SecLogonFailure:
		ev.Type, ev.Severity = events.Logon, events.SevLow
		raw["outcome"] = "failure"
		raw["account_class"] = accountClass(e)
		raw["failure_reason"] = etw.FailureReason(e.Status, e.SubStatus)
		raw["status"], raw["sub_status"] = e.Status, e.SubStatus
		setSource()
		out, ok := m.fail.observe(failKey(e), at, ev)
		if !ok {
			return events.Event{}, dropFailureRepeat
		}
		return out, ""
	case etw.SecLogonSuccess:
		switch {
		case !m.success:
			return events.Event{}, dropSuccessOff
		case e.LogonType == 5:
			return events.Event{}, dropServiceLogon
		case isServiceIdentity(e):
			return events.Event{}, dropServiceID
		}
		ev.Type = events.Logon
		raw["outcome"] = "success"
		raw["elevated"] = e.Elevated
		class := accountClass(e)
		raw["account_class"] = class
		if interactiveLogon(e.LogonType) && class == accountMachine {
			// No computer account logs on at a console or over RDP: a
			// "name$" account doing so is a hidden user or a stolen
			// machine account (SR2-05).
			ev.Severity = events.SevMedium
			raw["anomaly"] = class + "_account_interactive_logon"
		}
		setSource()
		if e.LogonType == 3 || e.LogonType == 8 {
			out, ok := m.net.observe(strings.ToLower(e.Account())+"|"+e.IP+"|"+strconv.Itoa(e.LogonType), at, ev)
			if !ok {
				return events.Event{}, dropNetworkRepeat
			}
			return out, ""
		}
		if e.LogonID != "" {
			m.open.set(logonKey(e.LogonID), e.LogonID)
		}
		return ev, ""
	case etw.SecLogoff, etw.SecLogoffInitiated:
		if !m.success {
			return events.Event{}, dropSuccessOff
		}
		if isServiceIdentity(e) {
			return events.Event{}, dropServiceID
		}
		k := logonKey(e.LogonID)
		known := e.LogonID != "" && m.open.get(k) != ""
		if e.EventID == etw.SecLogoff && !known {
			return events.Event{}, dropLogoffUnknown
		}
		if e.LogonID != "" {
			m.open.del(k)
		}
		ev.Type = events.Logoff
		if e.EventID == etw.SecLogoffInitiated {
			raw["initiated_by_user"] = true
		}
		return ev, ""
	}
	return events.Event{}, dropUnknownEventID
}
