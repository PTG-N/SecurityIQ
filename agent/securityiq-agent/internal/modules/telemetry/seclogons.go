package telemetry

// Mapping of Security event log logon records (4624/4625/4634/4647, parsed
// by sensors/etw/seclog.go) to logon / logoff events, with the noise
// filtering and de-duplication that keep a busy server within budget.
// OS-neutral and unit-tested everywhere; fed by sensor_windows.go.
//
// Rules:
//   - Logons of the machine itself and of service identities are dropped:
//     SYSTEM, LOCAL SERVICE, NETWORK SERVICE (S-1-5-18/19/20), accounts
//     ending in "$" (computer accounts), the Window Manager (DWM-n) and
//     Font Driver Host (UMFD-n) virtual accounts, and logon type 5
//     (service). Failed logons (4625) are never dropped by these rules.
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
)

type secLogonMapper struct {
	net     *dedup
	fail    *dedup
	open    *nameTable // reported logon ids (hashed), for logoff
	success bool       // report 4624/4634/4647 (false: failures only)
}

func newSecLogonMapper(success bool) *secLogonMapper {
	return &secLogonMapper{
		net:     newDedup(secDedupWindow, secMaxTracked),
		fail:    newDedup(secDedupWindow, secMaxTracked),
		open:    newNameTable(secMaxTracked),
		success: success,
	}
}

var serviceSIDs = map[string]bool{"S-1-5-18": true, "S-1-5-19": true, "S-1-5-20": true}

// isServiceIdentity reports logons that are the machine talking to itself.
func isServiceIdentity(e etw.SecEvent) bool {
	if serviceSIDs[strings.ToUpper(e.UserSID)] || strings.HasSuffix(e.User, "$") {
		return true
	}
	switch strings.ToLower(e.Domain) {
	case "window manager", "font driver host":
		return true
	case "nt authority":
		switch strings.ToLower(e.User) {
		case "system", "local service", "network service", "anonymous logon":
			return true
		}
	}
	return false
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
		ok, rep := m.fail.allow(strings.ToLower(e.Account())+"|"+e.IP+"|"+e.SubStatus+"|"+strconv.Itoa(e.LogonType), at)
		if !ok {
			return events.Event{}, dropFailureRepeat
		}
		ev.Type, ev.Severity = events.Logon, events.SevLow
		raw["outcome"] = "failure"
		raw["failure_reason"] = etw.FailureReason(e.Status, e.SubStatus)
		raw["status"], raw["sub_status"] = e.Status, e.SubStatus
		if rep > 0 {
			raw["repeat_count"] = rep
		}
		setSource()
		return ev, ""
	case etw.SecLogonSuccess:
		switch {
		case !m.success:
			return events.Event{}, dropSuccessOff
		case e.LogonType == 5:
			return events.Event{}, dropServiceLogon
		case isServiceIdentity(e):
			return events.Event{}, dropServiceID
		}
		if e.LogonType == 3 || e.LogonType == 8 {
			ok, rep := m.net.allow(strings.ToLower(e.Account())+"|"+e.IP+"|"+strconv.Itoa(e.LogonType), at)
			if !ok {
				return events.Event{}, dropNetworkRepeat
			}
			if rep > 0 {
				raw["repeat_count"] = rep
			}
		} else if e.LogonID != "" {
			m.open.set(logonKey(e.LogonID), e.LogonID)
		}
		ev.Type = events.Logon
		raw["outcome"] = "success"
		raw["elevated"] = e.Elevated
		setSource()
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
