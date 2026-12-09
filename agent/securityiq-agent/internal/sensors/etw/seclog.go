package etw

// Security event log logons (OS-neutral half): parsing of rendered events.
//
// Source: the Security channel through wevtapi.dll (EvtSubscribe in pull
// mode + EvtRender to XML, seclog_windows.go). Event IDs:
//
//	4624  an account was successfully logged on
//	4625  an account failed to log on
//	4634  an account was logged off
//	4647  user initiated logoff (interactive sessions)
//
// Why the event log and not ETW: the Microsoft-Windows-Security-Auditing
// provider writes only to the EventLog-Security session owned by the
// EventLog service; a private real-time session cannot enable it. Reading
// the Security channel needs the agent's SYSTEM account (or membership of
// Event Log Readers plus SeSecurityPrivilege) and the "Audit Logon" policy;
// without either, the WTS session poller (sessions.go) stays the source.
//
// Parsing is plain encoding/xml over the rendered <Event> document, so it
// is unit-tested on every runner with real event samples.

import (
	"encoding/xml"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Security log event IDs.
const (
	SecLogonSuccess    = 4624
	SecLogonFailure    = 4625
	SecLogoff          = 4634
	SecLogoffInitiated = 4647
)

// SecLogonQuery is the XPath subscription query for the four IDs.
const SecLogonQuery = "*[System[(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647)]]"

// SecEvent is one parsed logon-related Security log record.
type SecEvent struct {
	EventID     int
	RecordID    uint64
	Time        time.Time
	Computer    string
	User        string // TargetUserName
	Domain      string // TargetDomainName
	UserSID     string // TargetUserSid
	LogonID     string // TargetLogonId (hex, e.g. 0x3e7)
	LogonType   int    // 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 8 cleartext, 9 new credentials, 10 remote interactive, 11 cached
	IP          string // IpAddress ("-" and empty mean none)
	Port        int    // IpPort
	Workstation string
	Process     string // ProcessName
	AuthPkg     string // AuthenticationPackageName
	LogonProc   string // LogonProcessName
	Elevated    bool   // ElevatedToken = %%1842
	Status      string // 4625 Status (NTSTATUS hex)
	SubStatus   string // 4625 SubStatus
	SubjectUser string
}

// Account returns DOMAIN\user, or user when there is no domain.
func (e SecEvent) Account() string {
	if e.Domain == "" || e.Domain == "-" {
		return e.User
	}
	return e.Domain + `\` + e.User
}

type xmlEvent struct {
	System struct {
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID uint64 `xml:"EventRecordID"`
		Computer      string `xml:"Computer"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// maxSecXML bounds one rendered event (real ones are about 3 KiB).
const maxSecXML = 64 << 10

// ParseSecEvent parses one event rendered with EvtRenderEventXml.
func ParseSecEvent(doc string) (SecEvent, error) {
	if len(doc) > maxSecXML {
		return SecEvent{}, errors.New("security event too large")
	}
	var x xmlEvent
	if err := xml.Unmarshal([]byte(doc), &x); err != nil {
		return SecEvent{}, err
	}
	switch x.System.EventID {
	case SecLogonSuccess, SecLogonFailure, SecLogoff, SecLogoffInitiated:
	default:
		return SecEvent{}, errors.New("not a logon event: " + strconv.Itoa(x.System.EventID))
	}
	e := SecEvent{EventID: x.System.EventID, RecordID: x.System.EventRecordID, Computer: x.System.Computer}
	if t, err := time.Parse(time.RFC3339Nano, x.System.TimeCreated.SystemTime); err == nil {
		e.Time = t.UTC()
	}
	d := map[string]string{}
	for _, f := range x.Data {
		d[f.Name] = strings.TrimSpace(f.Value)
	}
	dash := func(s string) string {
		if s == "-" {
			return ""
		}
		return s
	}
	e.User, e.Domain, e.UserSID = dash(d["TargetUserName"]), dash(d["TargetDomainName"]), dash(d["TargetUserSid"])
	e.LogonID = dash(d["TargetLogonId"])
	e.LogonType, _ = strconv.Atoi(d["LogonType"])
	e.IP = dash(d["IpAddress"])
	e.Port, _ = strconv.Atoi(dash(d["IpPort"]))
	e.Workstation = dash(d["WorkstationName"])
	e.Process = dash(d["ProcessName"])
	e.AuthPkg = dash(d["AuthenticationPackageName"])
	e.LogonProc = dash(d["LogonProcessName"])
	e.Elevated = d["ElevatedToken"] == "%%1842"
	e.Status, e.SubStatus = dash(d["Status"]), dash(d["SubStatus"])
	e.SubjectUser = dash(d["SubjectUserName"])
	return e, nil
}

// LogonTypeName names a logon type for raw_event.
func LogonTypeName(t int) string {
	switch t {
	case 2:
		return "interactive"
	case 3:
		return "network"
	case 4:
		return "batch"
	case 5:
		return "service"
	case 7:
		return "unlock"
	case 8:
		return "network_cleartext"
	case 9:
		return "new_credentials"
	case 10:
		return "remote_interactive"
	case 11:
		return "cached_interactive"
	}
	return "other"
}

// FailureReason explains common 4625 SubStatus / Status codes.
func FailureReason(status, sub string) string {
	code := strings.ToLower(sub)
	if code == "" || code == "0x0" {
		code = strings.ToLower(status)
	}
	switch code {
	case "0xc0000064":
		return "unknown_user"
	case "0xc000006a":
		return "bad_password"
	case "0xc0000234":
		return "account_locked"
	case "0xc0000072":
		return "account_disabled"
	case "0xc000006f":
		return "outside_logon_hours"
	case "0xc0000070":
		return "workstation_restriction"
	case "0xc0000071", "0xc0000224":
		return "password_expired"
	case "0xc0000193":
		return "account_expired"
	case "0xc000015b":
		return "logon_type_not_granted"
	case "0xc000006d":
		return "bad_credentials"
	}
	return "other"
}

// AuditPolicyInformation is AUDIT_POLICY_INFORMATION (ntsecapi.h): 36
// bytes, 4-aligned, on every architecture. GUIDs are kept as raw bytes so
// the layout is testable on any OS.
type AuditPolicyInformation struct {
	AuditSubCategoryGUID [16]byte
	AuditingInformation  uint32
	AuditCategoryGUID    [16]byte
}
