package appcontrol

// CodeIntegrity operational log events (OS-neutral half): parsing of the
// rendered <Event> documents (APP-CONTROL.md 5.7). The Windows half
// (cilog_windows.go) queries the channel with EvtQuery.

import (
	"encoding/xml"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CodeIntegrity event IDs.
const (
	EvAudit     = 3076 // would have been blocked (audit mode)
	EvBlock     = 3077 // blocked (enforce mode)
	EvSignature = 3089 // signature details of a 3076/3077 (same ActivityID)
	EvActivated = 3099 // policy activated
)

// ciQuery selects the four IDs; the record filter is appended.
const ciChannel = "Microsoft-Windows-CodeIntegrity/Operational"

func ciQuery(after uint64) string {
	return "*[System[(EventID=3076 or EventID=3077 or EventID=3089 or EventID=3099) and (EventRecordID > " +
		strconv.FormatUint(after, 10) + ")]]"
}

// ciEvent is one parsed CodeIntegrity record.
type ciEvent struct {
	ID       int
	Record   uint64
	Time     time.Time
	Activity string
	Data     map[string]string // key: lower case, spaces removed
}

type xmlCIEvent struct {
	System struct {
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID uint64 `xml:"EventRecordID"`
		Correlation   struct {
			ActivityID string `xml:"ActivityID,attr"`
		} `xml:"Correlation"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

func dataKey(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, " ", ""))
}

// recordOf returns the EventRecordID of any rendered event.
func recordOf(s string) (uint64, bool) {
	var x xmlCIEvent
	if len(s) > 1<<20 || xml.Unmarshal([]byte(s), &x) != nil || x.System.EventRecordID == 0 {
		return 0, false
	}
	return x.System.EventRecordID, true
}

// parseCIEvent parses one rendered event; ok false for anything else.
func parseCIEvent(s string) (ciEvent, bool) {
	var x xmlCIEvent
	if len(s) > 1<<20 || xml.Unmarshal([]byte(s), &x) != nil {
		return ciEvent{}, false
	}
	e := ciEvent{ID: x.System.EventID, Record: x.System.EventRecordID, Activity: strings.ToUpper(x.System.Correlation.ActivityID),
		Data: map[string]string{}}
	if t, err := time.Parse(time.RFC3339Nano, x.System.TimeCreated.SystemTime); err == nil {
		e.Time = t.UTC()
	}
	for _, d := range x.EventData.Data {
		e.Data[dataKey(d.Name)] = strings.TrimSpace(d.Value)
	}
	switch e.ID {
	case EvAudit, EvBlock, EvSignature, EvActivated:
		return e, e.Record > 0
	}
	return ciEvent{}, false
}

func (e ciEvent) get(names ...string) string {
	for _, n := range names {
		if v := e.Data[dataKey(n)]; v != "" {
			return v
		}
	}
	return ""
}

// policyID: the event's policy GUID (PolicyGUID, else PolicyID), normalised.
func (e ciEvent) policyID() string {
	for _, v := range []string{e.get("PolicyGUID"), e.get("PolicyID"), e.get("PolicyId")} {
		if g := normGUID(v); guidRe.MatchString(g) {
			return g
		}
	}
	return ""
}

var hexRe = regexp.MustCompile(`^(0x)?[0-9A-Fa-f]+$`)

// hexHash lower-cases a hash field and checks its length.
func hexHash(v string, n int) string {
	v = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "0x"), "0X")
	if len(v) != n || !hexRe.MatchString(v) {
		return ""
	}
	return strings.ToLower(v)
}

// signer is the 3089 detail kept with an audit or block event.
type signerInfo struct {
	PublisherCN     string `json:"publisher_cn,omitempty"`
	IssuerCN        string `json:"issuer_cn,omitempty"`
	IssuerTBSSHA256 string `json:"issuer_tbs_sha256,omitempty"`
	PublisherTBS    string `json:"publisher_tbs,omitempty"`
}

func (e ciEvent) signer() (signerInfo, bool) {
	s := signerInfo{PublisherCN: clip(e.get("PublisherName"), 256), IssuerCN: clip(e.get("IssuerName"), 256)}
	tbs := strings.TrimPrefix(strings.TrimSpace(e.get("IssuerTBSHash")), "0x")
	if len(tbs) == 64 && hexRe.MatchString(tbs) {
		s.IssuerTBSSHA256 = strings.ToLower(tbs)
	}
	if p := strings.TrimSpace(e.get("PublisherTBSHash")); hexRe.MatchString(p) && len(p) <= 128 {
		s.PublisherTBS = strings.ToLower(p)
	}
	if s.PublisherCN == "" && s.IssuerCN == "" {
		return s, false
	}
	return s, true
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// baseName returns the last path component of a Windows or NT path.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}
