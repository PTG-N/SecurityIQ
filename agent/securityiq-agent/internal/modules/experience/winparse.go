package experience

// Parsers for rendered Windows event XML. Platform-neutral so they are unit
// tested on every OS; collector_windows.go queries the event log.

import (
	"encoding/xml"
	"strconv"
	"strings"
	"time"
)

type winEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		RecordID uint64 `xml:"EventRecordID"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

func parseWinEvent(x string) (winEvent, bool) {
	var e winEvent
	if err := xml.Unmarshal([]byte(x), &e); err != nil {
		return e, false
	}
	return e, true
}

func (e winEvent) data(name string) (string, bool) {
	for _, d := range e.Data {
		if d.Name == name {
			return strings.TrimSpace(d.Value), true
		}
	}
	return "", false
}

func (e winEvent) time() time.Time {
	t, _ := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
	return t.UTC()
}

// winCrash reads an Application Error 1000 or Application Hang 1002 event:
// the application's executable name only (EXPERIENCE.md section 1.3).
func winCrash(x string) (crashRecord, uint64, bool) {
	e, ok := parseWinEvent(x)
	if !ok {
		return crashRecord{}, 0, false
	}
	var hang bool
	switch {
	case e.System.Provider.Name == "Application Error" && e.System.EventID == "1000":
	case e.System.Provider.Name == "Application Hang" && e.System.EventID == "1002":
		hang = true
	default:
		return crashRecord{}, 0, false
	}
	app, found := e.data("AppName")
	if !found && len(e.Data) > 0 {
		app = strings.TrimSpace(e.Data[0].Value)
	}
	if app == "" {
		return crashRecord{}, 0, false
	}
	return crashRecord{App: cleanAppName(app), Hang: hang, At: e.time()}, e.System.RecordID, true
}

// winBoot reads event 100 of Microsoft-Windows-Diagnostics-Performance:
// MainPathBootTime is the boot, profile processing plus explorer start is
// the logon, BootPostBootTime the settling after the desktop appears.
func winBoot(x string) (bootInfo, bool) {
	e, ok := parseWinEvent(x)
	if !ok || e.System.EventID != "100" {
		return bootInfo{}, false
	}
	num := func(n string) (float64, bool) {
		v, ok := e.data(n)
		if !ok {
			return 0, false
		}
		f, err := strconv.ParseFloat(v, 64)
		return f, err == nil && f >= 0
	}
	main, ok := num("MainPathBootTime")
	if !ok {
		return bootInfo{}, false
	}
	b := bootInfo{ID: "rec-" + strconv.FormatUint(e.System.RecordID, 10), At: e.time(), BootMs: main}
	prof, ok1 := num("BootUserProfileProcessingTime")
	expl, ok2 := num("BootExplorerInitTime")
	if ok1 && ok2 {
		b.LogonMs, b.HasLogon = prof+expl, true
	}
	if post, ok := num("BootPostBootTime"); ok {
		b.PostBootMs, b.HasPost = post, true
	}
	return b, true
}
