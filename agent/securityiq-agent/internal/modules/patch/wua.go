package patch

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/modules/patch/lockedfile"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

//go:embed wua.ps1
var wuaScript []byte

var guidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// WUA drives the Windows Update Agent through the fixed, embedded wua.ps1.
// The script is written to the module's state directory and started with
// `powershell.exe -File`, so its arguments (a mode word and UpdateID GUIDs
// validated here and again in the script) are literal strings, never code.
//
// Catalogue id: "kb<number>" for an update with exactly one KB article,
// e.g. kb5031234; otherwise, or when two missing updates share a KB,
// "wu-<UpdateID>" (lower-case GUID). Classification comes from the WUA
// classification category GUID; severity from MsrcSeverity (Critical,
// Important, Moderate, Low), falling back to the classification.
type WUA struct {
	Run runner.Runner
	// Dir is where wua.ps1 is written (the module's StateDir).
	Dir     string
	Timeout time.Duration
}

var _ Provider = (*WUA)(nil)

func (w *WUA) Name() string { return "wua" }

func (w *WUA) Available() error {
	if !w.Run.Available(runner.PowerShell) {
		return errors.New("Windows PowerShell not found")
	}
	return nil
}

// lockedScript writes the embedded script, opens it write-locked and checks
// its bytes through that handle. The caller keeps the handle open while
// powershell.exe runs the returned path, so the script cannot be swapped
// between the check and the run (security review SR-06). Writing it on
// every run means a modified copy on disk never survives to the next run.
func (w *WUA) lockedScript() (*lockedfile.File, error) {
	if w.Dir == "" {
		return nil, errors.New("no state directory for the WUA script")
	}
	p := filepath.Join(w.Dir, "wua.ps1")
	// UTF-8 with BOM so Windows PowerShell 5.1 reads the file as UTF-8.
	data := append([]byte{0xEF, 0xBB, 0xBF}, wuaScript...)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, p); err != nil {
		return nil, err
	}
	lf, err := lockedfile.Open(p)
	if err != nil {
		return nil, fmt.Errorf("WUA script: %w", err)
	}
	got, err := lf.ReadAll(int64(len(data)) + 1)
	if err != nil || !bytes.Equal(got, data) {
		lf.Close()
		return nil, errors.New("WUA script on disk does not match the embedded copy")
	}
	return lf, nil
}

func (w *WUA) run(ctx context.Context, timeout time.Duration, mode string, ids ...string) ([]byte, error) {
	for _, id := range ids {
		if !guidRe.MatchString(id) {
			return nil, fmt.Errorf("invalid WUA update id %q", id)
		}
	}
	script, err := w.lockedScript()
	if err != nil {
		return nil, err
	}
	defer script.Close()
	args := []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script.Path(), mode}
	args = append(args, ids...)
	res, err := w.Run.Run(ctx, runner.Request{Bin: runner.PowerShell, Args: args, Timeout: timeout, MaxOutput: 8 << 20})
	if err != nil {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bytes.TrimSpace(res.Stdout), &e) == nil && e.Error != "" {
			return nil, fmt.Errorf("wua %s: %s", mode, e.Error)
		}
		return nil, fmt.Errorf("wua %s: %v: %s", mode, err, runner.Tail(res.Stderr, 300))
	}
	return res.Stdout, nil
}

// Assess implements Provider.
func (w *WUA) Assess(ctx context.Context) ([]Update, error) {
	out, err := w.run(ctx, 30*time.Minute, "assess")
	if err != nil {
		return nil, err
	}
	ups, err := ParseWUAAssess(out)
	if err != nil {
		return nil, err
	}
	return dedupe(ups), nil
}

// strList accepts a JSON string, array of strings, or null (PowerShell
// unwraps one-element arrays in some versions).
type strList []string

func (s *strList) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		*s = nil
		return nil
	}
	if b[0] == '"' {
		var one string
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*s = strList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

type wuaUpdate struct {
	UpdateID         string  `json:"UpdateID"`
	Revision         int     `json:"Revision"`
	Title            string  `json:"Title"`
	KB               strList `json:"KB"`
	CVE              strList `json:"CVE"`
	MsrcSeverity     string  `json:"MsrcSeverity"`
	ClassificationID strList `json:"ClassificationID"`
	Classification   strList `json:"Classification"`
	RebootBehavior   int     `json:"RebootBehavior"`
	MaxDownloadSize  int64   `json:"MaxDownloadSize"`
	Type             int     `json:"Type"`
}

// objList accepts a JSON array of objects, a single object, or null.
func objList[T any](b json.RawMessage) ([]T, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil, nil
	}
	if b[0] == '{' {
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, err
		}
		return []T{one}, nil
	}
	var many []T
	err := json.Unmarshal(b, &many)
	return many, err
}

// WUA classification category GUIDs (stable across languages).
var wuaClassByID = map[string]Classification{
	"0fa1201d-4330-4fa8-8ae9-b877473b6441": ClassSecurity,   // Security Updates
	"e6cf1350-c01b-414d-a61f-263d14d133b4": ClassCritical,   // Critical Updates
	"e0789628-ce08-4437-be74-2495b842f43b": ClassDefinition, // Definition Updates
	"28bc880e-0592-4cbf-8f95-c79b17911d5f": ClassRollup,     // Update Rollups
	"cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83": ClassUpdate,     // Updates
	"b54e7d24-7add-428f-8b75-90a396fa584f": ClassFeature,    // Feature Packs
	"68c5b0a3-d1a6-4553-ae49-01d3a7827828": ClassFeature,    // Service Packs
	"ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0": ClassDriver,     // Drivers
	"b4832bd8-e735-4761-8daf-37f882276dab": ClassTool,       // Tools
	"3689bdc8-b205-4af4-8d4a-a63924c5e9d5": ClassUpgrade,    // Upgrades
}

// English names, used only when no category GUID is recognised.
var wuaClassByName = map[string]Classification{
	"security updates": ClassSecurity, "critical updates": ClassCritical,
	"definition updates": ClassDefinition, "update rollups": ClassRollup,
	"updates": ClassUpdate, "feature packs": ClassFeature, "service packs": ClassFeature,
	"drivers": ClassDriver, "tools": ClassTool, "upgrades": ClassUpgrade,
}

// ParseWUAAssess parses the JSON from `wua.ps1 assess`.
func ParseWUAAssess(out []byte) ([]Update, error) {
	var doc struct {
		Mode    string          `json:"mode"`
		Updates json.RawMessage `json:"updates"`
		Error   string          `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &doc); err != nil {
		return nil, fmt.Errorf("wua assess output: %w", err)
	}
	if doc.Error != "" {
		return nil, errors.New("wua assess: " + doc.Error)
	}
	if doc.Mode != "assess" {
		return nil, fmt.Errorf("wua assess output has mode %q", doc.Mode)
	}
	raw, err := objList[wuaUpdate](doc.Updates)
	if err != nil {
		return nil, fmt.Errorf("wua assess updates: %w", err)
	}
	ups := make([]Update, 0, len(raw))
	for _, r := range raw {
		uid := strings.ToLower(strings.TrimSpace(r.UpdateID))
		if !guidRe.MatchString(uid) {
			continue
		}
		u := Update{
			Source: "wua", Title: r.Title, Ref: uid,
			VendorSeverity: r.MsrcSeverity, SizeBytes: r.MaxDownloadSize,
			RebootRequired: r.RebootBehavior != 0,
			Classification: ClassOther,
		}
		for _, id := range r.ClassificationID {
			if c, ok := wuaClassByID[strings.ToLower(id)]; ok {
				u.Classification = c
				break
			}
		}
		if u.Classification == ClassOther {
			for _, n := range r.Classification {
				if c, ok := wuaClassByName[strings.ToLower(n)]; ok {
					u.Classification = c
					break
				}
			}
		}
		if r.Type == 2 {
			u.Classification = ClassDriver
		}
		u.Severity = wuaSeverity(r.MsrcSeverity, u.Classification)
		var kbs []string
		for _, k := range r.KB {
			k = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(k)), "KB")
			if k != "" {
				kbs = append(kbs, "KB"+k)
			}
		}
		u.Advisories = append(kbs, r.CVE...)
		u.altID = "wu-" + uid
		if len(kbs) == 1 {
			u.ID, u.Name = CatalogID(kbs[0]), kbs[0]
		} else {
			u.ID, u.Name = u.altID, uid
		}
		ups = append(ups, u)
	}
	return ups, nil
}

func wuaSeverity(msrc string, c Classification) events.Severity {
	switch strings.ToLower(msrc) {
	case "critical":
		return events.SevCritical
	case "important":
		return events.SevHigh
	case "moderate":
		return events.SevMedium
	case "low":
		return events.SevLow
	}
	switch c {
	case ClassSecurity:
		return events.SevHigh
	case ClassCritical, ClassRollup:
		return events.SevMedium
	default:
		return events.SevLow
	}
}

type wuaResult struct {
	UpdateID       string `json:"UpdateID"`
	ResultCode     int    `json:"ResultCode"`
	HResult        int64  `json:"HResult"`
	RebootRequired bool   `json:"RebootRequired"`
}

// WUAInstallReport is the parsed output of `wua.ps1 simulate|install`.
type WUAInstallReport struct {
	Mode           string
	Results        map[string]wuaResult
	Missing        []string
	RebootRequired bool
}

// ParseWUAInstall parses the JSON from `wua.ps1 simulate|install`.
func ParseWUAInstall(out []byte) (*WUAInstallReport, error) {
	var doc struct {
		Mode           string          `json:"mode"`
		Results        json.RawMessage `json:"results"`
		Missing        strList         `json:"missing"`
		RebootRequired bool            `json:"rebootRequired"`
		Error          string          `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &doc); err != nil {
		return nil, fmt.Errorf("wua install output: %w", err)
	}
	if doc.Error != "" {
		return nil, errors.New("wua: " + doc.Error)
	}
	rs, err := objList[wuaResult](doc.Results)
	if err != nil {
		return nil, err
	}
	rep := &WUAInstallReport{Mode: doc.Mode, Results: map[string]wuaResult{}, RebootRequired: doc.RebootRequired}
	for _, r := range rs {
		rep.Results[strings.ToLower(r.UpdateID)] = r
	}
	for _, m := range doc.Missing {
		rep.Missing = append(rep.Missing, strings.ToLower(m))
	}
	return rep, nil
}

// wuaResultText names an OperationResultCode.
func wuaResultText(code int) string {
	switch code {
	case 0:
		return "not started"
	case 1:
		return "in progress"
	case 2:
		return "succeeded"
	case 3:
		return "succeeded with errors"
	case 4:
		return "failed"
	case 5:
		return "aborted"
	}
	return fmt.Sprintf("result code %d", code)
}

// Install implements Provider.
func (w *WUA) Install(ctx context.Context, ups []Update, dryRun bool) ([]Outcome, error) {
	mode := "install"
	if dryRun {
		mode = "simulate"
	}
	ids := make([]string, 0, len(ups))
	for _, u := range ups {
		ids = append(ids, u.Ref)
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Hour
	}
	out, err := w.run(ctx, timeout, mode, ids...)
	if err != nil {
		return nil, err
	}
	rep, err := ParseWUAInstall(out)
	if err != nil {
		return nil, err
	}
	outcomes := make([]Outcome, 0, len(ups))
	for _, u := range ups {
		o := Outcome{ID: u.ID, RebootRequired: u.RebootRequired}
		r, ok := rep.Results[u.Ref]
		switch {
		case !ok:
			o.Status, o.Detail = OutFailed, "no longer offered by Windows Update"
		case dryRun:
			o.Status = OutSimulated
		case r.ResultCode == 2 || r.ResultCode == 3:
			o.Status, o.RebootRequired = OutInstalled, r.RebootRequired
			if r.ResultCode == 3 {
				o.Detail = wuaResultText(r.ResultCode)
			}
		default:
			o.Status = OutFailed
			o.Detail = fmt.Sprintf("%s (HRESULT 0x%08X)", wuaResultText(r.ResultCode), uint32(r.HResult))
		}
		outcomes = append(outcomes, o)
	}
	return outcomes, nil
}

// RebootPending implements Provider via Microsoft.Update.SystemInfo.
func (w *WUA) RebootPending(ctx context.Context) (bool, error) {
	out, err := w.run(ctx, 2*time.Minute, "pending")
	if err != nil {
		return false, err
	}
	var doc struct {
		RebootRequired bool `json:"rebootRequired"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &doc); err != nil {
		return false, err
	}
	return doc.RebootRequired, nil
}

// Reboot implements Provider: restart in five minutes with a fixed reason
// code (planned, operating system service pack/update).
func (w *WUA) Reboot(ctx context.Context) error {
	_, err := w.Run.Run(ctx, runner.Request{Bin: runner.Shutdown,
		Args: []string{"/r", "/t", "300", "/d", "p:2:17", "/c", rebootMessage}, Timeout: 30 * time.Second})
	return err
}
