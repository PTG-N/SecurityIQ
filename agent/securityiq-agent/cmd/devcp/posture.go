package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/rules"
)

// Posture reports: the agent's posture module sends full reports to
// POST /api/v1/agent-control/posture over the same mTLS client as every
// other call (docs/agent/WIRE.md "Posture reports"); the device in the body
// must be the authenticated one. devcp keeps the latest
// summary per device in devices.json and every report in posture.jsonl.

// maxFailing bounds the failing rules kept per device for display.
const maxFailing = 200

// postureView is the latest posture of one device as devcp shows it.
type postureView struct {
	ReceivedAt    time.Time     `json:"received_at"`
	CollectedAt   time.Time     `json:"collected_at"`
	BundleID      string        `json:"rule_bundle_id"`
	BundleVersion string        `json:"rule_bundle_version"`
	Summary       rules.Summary `json:"summary"`
	Failing       []failingRule `json:"failing,omitempty"`
}

type failingRule struct {
	RuleID     string `json:"rule_id"`
	Name       string `json:"name"`
	Severity   string `json:"severity"`
	Actionable bool   `json:"actionable"`
	Reason     string `json:"reason,omitempty"`
}

// wireReport is the part of supervisor.Report that devcp reads.
type wireReport struct {
	DeviceID      string         `json:"device_id"`
	CollectedAt   time.Time      `json:"collected_at"`
	Results       []rules.Result `json:"rule_results"`
	Summary       rules.Summary  `json:"summary"`
	BundleID      string         `json:"rule_bundle_id"`
	BundleVersion string         `json:"rule_bundle_version"`
}

func (s *server) handlePostureReport(w http.ResponseWriter, _ *http.Request, d *device, body []byte) {
	var batch struct {
		DeviceID string            `json:"device_id"`
		Reports  []json.RawMessage `json:"reports"`
	}
	if err := json.Unmarshal(body, &batch); err != nil || batch.DeviceID != d.DeviceID {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	accepted := 0
	var latest *postureView
	var lines []byte
	for _, raw := range batch.Reports {
		var r wireReport
		if json.Unmarshal(raw, &r) != nil || r.DeviceID != d.DeviceID {
			continue
		}
		accepted++
		line, _ := json.Marshal(map[string]interface{}{"received_at": time.Now().UTC(), "device_id": d.DeviceID, "report": raw})
		lines = append(append(lines, line...), '\n')
		v := &postureView{ReceivedAt: time.Now().UTC(), CollectedAt: r.CollectedAt, BundleID: r.BundleID,
			BundleVersion: r.BundleVersion, Summary: r.Summary}
		for _, res := range r.Results {
			if res.State == rules.StateFail && len(v.Failing) < maxFailing {
				v.Failing = append(v.Failing, failingRule{RuleID: res.RuleID, Name: res.Name,
					Severity: string(res.Severity), Actionable: res.Actionable, Reason: res.Reason})
			}
		}
		if latest == nil || !v.CollectedAt.Before(latest.CollectedAt) {
			latest = v
		}
	}
	if len(lines) > 0 {
		s.out.Lock()
		_, _ = s.postureLog.Write(lines)
		s.out.Unlock()
	}
	if latest != nil {
		s.mu.Lock()
		d.Posture = latest
		s.saveDevicesLocked()
		s.mu.Unlock()
		s.say("POSTURE %s %s (bundle %s %s, collected %s)", d.DeviceID, summaryLine(latest.Summary),
			orDash(latest.BundleID), orDash(latest.BundleVersion), latest.CollectedAt.Format(time.RFC3339))
	}
	writeJSON(w, controlplane.PostureAck{Accepted: accepted,
		Message: fmt.Sprintf("%d/%d report(s) ingested", accepted, len(batch.Reports))})
}

func summaryLine(s rules.Summary) string {
	return fmt.Sprintf("%d pass, %d fail (%d actionable), %d error, %d n/a",
		s.Pass, s.Fail, s.FailingActive, s.Error, s.NotApplicable)
}

func cmdPosture(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("posture", flag.ContinueOnError)
	dir := dirFlag(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	c, err := newAdminClient(*dir)
	if err != nil {
		return err
	}
	var list []device
	if err := c.do(http.MethodGet, "/admin/devices", nil, &list); err != nil {
		return err
	}
	if len(pos) > 0 {
		var keep []device
		for _, d := range list {
			if pos[0] == "first" || d.DeviceID == pos[0] || strings.EqualFold(d.Hostname, pos[0]) ||
				strings.HasPrefix(strings.ToUpper(d.DeviceID), strings.ToUpper(pos[0])) {
				keep = append(keep, d)
				if pos[0] == "first" {
					break
				}
			}
		}
		list = keep
	}
	if *asJSON {
		views := map[string]*postureView{}
		for _, d := range list {
			views[d.DeviceID] = d.Posture
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(views)
	}
	if len(list) == 0 {
		fmt.Fprintln(out, "no matching device")
		return nil
	}
	for _, d := range list {
		if d.Posture == nil {
			fmt.Fprintf(out, "%s (%s): no posture report yet\n", d.DeviceID, d.Hostname)
			continue
		}
		p := d.Posture
		fmt.Fprintf(out, "%s (%s): %s\n  bundle %s %s, collected %s, received %s ago\n", d.DeviceID, d.Hostname,
			summaryLine(p.Summary), orDash(p.BundleID), orDash(p.BundleVersion),
			p.CollectedAt.Format(time.RFC3339), time.Since(p.ReceivedAt).Round(time.Second))
		if len(p.Failing) == 0 {
			continue
		}
		failing := append([]failingRule(nil), p.Failing...)
		sort.SliceStable(failing, func(i, j int) bool { return failing[i].Actionable && !failing[j].Actionable })
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  RULE\tSEVERITY\tACTIONABLE\tNAME\tREASON")
		for _, f := range failing {
			fmt.Fprintf(tw, "  %s\t%s\t%v\t%s\t%s\n", f.RuleID, f.Severity, f.Actionable, f.Name, f.Reason)
		}
		tw.Flush()
	}
	fmt.Fprintf(out, "full reports: %s\n", filepath.Join(*dir, "posture.jsonl"))
	return nil
}
