package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// ── Admin client ─────────────────────────────────────────────────────────

type adminClient struct {
	base, token string
	hc          *http.Client
}

func newAdminClient(dir string) (*adminClient, error) {
	addr, err := os.ReadFile(filepath.Join(dir, "admin.addr"))
	if err != nil {
		return nil, fmt.Errorf("is `devcp serve` running with -dir %s? (%v)", dir, err)
	}
	tok, err := os.ReadFile(filepath.Join(dir, "admin.token"))
	if err != nil {
		return nil, err
	}
	a := strings.TrimSpace(string(addr))
	if !isLoopbackAddr(a) {
		return nil, fmt.Errorf("admin.addr %q is not loopback; refusing", a)
	}
	return &adminClient{base: "http://" + a, token: strings.TrimSpace(string(tok)),
		hc: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (c *adminClient) do(method, path string, in, out interface{}) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach devcp serve: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("devcp serve returned %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func dirFlag(fs *flag.FlagSet) *string {
	return fs.String("dir", "devcp-state", "devcp state directory")
}

// ── devices, token, types ────────────────────────────────────────────────

func cmdDevices(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("devices", flag.ContinueOnError)
	dir := dirFlag(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	if _, err := parseArgs(fs, args); err != nil {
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
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(out, "no device has enrolled yet")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tHOSTNAME\tPLATFORM\tLAST SEEN\tPOLICY\tCPU%\tRSS MB\tISOLATED")
	for _, d := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s ago\t%s\t%.1f\t%.0f\t%v\n", d.DeviceID, d.Hostname, d.Platform,
			time.Since(d.LastSeen).Round(time.Second), orDash(d.PolicyVersion), d.CPUPercent, float64(d.RSSBytes)/(1<<20), d.Isolated)
	}
	tw.Flush()
	for _, d := range list {
		var mods []string
		for _, m := range d.Modules {
			state := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(m.State), "health_state_"), "module_state_")
			s := m.Module + "=" + state
			if m.Detail != "" && state != "healthy" {
				s += " (" + m.Detail + ")"
			}
			mods = append(mods, s)
		}
		fmt.Fprintf(out, "  %s modules: %s\n", d.DeviceID, strings.Join(mods, ", "))
		if d.CommandKeySHA256 != "" {
			fmt.Fprintf(out, "  %s command key: %s\n", d.DeviceID, shortHash(d.CommandKeySHA256))
		}
		if p := d.Posture; p != nil {
			fmt.Fprintf(out, "  %s posture: %s (received %s ago)\n", d.DeviceID, summaryLine(p.Summary),
				time.Since(p.ReceivedAt).Round(time.Second))
		}
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func cmdToken(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	dir := dirFlag(fs)
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	c, err := newAdminClient(*dir)
	if err != nil {
		return err
	}
	var r map[string]string
	if err := c.do(http.MethodGet, "/admin/token", nil, &r); err != nil {
		return err
	}
	fmt.Fprintln(out, r["enrolment_token"])
	return nil
}

// statusReport is `devcp status -json`: everything a script needs to start
// the agent and to check a run, in one machine-readable object.
type statusReport struct {
	serverStatus
	Dir          string            `json:"dir"`
	Devices      []deviceStatus    `json:"devices"`
	EventsTotal  int               `json:"events_total"`
	EventsByType map[string]int    `json:"events_by_type"`
	Commands     map[string]int    `json:"command_results_by_status"`
	Errors       map[string]string `json:"errors,omitempty"`
}

type deviceStatus struct {
	DeviceID      string            `json:"device_id"`
	Hostname      string            `json:"hostname"`
	Platform      string            `json:"platform"`
	AgentVersion  string            `json:"agent_version"`
	LastSeen      time.Time         `json:"last_seen"`
	LastSeenAgoS  float64           `json:"last_seen_ago_seconds"`
	PolicyVersion string            `json:"policy_version"`
	Modules       map[string]string `json:"modules"` // module -> healthy, degraded, ...
	ModuleDetail  map[string]string `json:"module_detail,omitempty"`
	CPUPercent    float64           `json:"cpu_percent"`
	RSSMB         float64           `json:"rss_mb"`
	SpoolDepth    uint32            `json:"spool_depth"`
}

func cmdStatus(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dir := dirFlag(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	c, err := newAdminClient(*dir)
	if err != nil {
		return err
	}
	var rep statusReport
	if err := c.do(http.MethodGet, "/admin/status", nil, &rep.serverStatus); err != nil {
		return err
	}
	rep.Dir, _ = filepath.Abs(*dir)
	var list []device
	if err := c.do(http.MethodGet, "/admin/devices", nil, &list); err != nil {
		return err
	}
	rep.Devices = []deviceStatus{}
	for _, d := range list {
		ds := deviceStatus{DeviceID: d.DeviceID, Hostname: d.Hostname, Platform: d.Platform, AgentVersion: d.AgentVersion,
			LastSeen: d.LastSeen, LastSeenAgoS: time.Since(d.LastSeen).Round(time.Second).Seconds(), PolicyVersion: d.PolicyVersion,
			Modules: map[string]string{}, CPUPercent: d.CPUPercent, RSSMB: float64(d.RSSBytes) / (1 << 20), SpoolDepth: d.SpoolDepth}
		for _, m := range d.Modules {
			ds.Modules[m.Module] = moduleState(m.State)
			if m.Detail != "" {
				if ds.ModuleDetail == nil {
					ds.ModuleDetail = map[string]string{}
				}
				ds.ModuleDetail[m.Module] = m.Detail
			}
		}
		rep.Devices = append(rep.Devices, ds)
	}
	rep.EventsByType = map[string]int{}
	rep.Commands = map[string]int{}
	countJSONL(filepath.Join(*dir, "events.jsonl"), func(line []byte) {
		var e struct {
			Type string `json:"event_type"`
		}
		if json.Unmarshal(line, &e) == nil && e.Type != "" {
			rep.EventsByType[e.Type]++
			rep.EventsTotal++
		}
	}, &rep)
	countJSONL(filepath.Join(*dir, "results.jsonl"), func(line []byte) {
		var r record
		if json.Unmarshal(line, &r) == nil && r.Kind == "command_result" && r.Result != nil {
			rep.Commands[moduleState(r.Result.Status)]++
		}
	}, &rep)
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	fmt.Fprintf(out, "agent URL        %s\nCA to pin        %s\nenrolment token  %s\ndevices          %d\nevents           %d\n",
		rep.AgentURL, rep.CAPath, rep.EnrolmentToken, len(rep.Devices), rep.EventsTotal)
	types := make([]string, 0, len(rep.EventsByType))
	for k := range rep.EventsByType {
		types = append(types, k)
	}
	sort.Strings(types)
	for _, k := range types {
		fmt.Fprintf(out, "  %-22s %d\n", k, rep.EventsByType[k])
	}
	return nil
}

// moduleState turns HEALTH_STATE_HEALTHY, MODULE_STATE_DEGRADED,
// COMMAND_STATUS_SUCCEEDED or healthy into its short lower-case form.
func moduleState(s string) string {
	s = strings.ToLower(s)
	for _, p := range []string{"health_state_", "module_state_", "command_status_"} {
		s = strings.TrimPrefix(s, p)
	}
	return s
}

// countJSONL calls fn for every complete line of a JSONL file. A missing
// file counts as empty; other read errors are noted in rep.Errors.
func countJSONL(path string, fn func([]byte), rep *statusReport) {
	f, err := os.Open(path)
	if err != nil {
		if !os.IsNotExist(err) {
			if rep.Errors == nil {
				rep.Errors = map[string]string{}
			}
			rep.Errors[filepath.Base(path)] = err.Error()
		}
		return
	}
	defer f.Close()
	rd := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := rd.ReadBytes('\n')
		if err != nil {
			return // EOF, or a line still being written
		}
		fn(bytes.TrimSpace(line))
	}
}

func cmdTypes(out io.Writer) {
	types := command.Types()
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	for _, t := range types {
		spec, _ := command.Lookup(t)
		var ps []string
		for _, p := range spec.Params {
			s := p.Name + "=<" + string(p.Kind) + ">"
			if !p.Required {
				s = "[" + s + "]"
			}
			ps = append(ps, s)
		}
		fmt.Fprintf(out, "%-20s %s\n", t, strings.Join(ps, " "))
	}
}

// ── send ─────────────────────────────────────────────────────────────────

func cmdSend(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	dir := dirFlag(fs)
	wait := fs.Int("wait", 60, "seconds to wait for the final result")
	lifetime := fs.Duration("lifetime", 10*time.Minute, "command lifetime (at most 15m)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return errors.New("usage: devcp send <device|first> <COMMAND_TYPE> [key=value ...]  (see `devcp types`)")
	}
	params, err := parseParams(pos[2:], time.Now())
	if err != nil {
		return err
	}
	c, err := newAdminClient(*dir)
	if err != nil {
		return err
	}
	var resp sendResponse
	if err := c.do(http.MethodPost, "/admin/commands", sendRequest{Device: pos[0], Type: pos[1], Params: params,
		Lifetime: int(lifetime.Seconds())}, &resp); err != nil {
		return err
	}
	cmd := resp.Command
	fmt.Fprintf(out, "queued %s %s for %s (expires %s)\n", cmd.Type, cmd.ID, cmd.DeviceID, cmd.ExpiresAt.Local().Format("15:04:05"))
	if len(cmd.Params) > 0 {
		fmt.Fprintf(out, "  params: %v\n", cmd.Params)
	}
	fmt.Fprintf(out, "  %s\n", resp.Note)
	return waitResults(c, cmd.ID, time.Duration(*wait)*time.Second, out)
}

// parseParams turns key=value arguments into command params. expiresAt
// also accepts +<duration> relative to now.
func parseParams(args []string, now time.Time) (map[string]string, error) {
	params := map[string]string{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("parameter %q is not key=value", a)
		}
		if k == "expiresAt" && strings.HasPrefix(v, "+") {
			d, err := time.ParseDuration(v[1:])
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("expiresAt %q: use a Unix time or +duration like +10m", v)
			}
			v = strconv.FormatInt(now.Add(d).Unix(), 10)
		}
		if _, dup := params[k]; dup {
			return nil, fmt.Errorf("parameter %q given twice", k)
		}
		params[k] = v
	}
	return params, nil
}

// waitResults prints results for one command until a final one (not
// ACCEPTED) arrives or the wait runs out. Exit 0 only for SUCCEEDED.
func waitResults(c *adminClient, id string, wait time.Duration, out io.Writer) error {
	deadline := time.Now().Add(wait)
	seen := 0
	for {
		var recs []record
		if err := c.do(http.MethodGet, "/admin/records?command_id="+id, nil, &recs); err != nil {
			return err
		}
		for _, r := range recs[seen:] {
			fmt.Fprintf(out, "%s %s\n", r.At.Local().Format("15:04:05"), summariseRecord(r))
			if st := r.Result.Status; st != "COMMAND_STATUS_ACCEPTED" {
				if st == "COMMAND_STATUS_SUCCEEDED" {
					return nil
				}
				return exitError(1)
			}
		}
		seen = len(recs)
		if time.Now().After(deadline) {
			if seen > 0 {
				fmt.Fprintf(out, "still running after %s; the final result will appear in `devcp results`\n", wait)
			} else {
				fmt.Fprintf(out, "no result after %s; is the agent running and connected? (`devcp devices`)\n", wait)
			}
			return exitError(3)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// ── policy ───────────────────────────────────────────────────────────────

// readPolicyFile reads {"<section>": {...}, ...}. Top-level keys starting
// with "_" are comments and are not sent.
func readPolicyFile(path string) (map[string]json.RawMessage, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: must be a JSON object of policy sections: %v", path, err)
	}
	for k, v := range doc {
		if strings.HasPrefix(k, "_") {
			delete(doc, k)
			continue
		}
		if t := bytes.TrimSpace(v); len(t) == 0 || t[0] != '{' {
			return nil, fmt.Errorf("%s: section %q must be a JSON object", path, k)
		}
	}
	return doc, nil
}

func cmdPolicy(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	dir := dirFlag(fs)
	wait := fs.Int("wait", 60, "seconds to wait for the policy ack")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: devcp policy <device|first> <file.json>")
	}
	sections, err := readPolicyFile(pos[1])
	if err != nil {
		return err
	}
	c, err := newAdminClient(*dir)
	if err != nil {
		return err
	}
	var r map[string]string
	if err := c.do(http.MethodPost, "/admin/policy", policyRequest{Device: pos[0], Sections: sections}, &r); err != nil {
		return err
	}
	fmt.Fprintf(out, "queued signed policy version %s for %s (sections %v)\n", r["version"], r["device_id"], sortedKeys(sections))
	deadline := time.Now().Add(time.Duration(*wait) * time.Second)
	for time.Now().Before(deadline) {
		var recs []record
		if err := c.do(http.MethodGet, "/admin/records?kind=policy_ack&version="+r["version"], nil, &recs); err != nil {
			return err
		}
		if len(recs) > 0 {
			fmt.Fprintln(out, summariseRecord(recs[0]))
			if len(recs[0].PolicyAck.ModuleErrors) > 0 {
				return exitError(1)
			}
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	fmt.Fprintln(out, "no policy ack yet; is the agent running? (`devcp devices`, `devcp results`)")
	return exitError(3)
}

// ── update ───────────────────────────────────────────────────────────────

func cmdUpdate(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	dir := dirFlag(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 3 {
		return errors.New("usage: devcp update <device|first> <ARTIFACT_KIND_...> <version>  (file: <dir>/artifacts/<KIND>/<version>)")
	}
	c, err := newAdminClient(*dir)
	if err != nil {
		return err
	}
	var r map[string]string
	if err := c.do(http.MethodPost, "/admin/update", updateRequest{Device: pos[0], Kind: pos[1], Version: pos[2]}, &r); err != nil {
		return err
	}
	fmt.Fprintf(out, "queued update notice %s/%s for %s; watch `devcp results` for its status\n", pos[1], pos[2], r["device_id"])
	return nil
}

// ── package add ──────────────────────────────────────────────────────────

var (
	softwareIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	guidRe       = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
	pkgFormats   = map[string]bool{"msi": true, "msix": true, "pkg": true, "deb": true, "rpm": true}
)

func cmdPackage(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "add" {
		return errors.New("usage: devcp package add <softwareId> <file.msi> --product-code {GUID} --name NAME [--version V]")
	}
	fs := flag.NewFlagSet("package add", flag.ContinueOnError)
	dir := dirFlag(fs)
	productCode := fs.String("product-code", "", "MSI ProductCode, e.g. {12345678-1234-1234-1234-123456789ABC}")
	name := fs.String("name", "", "product name")
	version := fs.String("version", "", "product version")
	publisher := fs.String("publisher", "", "publisher")
	platform := fs.String("platform", "windows", "target platform (GOOS)")
	arch := fs.String("arch", "amd64", "target architecture (GOARCH)")
	pos, err := parseArgs(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: devcp package add <softwareId> <file.msi> --product-code {GUID} --name NAME [--version V]")
	}
	id, file := pos[0], pos[1]
	if !softwareIDRe.MatchString(id) {
		return fmt.Errorf("software id %q: use lower-case letters, digits, '.', '_' or '-' (a catalogue id)", id)
	}
	format := strings.TrimPrefix(strings.ToLower(filepath.Ext(file)), ".")
	if !pkgFormats[format] {
		return fmt.Errorf("%s: package format must be one of msi, msix, pkg, deb, rpm", file)
	}
	if strings.TrimSpace(*name) == "" {
		return errors.New("--name is required")
	}
	if format == "msi" && !guidRe.MatchString(*productCode) {
		return errors.New("--product-code {GUID} is required for an MSI (the agent needs it to uninstall)")
	}
	pkgPath := filepath.Join(*dir, "artifacts", kindPackage, id)
	manPath := filepath.Join(*dir, "artifacts", kindManifest, id)
	// Copy while hashing: a package of up to 2 GB never sits in memory.
	sum, size, err := copyHashed(file, pkgPath, maxPackageFile)
	if err != nil {
		return fmt.Errorf("%s: %v (at most %d MB)", file, err, maxPackageFile>>20)
	}
	m := module.SoftwareManifest{ID: id, Platform: *platform, Arch: *arch, Format: format,
		SHA256: hex.EncodeToString(sum), Size: size}
	m.Product.Name, m.Product.Version, m.Product.Publisher = *name, *version, *publisher
	m.Uninstall.MsiProductCode = strings.ToUpper(*productCode)
	manifest, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(manifest) > 64<<10 {
		return errors.New("manifest larger than 64 KB")
	}
	if err := writeFile0600(manPath, manifest); err != nil {
		return err
	}
	fmt.Fprintf(out, "software package %q added\n  manifest %s\n  package  %s\n  %s %s/%s, %d bytes, sha256 %s\n",
		id, manPath, pkgPath, format, *platform, *arch, size, m.SHA256)
	fmt.Fprintf(out, "install:   devcp send first INSTALL_SOFTWARE softwareId=%s -wait 600\n", id)
	fmt.Fprintf(out, "uninstall: devcp send first UNINSTALL_SOFTWARE softwareId=%s -wait 600\n", id)
	return nil
}

// copyHashed copies src to dst (0600, via a temporary file) while hashing,
// refusing a source larger than limit.
func copyHashed(src, dst string, limit int64) ([]byte, int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return nil, 0, err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, 0, errors.New("not a regular file within the size limit")
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return nil, 0, err
	}
	out, err := os.CreateTemp(filepath.Dir(dst), ".package-*.tmp")
	if err != nil {
		return nil, 0, err
	}
	tmp := out.Name()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, limit+1))
	if err == nil && n > limit {
		err = errors.New("file grew past the size limit")
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		_ = os.Chmod(tmp, 0o600)
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return nil, 0, err
	}
	return h.Sum(nil), n, nil
}

// ── results, events ──────────────────────────────────────────────────────

func cmdResults(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("results", flag.ContinueOnError)
	dir := dirFlag(fs)
	n := fs.Int("n", 20, "show the last n lines (0 = all)")
	follow := fs.Bool("f", false, "keep printing new lines")
	asJSON := fs.Bool("json", false, "print the raw JSON lines")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	return showLog(ctx, filepath.Join(*dir, "results.jsonl"), *n, *follow, out, func(line []byte) (string, bool) {
		if *asJSON {
			return string(line), true
		}
		var r record
		if json.Unmarshal(line, &r) != nil {
			return "", false
		}
		return r.At.Local().Format("01-02 15:04:05") + " " + summariseRecord(r), true
	})
}

func cmdEvents(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	dir := dirFlag(fs)
	n := fs.Int("n", 20, "show the last n lines (0 = all)")
	follow := fs.Bool("f", false, "keep printing new events")
	typ := fs.String("type", "", "only this event type, e.g. response_action, detection")
	asJSON := fs.Bool("json", false, "print the raw JSON lines")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	return showLog(ctx, filepath.Join(*dir, "events.jsonl"), *n, *follow, out, func(line []byte) (string, bool) {
		var e events.Event
		if json.Unmarshal(line, &e) != nil {
			return "", false
		}
		if *typ != "" && string(e.Type) != *typ {
			return "", false
		}
		if *asJSON {
			return string(line), true
		}
		return e.OccurredAt.Local().Format("01-02 15:04:05") + " " + summariseEvent(e), true
	})
}

// showLog prints the last n matching lines of a JSONL file, then follows it.
func showLog(ctx context.Context, path string, n int, follow bool, out io.Writer, render func([]byte) (string, bool)) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%v (has `devcp serve` run with this -dir?)", err)
	}
	defer f.Close()
	rd := bufio.NewReaderSize(f, 1<<20)
	var tail []string
	var partial []byte
	readLines := func(emit func(string)) {
		for {
			line, err := rd.ReadBytes('\n')
			if err != nil { // incomplete last line: keep for the next read
				partial = append(partial, line...)
				return
			}
			if len(partial) > 0 {
				line = append(partial, line...)
				partial = nil
			}
			if s, ok := render(bytes.TrimSpace(line)); ok {
				emit(s)
			}
		}
	}
	readLines(func(s string) {
		tail = append(tail, s)
		if n > 0 && len(tail) > n {
			tail = tail[1:]
		}
	})
	for _, s := range tail {
		fmt.Fprintln(out, s)
	}
	if !follow {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(500 * time.Millisecond):
		}
		readLines(func(s string) { fmt.Fprintln(out, s) })
	}
}
