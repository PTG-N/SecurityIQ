//go:build windows || linux

package ransomguard_test

// The ransomware simulation on a disposable machine (decision 17, SME
// EPP-04; docs/agent/BITLOCKER-RANSOMWARE.md 3.7). Runs only with
// SIQ_RANSOMSIM_RUNNER=1 (the agent workflow's Windows job; on Linux as
// root). It wires the real modules through module.Registry and
// agentrt.Host exactly as the agent does (Windows: telemetry's ETW file
// and process events; Linux: the guard's fanotify sensor), builds
// tools/ransomsim, runs it, and checks the guard stopped it within the
// thresholds; then runs benign bulk compression and copy that must not
// trigger. Measurements go to the log and to SIQ_RANSOMSIM_OUT (JSON).

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/agentrt"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/modules/ransomguard"
	"github.com/securityiq/agent/internal/modules/respond"
	"github.com/securityiq/agent/internal/modules/telemetry"
)

type collector struct {
	mu  sync.Mutex
	evs []events.Event
}

func (c *collector) add(e events.Event) {
	if e.Module != ransomguard.Name && !(e.Type == events.ResponseAction && e.Automatic) {
		return
	}
	c.mu.Lock()
	c.evs = append(c.evs, e)
	c.mu.Unlock()
}

func (c *collector) detections(rule string) []events.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []events.Event
	for _, e := range c.evs {
		if e.Type == events.Detection && e.Rule != nil && (rule == "" || e.Rule.ID == rule) {
			out = append(out, e)
		}
	}
	return out
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

type scenarioResult struct {
	Scenario         string  `json:"scenario"`
	Rate             int     `json:"rate_files_per_second"`
	Corpus           int     `json:"corpus_files"`
	Killed           bool    `json:"simulator_stopped"`
	ExitState        string  `json:"exit_state"`
	FilesChanged     int     `json:"files_changed_on_disk"`
	Rule             string  `json:"rule"`
	DetectMS         float64 `json:"detect_ms"`
	StopMS           float64 `json:"stop_ms"`
	GuardFilesBefore float64 `json:"files_seen_by_guard_before_stop"`
	WallMS           int64   `json:"wall_ms_start_to_exit"`
}

func TestRansomwareSimulationOnDisposableRunner(t *testing.T) {
	if os.Getenv("SIQ_RANSOMSIM_RUNNER") != "1" {
		t.Skip("set SIQ_RANSOMSIM_RUNNER=1 on a disposable runner")
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		t.Skip("the Linux close-write sensor needs root")
	}
	maxFiles := envInt("SIQ_RANSOMSIM_MAX_FILES", 200)
	maxStopMS := envInt("SIQ_RANSOMSIM_MAX_STOP_MS", 10000)
	minFiles := envInt("SIQ_RANSOMSIM_MIN_FILES", 10)

	work := t.TempDir()
	if runtime.GOOS == "linux" {
		// A watch root of its own: the fanotify mount mark filters by prefix.
		var err error
		if work, err = os.MkdirTemp("/var/tmp", "siq-ransomsim-work-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(work) })
	}
	sim := filepath.Join(t.TempDir(), "ransomsim"+map[bool]string{true: ".exe"}[runtime.GOOS == "windows"])
	buildSim := func() ([]byte, error) {
		// tools/ransomsim is its own module at the repository root (never part of the agent).
		c := exec.Command("go", "build", "-tags", "ransomsim", "-o", sim, ".")
		c.Dir = filepath.Join("..", "..", "..", "..", "..", "tools", "ransomsim")
		return c.CombinedOutput()
	}
	if out, err := buildSim(); err != nil {
		t.Fatalf("build simulator: %v\n%s", err, out)
	}

	col := &collector{}
	logger := log.New(os.Stderr, "[ransomsim-test] ", log.LstdFlags)
	reg := module.NewRegistry(logger)
	host := &agentrt.Host{DeviceID: "DEV-RANSOMSIM0000001", Hostname: "runner", StateDir: t.TempDir(), Logger: logger,
		Pipeline: agentrt.NewPipeline(50000), Governor: agentrt.NewGovernor()}
	host.Notify = func(e events.Event) { col.add(e); reg.Notify(e) }
	host.Quarantine = reg.QuarantineDetected
	host.Terminate = reg.TerminateTreeDetected
	host.Isolate = reg.IsolateDetected
	// Telemetry gives process starts everywhere (shadow-copy patterns) and,
	// on Windows, the attributed file events; Linux file activity comes
	// from the guard's own close-write sensor.
	mods := []module.Module{telemetry.New(), respond.New(), ransomguard.New()}
	for _, m := range mods {
		if err := reg.Register(m); err != nil {
			t.Fatal(err)
		}
	}
	policy := map[string]json.RawMessage{
		"telemetry": json.RawMessage(`{"enabled": true, "event_types": ["process_start", "process_exit", "file_create", "file_modify", "file_rename", "file_delete"],
			"rate_limit": {"events_per_second": 2000, "burst": 5000}}`),
		"respond": json.RawMessage(`{"allow_hosts": ["127.0.0.1"]}`),
		"ransomguard": json.RawMessage(fmt.Sprintf(`{"enabled": true, "mode": "protect", "min_files": %d, "window": "10s", "isolate": "off",
			"quarantine_binary": true, "linux_watch_roots": [%q]}`, minFiles, work)),
	}
	for name, err := range reg.ApplyPolicy(policy) {
		if err != nil {
			t.Fatalf("policy %s: %v", name, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg.StartAll(ctx, host.ForModule)
	defer reg.StopAll(context.Background())
	go func() { // keep the pipeline drained like the uploader
		for ctx.Err() == nil {
			host.Pipeline.Drain(5000)
			time.Sleep(200 * time.Millisecond)
		}
	}()
	time.Sleep(5 * time.Second) // ETW session and sensor start
	for name, h := range reg.HealthReport() {
		t.Logf("module %s: %s %s", name, h.State, h.Detail)
	}

	run := func(name string, args ...string) scenarioResult {
		t.Helper()
		res := scenarioResult{Scenario: name}
		cmd := exec.Command(sim, append([]string{"-dir", work, "-keep"}, args...)...)
		cmd.Env = append(os.Environ(), "SIQ_RANSOMSIM_DISPOSABLE=yes")
		stdout, _ := cmd.StdoutPipe()
		cmd.Stderr = os.Stderr
		before := len(col.detections(""))
		t0 := time.Now()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		folder := ""
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			t.Logf("sim: %s", line)
			if strings.HasPrefix(line, "folder ") {
				folder = strings.TrimPrefix(line, "folder ")
			}
			if strings.HasPrefix(line, "corpus ") {
				res.Corpus, _ = strconv.Atoi(strings.TrimPrefix(line, "corpus "))
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(120 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		res.WallMS = time.Since(t0).Milliseconds()
		res.ExitState = cmd.ProcessState.String()
		res.Killed = !cmd.ProcessState.Success()
		if folder != "" {
			ents, _ := os.ReadDir(folder)
			for _, e := range ents {
				if strings.HasSuffix(e.Name(), ".siqsim") {
					res.FilesChanged++
				}
			}
		}
		time.Sleep(3 * time.Second)
		if ds := col.detections(""); len(ds) > before {
			d := ds[before]
			res.Rule = d.Rule.ID
			f := func(k string) float64 {
				switch v := d.Raw[k].(type) {
				case int64:
					return float64(v)
				case int:
					return float64(v)
				case float64:
					return v
				}
				return -1
			}
			res.DetectMS, res.StopMS, res.GuardFilesBefore = f("detect_ms"), f("stop_ms"), f("files_changed_before_stop")
			t.Logf("detection: %s action=%v stop_ms=%v killed=%v quarantine=%v", d.Rule.ID, d.Raw["action"], d.Raw["stop_ms"], d.Raw["killed"], d.Raw["quarantine"])
		}
		t.Logf("%s: %+v", name, res)
		return res
	}

	var results []scenarioResult
	rate := envInt("SIQ_RANSOMSIM_RATE", 200)
	r1 := run("mass encryption", "-files", "400", "-rate", strconv.Itoa(rate))
	r1.Rate = rate
	results = append(results, r1)
	if !r1.Killed || r1.Rule != ransomguard.RuleMassEncryption {
		t.Errorf("mass encryption was not stopped: %+v", r1)
	}
	if r1.FilesChanged >= maxFiles {
		t.Errorf("%d files changed, threshold %d", r1.FilesChanged, maxFiles)
	}
	if r1.StopMS < 0 || r1.StopMS > float64(maxStopMS) {
		t.Errorf("stop_ms %v, threshold %d", r1.StopMS, maxStopMS)
	}
	// The binary was quarantined: build it again for the next scenarios.
	if _, err := os.Stat(sim); err != nil {
		if out, err := buildSim(); err != nil {
			t.Fatalf("rebuild simulator: %v\n%s", err, out)
		}
	}
	r2 := run("fast mass encryption", "-files", "400", "-rate", "0")
	results = append(results, r2)
	if !r2.Killed && r2.FilesChanged < r2.Corpus {
		t.Logf("fast run finished %d files before the stop (expected: user-mode reaction after telemetry)", r2.FilesChanged)
	}
	if _, err := os.Stat(sim); err != nil {
		_, _ = buildSim()
	}
	r3 := run("shadow copy deletion", "-files", "40", "-rate", "20", "-shadow", "first")
	results = append(results, r3)
	if r3.Rule != ransomguard.RuleShadowCopy || !r3.Killed {
		t.Errorf("shadow-copy pattern not stopped: %+v", r3)
	}

	// Benign bulk compression and copy: no detection.
	src := filepath.Join(work, "benign-src")
	os.MkdirAll(src, 0o700)
	for i := 0; i < 2000; i++ {
		body := []byte(strings.Repeat(fmt.Sprintf("benign file %d\n", i), 50))
		if i%5 == 0 {
			body = append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, body...)
			os.WriteFile(filepath.Join(src, fmt.Sprintf("p%04d.jpg", i)), body, 0o600)
			continue
		}
		os.WriteFile(filepath.Join(src, fmt.Sprintf("f%04d.txt", i)), body, 0o600)
	}
	time.Sleep(3 * time.Second)
	before := len(col.detections(""))
	var benign [][]string
	if runtime.GOOS == "windows" {
		benign = [][]string{
			{"powershell.exe", "-NoProfile", "-Command", fmt.Sprintf("Compress-Archive -Path '%s\\*' -DestinationPath '%s\\benign.zip' -Force", src, work)},
			{"robocopy.exe", src, filepath.Join(work, "benign-copy"), "/E", "/NFL", "/NDL", "/NJH", "/NJS"},
			{"powershell.exe", "-NoProfile", "-Command", fmt.Sprintf("Copy-Item -Recurse '%s' '%s\\benign-copy2'", src, work)},
		}
	} else {
		benign = [][]string{
			{"tar", "czf", filepath.Join(work, "benign.tar.gz"), "-C", src, "."},
			{"cp", "-r", src, filepath.Join(work, "benign-copy")},
			{"python3", "-c", fmt.Sprintf("import shutil; shutil.copytree(%q, %q)", src, filepath.Join(work, "benign-copy2"))},
		}
	}
	for _, b := range benign {
		out, err := exec.Command(b[0], b[1:]...).CombinedOutput()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			}
		}
		if err != nil && !(b[0] == "robocopy.exe" && code < 8) { // robocopy: 1 = files copied
			t.Logf("benign %s: %v %s", b[0], err, out)
		}
	}
	time.Sleep(5 * time.Second)
	if ds := col.detections(""); len(ds) > before {
		t.Errorf("benign bulk compression or copy triggered: %s %v", ds[before].Rule.ID, ds[before].Raw)
	} else {
		t.Logf("benign: zip/tar of 2,000 files and two bulk copies of 2,000 files: no detection")
	}
	b, _ := json.MarshalIndent(map[string]interface{}{"os": runtime.GOOS, "min_files": minFiles, "window": "10s",
		"thresholds": map[string]int{"max_files": maxFiles, "max_stop_ms": maxStopMS}, "scenarios": results, "benign_detections": len(col.detections("")) - before}, "", "  ")
	t.Logf("results: %s", b)
	if out := os.Getenv("SIQ_RANSOMSIM_OUT"); out != "" {
		_ = os.WriteFile(out, b, 0o644)
	}
}
