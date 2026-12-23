//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/config"
)

// raceBuild is set by soak_race_linux_test.go: race-detector numbers are
// meaningless for a CPU budget.
var raceBuild bool

// TestSoakAllModules runs the real agent (serveContext: posture plus every
// module in laneModules, exactly as `securityiq-agent serve`) against devcp
// with a light workload, and checks the CLAUDE.md budget: average CPU under
// 2% of the machine, RSS under 150 MB. Opt-in, Linux only, never with -race:
//
//	SIQ_SOAK=1 [SIQ_SOAK_DURATION=10m] [SIQ_SOAK_OUT=/tmp/soak] \
//	  go test -run TestSoakAllModules -timeout 30m -v ./cmd/agent
//
// The agent runs in this test process. CPU is getrusage: RUSAGE_SELF (agent
// plus the small workload driver, so slightly pessimistic) plus the CPU of
// processes the agent itself started (RUSAGE_CHILDREN minus every child this
// test started and reaped: devcp CLI calls and workload processes). devcp
// serve is a separate process and is not counted. Memory is VmRSS of this
// process. Run it on a disposable VM: the real modules create canary folders
// and assess patches.
//
// Workload: a process started and one killed every 2 s, a file created or
// modified every 2 s in a FIM-watched temp dir (deleted every 20 s), one
// RUN_APPROVED_QUERY per minute (rotating ids), and one COLLECT_ARTEFACT
// triage half-way (SIQ_SOAK_ARTEFACT=0 to skip).
func TestSoakAllModules(t *testing.T) {
	if os.Getenv("SIQ_SOAK") != "1" {
		t.Skip("set SIQ_SOAK=1 to run the soak test")
	}
	if raceBuild {
		t.Skip("soak numbers are meaningless with -race; run without it")
	}
	duration := 10 * time.Minute
	if v := os.Getenv("SIQ_SOAK_DURATION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute {
			t.Fatalf("SIQ_SOAK_DURATION=%q: want a Go duration of at least 1m", v)
		}
		duration = d
	}
	if dl, ok := t.Deadline(); ok && time.Until(dl) < duration+4*time.Minute {
		t.Fatalf("test deadline too short for a %s soak; pass -timeout %s", duration, (duration + 10*time.Minute).Round(time.Minute))
	}
	out := os.Getenv("SIQ_SOAK_OUT")
	if out == "" {
		out = filepath.Join(os.TempDir(), "siq-soak-"+time.Now().UTC().Format("20060102T150405Z"))
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Logf("soak output in %s", out)

	s := &soak{t: t, out: out, work: t.TempDir()}
	s.devcp = filepath.Join(s.work, "devcp")
	s.cpDir = filepath.Join(s.work, "devcp-state")
	s.fimDir = filepath.Join(s.work, "fim")
	if err := os.MkdirAll(s.fimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	s.buildDevcp()
	agentAddr, adminAddr := freePort(t), freePort(t)
	token := "soak-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	s.startDevcp(agentAddr, adminAddr, token)
	defer s.stopDevcp()

	// The agent's log goes to a file; module loggers derive from log.Default.
	logf, err := os.Create(filepath.Join(out, "agent.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logf.Close()
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(logf)
	log.SetFlags(log.LstdFlags | log.LUTC)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()

	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerURL = "https://" + agentAddr
	cfg.StateDir = filepath.Join(s.work, "agent-state")
	cfg.EnrolmentSecret = token
	cfg.RuleBundlePath, _ = filepath.Abs(filepath.Join("..", "..", "rules", "baseline.json"))
	ctx, cancel := context.WithCancel(context.Background())
	agentDone := make(chan error, 1)
	start := time.Now()
	base := takeUsage()
	go func() { agentDone <- serveContext(ctx, cfg, filepath.Join(s.cpDir, "ca.pem"), false) }()
	stopAgent := func() {
		cancel()
		select {
		case err := <-agentDone:
			if err != nil && ctx.Err() == nil {
				t.Errorf("agent: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("agent did not stop within 30 s")
		}
	}
	defer func() {
		if ctx.Err() == nil {
			stopAgent()
		}
	}()

	s.applyPolicy()

	// Workload and sampling.
	wctx, wcancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); s.processLoad(wctx) }()
	go func() { defer wg.Done(); s.netLoad(wctx, agentAddr) }()
	go func() { defer wg.Done(); s.fileLoad(wctx) }()
	go func() { defer wg.Done(); s.collectLoad(wctx, duration) }()

	samples := s.sample(start, base, duration)
	wcancel()
	wg.Wait()
	stopAgent()

	events := countLines(filepath.Join(s.cpDir, "events.jsonl"))
	sum := summarise(samples, duration)
	sum.Events = events
	s.mu.Lock()
	sum.Queries, sum.QueriesOK, sum.Artefacts, sum.ArtefactsOK = s.queries, s.queriesOK, s.artefacts, s.artefactsOK
	sum.ProcStarted, sum.FileOps = s.procs, s.fileOps
	sum.DNSLookups, sum.HTTPSConns = s.dnsLookups, s.httpsConns
	s.mu.Unlock()
	s.writeResults(samples, sum)
	t.Logf("\n%s", sum.text())

	if sum.CPUAvgMachine > 2.0 {
		t.Errorf("average CPU %.2f%% of the machine is over the 2%% budget", sum.CPUAvgMachine)
	}
	if sum.RSSMaxMB > 150 {
		t.Errorf("peak RSS %.1f MB is over the 150 MB budget", sum.RSSMaxMB)
	}
	if events == 0 {
		t.Error("devcp received no events: the soak did not exercise the agent")
	}
	if sum.QueriesOK == 0 {
		t.Error("no RUN_APPROVED_QUERY succeeded: the soak did not exercise collect")
	}
}

type soak struct {
	t                    *testing.T
	out, work            string
	devcp, cpDir, fimDir string
	serve                *exec.Cmd

	mu          sync.Mutex
	waited      syscall.Rusage // summed rusage of every child this test reaped
	procs       int
	fileOps     int
	dnsLookups  int
	httpsConns  int
	queries     int
	queriesOK   int
	artefacts   int
	artefactsOK int
	cliLog      bytes.Buffer
}

func (s *soak) buildDevcp() {
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	cmd := exec.Command(goBin, "build", "-o", s.devcp, "../devcp")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		s.t.Fatalf("build devcp: %v\n%s", err, out)
	}
	s.reaped(cmd)
}

func (s *soak) startDevcp(agentAddr, adminAddr, token string) {
	logf, err := os.Create(filepath.Join(s.out, "devcp.log"))
	if err != nil {
		s.t.Fatal(err)
	}
	s.serve = exec.Command(s.devcp, "serve", "-dir", s.cpDir, "-addr", agentAddr, "-admin-addr", adminAddr, "-token", token)
	s.serve.Stdout, s.serve.Stderr = logf, logf
	s.serve.Env = append(os.Environ(), "SECURITYIQ_ENV=test")
	if err := s.serve.Start(); err != nil {
		s.t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(s.cpDir, "admin.addr")); err == nil {
			if _, err := os.Stat(filepath.Join(s.cpDir, "ca.pem")); err == nil {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	s.t.Fatal("devcp did not start within 30 s; see devcp.log")
}

func (s *soak) stopDevcp() {
	if s.serve == nil || s.serve.Process == nil {
		return
	}
	_ = s.serve.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _ = s.serve.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = s.serve.Process.Kill()
		<-done
	}
}

// reaped adds a finished child's rusage to the total this test subtracts.
func (s *soak) reaped(cmd *exec.Cmd) {
	if cmd.ProcessState == nil {
		return
	}
	ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok {
		return
	}
	s.mu.Lock()
	s.waited.Utime = addTimeval(s.waited.Utime, ru.Utime)
	s.waited.Stime = addTimeval(s.waited.Stime, ru.Stime)
	s.mu.Unlock()
}

// cli runs one devcp CLI command and returns its output.
func (s *soak) cli(args ...string) (string, error) {
	cmd := exec.Command(s.devcp, append(args, "-dir", s.cpDir)...)
	out, err := cmd.CombinedOutput()
	s.reaped(cmd)
	s.mu.Lock()
	fmt.Fprintf(&s.cliLog, "%s $ devcp %s\n%s\n", time.Now().UTC().Format(time.RFC3339), strings.Join(args, " "), out)
	s.mu.Unlock()
	return string(out), err
}

func (s *soak) applyPolicy() {
	pol := map[string]interface{}{
		"posture": map[string]interface{}{"interval_minutes": 60},
		"telemetry": map[string]interface{}{
			"event_types": []string{"process_start", "process_exit", "network_connect", "network_listen",
				"dns_query", "file_create", "file_modify", "file_delete", "file_rename", "fim_change", "logon", "logoff"},
			"fim": map[string]interface{}{"paths": []string{s.fimDir}, "interval_seconds": 60},
		},
		"respond":   map[string]interface{}{"allow_hosts": []string{"127.0.0.1"}},
		"prevent":   map[string]interface{}{"on_access": map[string]interface{}{"enabled": true}},
		"inventory": map[string]interface{}{"interval": "15m", "jitter": "1m"},
		"patch":     map[string]interface{}{"dry_run": true},
		"software":  map[string]interface{}{"interval_minutes": 60},
		"collect":   map[string]interface{}{},
	}
	raw, _ := json.MarshalIndent(pol, "", "  ")
	path := filepath.Join(s.out, "policy.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		s.t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		out, err := s.cli("policy", "first", path, "-wait", "60")
		if err == nil && strings.Contains(out, "applied") {
			s.t.Logf("policy: %s", strings.TrimSpace(lastLine(out)))
			return
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("policy was not applied within 2 minutes: %v\n%s", err, out)
		}
		time.Sleep(3 * time.Second)
	}
}

// processLoad starts a short-lived process and a sleeper every 2 s, and
// kills the previous sleeper, so telemetry sees starts, exits and kills.
func (s *soak) processLoad(ctx context.Context) {
	var prev *exec.Cmd
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			if prev != nil {
				_ = prev.Process.Kill()
				_ = prev.Wait()
				s.reaped(prev)
			}
			return
		case <-tick.C:
		}
		short := exec.Command("/bin/true")
		if err := short.Run(); err == nil {
			s.reaped(short)
		}
		sleeper := exec.Command("/bin/sleep", "30")
		if err := sleeper.Start(); err != nil {
			continue
		}
		if prev != nil {
			_ = prev.Process.Kill()
			_ = prev.Wait()
			s.reaped(prev)
		}
		prev = sleeper
		s.mu.Lock()
		s.procs += 2
		s.mu.Unlock()
	}
}

// fileLoad creates or appends to one of 20 files every 2 s and deletes one
// every 20 s, inside the FIM-watched directory.
func (s *soak) fileLoad(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		p := filepath.Join(s.fimDir, fmt.Sprintf("file-%02d.txt", i%20))
		f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%s line %d\n", time.Now().UTC().Format(time.RFC3339Nano), i)
			f.Close()
		}
		if i%10 == 9 {
			_ = os.Remove(filepath.Join(s.fimDir, fmt.Sprintf("file-%02d.txt", (i+7)%20)))
		}
		s.mu.Lock()
		s.fileOps++
		s.mu.Unlock()
	}
}

// netLoad makes a few DNS lookups and one TLS (HTTPS port) connection every
// 10 s, so telemetry sees dns_query and network_connect. The TLS connection
// goes to devcp's agent listener: the sandbox may have no outbound network.
// The handshake is expected to fail certificate checks or client-auth; only
// the connection matters.
func (s *soak) netLoad(ctx context.Context, tlsAddr string) {
	names := []string{"localhost", "example.com", "github.com", "microsoft.com"}
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, _ = net.DefaultResolver.LookupHost(lctx, names[i%len(names)])
		cancel()
		d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: &tls.Config{ServerName: "soak.invalid", MinVersion: tls.VersionTLS12}}
		if c, err := d.DialContext(ctx, "tcp", tlsAddr); err == nil {
			_ = c.Close()
		}
		s.mu.Lock()
		s.dnsLookups++
		s.httpsConns++
		s.mu.Unlock()
	}
}

// collectLoad runs one approved query a minute and one triage collection
// half-way through.
func (s *soak) collectLoad(ctx context.Context, duration time.Duration) {
	ids := []string{"processes", "listening_ports", "users", "services", "installed_software", "network_connections", "logged_in_users", "local_admins"}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	half := time.After(duration / 2)
	artefact := os.Getenv("SIQ_SOAK_ARTEFACT") != "0"
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-half:
			if !artefact {
				continue
			}
			out, _ := s.cli("send", "first", "COLLECT_ARTEFACT", "artefactId=triage", "-wait", "240")
			s.mu.Lock()
			s.artefacts++
			if strings.Contains(out, "SUCCEEDED") {
				s.artefactsOK++
			}
			s.mu.Unlock()
			continue
		case <-tick.C:
		}
		out, _ := s.cli("send", "first", "RUN_APPROVED_QUERY", "queryId="+ids[i%len(ids)], "-wait", "60")
		s.mu.Lock()
		s.queries++
		if strings.Contains(out, "SUCCEEDED") {
			s.queriesOK++
		}
		s.mu.Unlock()
	}
}

// ---- sampling -----------------------------------------------------------

type rusageSample struct {
	at       time.Time
	self     time.Duration // RUSAGE_SELF user+system
	children time.Duration // RUSAGE_CHILDREN user+system
}

func takeUsage() rusageSample {
	var self, ch syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &self)
	_ = syscall.Getrusage(syscall.RUSAGE_CHILDREN, &ch)
	return rusageSample{at: time.Now(), self: rusageCPU(self), children: rusageCPU(ch)}
}

func rusageCPU(r syscall.Rusage) time.Duration {
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}

func addTimeval(a, b syscall.Timeval) syscall.Timeval {
	return syscall.NsecToTimeval(a.Nano() + b.Nano())
}

type sample struct {
	Elapsed       time.Duration
	SelfCPU       float64 // % of one core over the interval
	AgentChildCPU float64 // % of one core over the interval
	MachineCPU    float64 // (self + agent children) as % of all cores
	RSSMB         float64
	HeapMB        float64
	Goroutines    int
}

func (s *soak) sample(start time.Time, base rusageSample, duration time.Duration) []sample {
	var out []sample
	prev := base
	prevWaited := time.Duration(0)
	ncpu := float64(runtime.NumCPU())
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	end := start.Add(duration)
	for now := range tick.C {
		u := takeUsage()
		s.mu.Lock()
		waited := time.Duration(s.waited.Utime.Nano() + s.waited.Stime.Nano())
		s.mu.Unlock()
		wall := u.at.Sub(prev.at).Seconds()
		self := (u.self - prev.self).Seconds()
		agentChildren := ((u.children - prev.children) - (waited - prevWaited)).Seconds()
		if agentChildren < 0 {
			agentChildren = 0 // a child reaped between the two reads
		}
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		out = append(out, sample{
			Elapsed:       u.at.Sub(start).Round(time.Second),
			SelfCPU:       100 * self / wall,
			AgentChildCPU: 100 * agentChildren / wall,
			MachineCPU:    100 * (self + agentChildren) / wall / ncpu,
			RSSMB:         float64(vmRSS()) / (1 << 20),
			HeapMB:        float64(ms.HeapInuse) / (1 << 20),
			Goroutines:    runtime.NumGoroutine(),
		})
		prev, prevWaited = u, waited
		if !now.Before(end) {
			return out
		}
	}
	return out
}

// vmRSS reads VmRSS from /proc/self/status, in bytes.
func vmRSS() int64 {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) >= 2 && fields[0] == "VmRSS:" {
			kb, _ := strconv.ParseInt(fields[1], 10, 64)
			return kb << 10
		}
	}
	return 0
}

type summary struct {
	Duration                       time.Duration
	Samples                        int
	CPUs                           int
	CPUAvgMachine, CPUMaxMachine   float64
	CPUAvgMachineAfterFirstMinute  float64
	SelfAvgCore, AgentChildAvgCore float64
	RSSAvgMB, RSSMaxMB, HeapMaxMB  float64
	GoroutinesMax                  int
	Events                         int
	Queries, QueriesOK             int
	Artefacts, ArtefactsOK         int
	ProcStarted, FileOps           int
	DNSLookups, HTTPSConns         int
	GoVersion, Kernel              string
}

func summarise(ss []sample, d time.Duration) summary {
	sum := summary{Duration: d, Samples: len(ss), CPUs: runtime.NumCPU(), GoVersion: runtime.Version()}
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		sum.Kernel = strings.TrimSpace(string(raw))
	}
	var after, nAfter float64
	for _, s := range ss {
		sum.CPUAvgMachine += s.MachineCPU
		sum.SelfAvgCore += s.SelfCPU
		sum.AgentChildAvgCore += s.AgentChildCPU
		sum.RSSAvgMB += s.RSSMB
		if s.MachineCPU > sum.CPUMaxMachine {
			sum.CPUMaxMachine = s.MachineCPU
		}
		if s.RSSMB > sum.RSSMaxMB {
			sum.RSSMaxMB = s.RSSMB
		}
		if s.HeapMB > sum.HeapMaxMB {
			sum.HeapMaxMB = s.HeapMB
		}
		if s.Goroutines > sum.GoroutinesMax {
			sum.GoroutinesMax = s.Goroutines
		}
		if s.Elapsed > time.Minute {
			after += s.MachineCPU
			nAfter++
		}
	}
	if n := float64(len(ss)); n > 0 {
		sum.CPUAvgMachine /= n
		sum.SelfAvgCore /= n
		sum.AgentChildAvgCore /= n
		sum.RSSAvgMB /= n
	}
	if nAfter > 0 {
		sum.CPUAvgMachineAfterFirstMinute = after / nAfter
	}
	return sum
}

func (m summary) text() string {
	verdict := func(ok bool) string {
		if ok {
			return "PASS"
		}
		return "FAIL"
	}
	return fmt.Sprintf(`duration          %s (%d samples every 5 s), %d CPUs, %s, kernel %s
cpu avg           %.2f%% of machine (budget 2%%)  %s
cpu avg after 1m  %.2f%% of machine
cpu max sample    %.2f%% of machine
  agent process   %.2f%% of one core (avg)
  agent children  %.2f%% of one core (avg; apt, dpkg, systemctl, ... started by modules)
rss avg / max     %.1f / %.1f MB (budget 150 MB)  %s
go heap max       %.1f MB, goroutines max %d
workload          %d processes started, %d file operations, %d DNS lookups, %d TLS connections, %d/%d queries succeeded, %d/%d artefact collections succeeded
events at devcp   %d
`, m.Duration, m.Samples, m.CPUs, m.GoVersion, m.Kernel,
		m.CPUAvgMachine, verdict(m.CPUAvgMachine <= 2), m.CPUAvgMachineAfterFirstMinute, m.CPUMaxMachine,
		m.SelfAvgCore, m.AgentChildAvgCore,
		m.RSSAvgMB, m.RSSMaxMB, verdict(m.RSSMaxMB <= 150), m.HeapMaxMB, m.GoroutinesMax,
		m.ProcStarted, m.FileOps, m.DNSLookups, m.HTTPSConns, m.QueriesOK, m.Queries, m.ArtefactsOK, m.Artefacts, m.Events)
}

func (s *soak) writeResults(ss []sample, sum summary) {
	var b strings.Builder
	b.WriteString("elapsed_s,machine_cpu_pct,agent_process_cpu_pct_core,agent_children_cpu_pct_core,rss_mb,heap_mb,goroutines\n")
	for _, x := range ss {
		fmt.Fprintf(&b, "%d,%.3f,%.3f,%.3f,%.1f,%.1f,%d\n", int(x.Elapsed.Seconds()), x.MachineCPU, x.SelfCPU, x.AgentChildCPU, x.RSSMB, x.HeapMB, x.Goroutines)
	}
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(s.out, name), data, 0o600); err != nil {
			s.t.Error(err)
		}
	}
	write("soak.csv", []byte(b.String()))
	write("summary.txt", []byte(sum.text()))
	raw, _ := json.MarshalIndent(sum, "", "  ")
	write("summary.json", raw)
	s.mu.Lock()
	write("devcp-cli.log", s.cliLog.Bytes())
	s.mu.Unlock()
	if raw, err := os.ReadFile(filepath.Join(s.cpDir, "results.jsonl")); err == nil {
		write("results.jsonl", raw)
	}
}

func countLines(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return bytes.Count(raw, []byte("\n"))
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}
