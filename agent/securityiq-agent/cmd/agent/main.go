// Command securityiq-agent is the SecurityIQ endpoint posture agent.
//
// It performs three jobs, deliberately separated by risk:
//
//	discover  — read what security controls exist and what state they are in
//	validate  — evaluate signed, versioned rules against those facts
//	remediate — NOT IMPLEMENTED HERE BY DESIGN. Remediation is delegated to the
//	            MDM (Intune/Jamf) through the server, because an agent that
//	            mutates OS security config on every corporate laptop is a
//	            fleet-wide remote-code-execution capability.
//
// Everything this binary does on the device is read-only.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/guard"
	"github.com/securityiq/agent/internal/identity"
	"github.com/securityiq/agent/internal/modules/assist/helper"
	"github.com/securityiq/agent/internal/rules"
	"github.com/securityiq/agent/internal/supervisor"
	"github.com/securityiq/agent/internal/transport"
)

const usage = `securityiq-agent — endpoint posture discovery and rule validation

Usage:
  securityiq-agent <command> [flags]

Commands:
  serve       Run the v2 agent: modules, signed commands, telemetry over mTLS
  run         Run the legacy posture loops (add --once for a single sweep)
  collect     Collect posture facts and print them; no rules, no network
  validate    Collect facts, evaluate the rule bundle, print a report
  enrol       Register this device with the SecurityIQ server (v1 posture)
  join        Enrol with the control plane (v2) using SECURITYIQ_ENROLMENT_SECRET, then exit
  apply-update  Install the staged, signed agent binary; roll back if unhealthy
  status      Show this device's identity confidence and compliance from the server
  tables      List the fact tables this platform can collect
  version     Print version information
  watchdog    Run the watchdog: restart the agent service when it stops without
              an uninstall or stop token (--agent-unit to name the service)
  harden      Apply the OS self-protection (service DACL, recovery, folder ACLs;
              immutable systemd units); --undo before an upgrade or removal
  authorize-uninstall  Check an uninstall token (--token-file, --token-env) or
              offline code (--offline-code) for --purpose uninstall|stop;
              exit 0 allows, 4 refuses
  planned-restart  Internal: package upgrades and the updater record that the
              coming stop is a planned restart
  assist-helper  Internal: started by the agent service in the logged-in
              user's session for view-only remote assistance (consent
              prompt, sharing bar, screen capture); speaks only on stdin/stdout

Flags:
  --config <path>    JSON config file
  --server <url>     SecurityIQ server URL; https:// only (no default)
  --rules <path>     Rule bundle path (default rules/baseline.json)
  --state <path>     State directory for identity and spool
  --once             run: perform one sweep and exit
  --json             collect/validate: emit raw JSON
  --ca <path>        PEM file pinning the control-plane CA. Required for every
                     command that talks to the server; the system roots are
                     never used
  --insecure         Skip TLS verification. Refused unless the binary was built
                     with -tags devtls (never a release build)
  --health-timeout <d> apply-update: wait this long for the new version (default 5m)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	command := os.Args[1]
	if command == "assist-helper" {
		// No flags, no config: everything the helper shows comes from the
		// service over the pipe (REMOTE-ASSISTANCE.md 8.1).
		os.Exit(helper.Run(os.Stdin, os.Stdout))
	}

	fs := flag.NewFlagSet(command, flag.ExitOnError)
	configPath := fs.String("config", "", "config file path")
	server := fs.String("server", "", "server URL")
	rulePath := fs.String("rules", "", "rule bundle path")
	statePath := fs.String("state", "", "state directory")
	once := fs.Bool("once", false, "single sweep then exit")
	asJSON := fs.Bool("json", false, "emit raw JSON")
	insecure := fs.Bool("insecure", false, "skip TLS verification (dev only)")
	caFile := fs.String("ca", "", "PEM file pinning the control-plane CA (required to talk to the server)")
	healthTimeout := fs.Duration("health-timeout", 5*time.Minute, "apply-update: wait for the new version to report healthy")
	agentUnit := fs.String("agent-unit", "", "watchdog: the agent's systemd unit or Windows service")
	undo := fs.Bool("undo", false, "harden: undo (before an upgrade or removal)")
	tokenFile := fs.String("token-file", "", "authorize-uninstall: file holding the uninstall token")
	tokenEnv := fs.String("token-env", "", "authorize-uninstall: environment variable holding the uninstall token")
	offlineCode := fs.String("offline-code", "", "authorize-uninstall: offline break-glass code")
	purpose := fs.String("purpose", "uninstall", "authorize-uninstall: uninstall or stop")
	_ = fs.Parse(os.Args[2:])

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal("config: %v", err)
	}
	if *server != "" {
		cfg.ServerURL = *server
	}
	if *rulePath != "" {
		cfg.RuleBundlePath = *rulePath
	}
	if *statePath != "" {
		cfg.StateDir = *statePath
	}
	if *insecure {
		cfg.InsecureTLS = true
	}
	if *caFile != "" {
		cfg.CAFile = *caFile
	}

	switch command {
	case "version":
		fmt.Printf("securityiq-agent %s (fact schema %s, platform %s)\n",
			collect.AgentVersion, collect.SchemaVersion, collect.Platform())

	case "tables":
		for _, name := range collect.TableNames() {
			fmt.Println(name)
		}

	case "collect":
		id := mustIdentity(cfg.StateDir)
		snap := collect.Sweep(id.DeviceID)
		if *asJSON {
			emit(snap)
			return
		}
		printSnapshot(snap)

	case "validate":
		id := mustIdentity(cfg.StateDir)
		bundle, err := rules.LoadBundle(cfg.RuleBundlePath)
		if err != nil {
			fatal("rules: %v", err)
		}
		snap := collect.Sweep(id.DeviceID)
		results := rules.NewEngine(bundle).Evaluate(snap)
		if *asJSON {
			emit(map[string]interface{}{
				"snapshot": snap, "results": results, "summary": rules.Summarise(results),
			})
			return
		}
		printResults(bundle, results)

	case "status":
		sup, err := supervisor.New(cfg)
		if err != nil {
			fatal("%v", err)
		}
		status, err := sup.Status()
		if err != nil {
			fmt.Printf("device   %s\n", sup.DeviceID())
			fmt.Printf("enrolled %v\n", sup.Enrolled())
			fmt.Printf("queued   %d report(s)\n\n", sup.SpoolDepth())
			fatal("could not reach the server: %v", err)
		}
		if *asJSON {
			emit(status)
			return
		}
		printStatus(status, sup.SpoolDepth())

	case "enrol", "enroll":
		sup, err := supervisor.New(cfg)
		if err != nil {
			fatal("%v", err)
		}
		if err := sup.Enrol(); err != nil {
			fatal("enrolment: %v", err)
		}

	case "serve":
		guardFiles = existingFiles(*configPath, "/etc/securityiq/agent.env")
		serve(cfg, cfg.CAFile)

	case "watchdog":
		watchdogCmd(cfg, *agentUnit)

	case "harden":
		hardenCmd(*undo)

	case "planned-restart":
		// Package upgrades and the updater: the next stop is a planned
		// restart (reported as such; the watchdog still starts the agent).
		now := time.Now().UTC()
		if err := guard.WritePlannedStop(cfg.StateDir, guard.PlannedStop{Purpose: "restart", Until: now.Add(10 * time.Minute), At: now}); err != nil {
			fatal("planned-restart: %v", err)
		}

	case "authorize-uninstall":
		authorizeUninstallCmd(cfg, *tokenFile, *tokenEnv, *offlineCode, *purpose)

	case "join":
		os.Exit(join(cfg, cfg.CAFile))

	case "apply-update":
		os.Exit(applyUpdate(cfg, *healthTimeout))

	case "run":
		sup, err := supervisor.New(cfg)
		if err != nil {
			fatal("%v", err)
		}
		if *once {
			if err := sup.Enrol(); err != nil {
				fmt.Fprintf(os.Stderr, "enrolment deferred: %v\n", err)
			}
			report, err := sup.Sweep()
			if err != nil {
				fmt.Fprintf(os.Stderr, "sweep: %v\n", err)
			}
			if report != nil {
				fmt.Printf("\nsweep complete — %d pass · %d fail · %d error · %d n/a (%d actionable failures)\n",
					report.Summary.Pass, report.Summary.Fail, report.Summary.Error,
					report.Summary.NotApplicable, report.Summary.FailingActive)
			}
			return
		}
		stop := make(chan struct{})
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
		go func() { <-sigs; close(stop) }()
		sup.Run(stop)

	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func mustIdentity(stateDir string) *identity.Identity {
	id, err := identity.Load(stateDir)
	if err != nil {
		fatal("identity: %v (try --state ./agent-state)", err)
	}
	return id
}

func printStatus(s *transport.DeviceStatus, queued int) {
	fmt.Printf("device     %s (%s, %s)\n", s.DeviceID, s.Hostname, s.Platform)
	fmt.Printf("queued     %d report(s) awaiting delivery\n\n", queued)

	fmt.Printf("IDENTITY CONFIDENCE   %.2f  %s\n", s.Confidence.Score, s.Confidence.Band)
	fmt.Printf("  %s\n\n", s.Confidence.Meaning)

	fmt.Printf("  %-28s %6s %8s %10s\n", "COMPONENT", "SCORE", "WEIGHT", "WEIGHTED")
	for _, c := range s.Confidence.Contributions {
		fmt.Printf("  %-28s %6.0f %8.2f %10.2f\n", c.Label, c.Score, c.Weight, c.Weighted)
	}
	fmt.Printf("  %-28s %26.2f\n", "base score", s.Confidence.BaseScore)
	for _, a := range s.Confidence.Adjustments {
		fmt.Printf("  %+.1f  %s\n", a.Delta, a.Reason)
	}
	fmt.Printf("  %-28s %26.2f\n\n", "FINAL", s.Confidence.Score)

	fmt.Printf("AUTOMATION\n")
	fmt.Printf("  may automate      %v\n", s.Automation.MayAutomate)
	fmt.Printf("  may auto-contain  %v\n", s.Automation.MayAutoContain)
	fmt.Printf("  %s\n\n", s.Automation.Reason)

	c := s.Compliance
	fmt.Printf("CONTROL COMPLIANCE\n")
	fmt.Printf("  %d pass · %d fail · %d error · %d not-applicable  (%d actionable failure(s))\n\n",
		c.Pass, c.Fail, c.Error, c.NotApplicable, c.FailingActive)

	if len(s.Failing) > 0 {
		fmt.Printf("  FAILING CONTROLS\n")
		for _, f := range s.Failing {
			fmt.Printf("    %-16s %-9s %s\n", f.RuleID, f.Severity, f.Name)
			fmt.Printf("    %-16s %-9s %s\n", "", "", f.Reason)
		}
	}
}

func printSnapshot(snap *collect.Snapshot) {
	fmt.Printf("device   %s (%s)\n", snap.DeviceID, snap.Hostname)
	fmt.Printf("platform %s   collected %s\n\n", snap.Platform, snap.CollectedAt.Format("2006-01-02 15:04:05 MST"))
	for _, name := range collect.TableNames() {
		tbl := snap.Table(name)
		if tbl == nil {
			continue
		}
		status := fmt.Sprintf("%d row(s)", len(tbl.Rows))
		switch {
		case !tbl.Supported:
			status = "not supported on this platform"
		case tbl.Err != "":
			status = "ERROR: " + tbl.Err
		}
		fmt.Printf("  %-20s %s  (%dms)\n", name, status, tbl.DurationMs)
		for _, row := range tbl.Rows {
			fmt.Printf("      %s\n", compact(row))
		}
	}
}

func printResults(bundle *rules.Bundle, results []rules.Result) {
	fmt.Printf("rule bundle %s v%s — %d rules evaluated\n\n", bundle.BundleID, bundle.Version, len(results))
	for _, r := range results {
		marker := map[rules.State]string{
			rules.StatePass: "PASS", rules.StateFail: "FAIL",
			rules.StateError: "ERR ", rules.StateNotApplicable: "N/A ",
		}[r.State]
		shadow := ""
		if !r.Actionable {
			shadow = "  [shadow — measured, not actioned]"
		}
		fmt.Printf("  %s  %-16s %-46s %s%s\n", marker, r.RuleID, r.Name, r.Severity, shadow)
		if r.State == rules.StateFail || r.State == rules.StateError {
			fmt.Printf("        reason: %s\n", r.Reason)
		}
	}
	s := rules.Summarise(results)
	fmt.Printf("\n  %d pass · %d fail · %d error · %d not-applicable\n", s.Pass, s.Fail, s.Error, s.NotApplicable)
	fmt.Printf("  %d actionable failure(s)\n", s.FailingActive)
}

func compact(row map[string]interface{}) string {
	raw, _ := json.Marshal(row)
	return string(raw)
}

func emit(v interface{}) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "securityiq-agent: "+format+"\n", args...)
	os.Exit(1)
}

// existingFiles returns the paths that exist (the guard watches them).
func existingFiles(paths ...string) []string {
	var out []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out
}
