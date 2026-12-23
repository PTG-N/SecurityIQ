package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/guard"
	"github.com/securityiq/agent/internal/selfprotect"
)

// Lane agentctl commands (docs/agent/AGENT-CONTROL-GUARDRAILS.md):
//
//	watchdog             the second service: restarts the agent service
//	harden [--undo]      apply (or, before an upgrade or removal, undo) the
//	                     OS self-protection; run by installers and package hooks
//	authorize-uninstall  check an uninstall token or offline code; exit 0
//	                     allows the removal or stop, 4 refuses it

// exitRefused is authorize-uninstall's refusal exit code.
const exitRefused = 4

// guardFiles are the configuration files the guard watches (set by main).
var guardFiles []string

// serviceLogName is the Windows service log file under <state>\logs
// (the watchdog service logs to its own file).
var serviceLogName = "agent.log"

func watchdogCmd(cfg config.Config, agentUnit string) {
	sc := guardService()
	if sc == nil {
		fatal("watchdog: no service manager on this platform")
	}
	if agentUnit == "" {
		agentUnit = defaultAgentUnit()
	}
	run := func(ctx context.Context) error {
		logger := log.New(os.Stdout, "[securityiq-watchdog] ", log.LstdFlags|log.Lmsgprefix)
		logger.Printf("watching %s (state %s)", agentUnit, cfg.StateDir)
		guard.RunWatchdog(ctx, guard.WatchdogOptions{StateRoot: cfg.StateDir, AgentUnit: agentUnit, Service: sc, Logger: logger})
		return nil
	}
	serviceLogName = "watchdog.log"
	if handled, err := runIfService(cfg.StateDir, run); handled {
		if err != nil {
			fatal("%v", err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	_ = run(ctx)
}

func hardenCmd(undo bool) {
	o := selfprotect.Options{
		Services:    []string{selfprotect.AgentService, selfprotect.WatchdogService},
		InstallDir:  defaultInstallDir(),
		ConfigFiles: defaultConfigFiles(),
	}
	var rep selfprotect.Report
	var err error
	if undo {
		rep, err = selfprotect.Undo(o)
	} else {
		rep, err = selfprotect.Harden(o)
	}
	emit(rep)
	if err != nil {
		fatal("harden: %v", err)
	}
}

func authorizeUninstallCmd(cfg config.Config, tokenFile, tokenEnv, code, purpose string) {
	token := ""
	switch {
	case tokenFile != "":
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "authorize-uninstall: cannot read the token file: %v\n", err)
			os.Exit(exitRefused)
		}
		token = strings.TrimSpace(string(raw))
	case tokenEnv != "":
		token = strings.TrimSpace(os.Getenv(tokenEnv))
	}
	keys, deviceID, tenantID, enrolled, err := agent.UninstallVerifier(cfg.StateDir)
	if err != nil && enrolled {
		// Enrolled but the key ring cannot be read: fail closed.
		fmt.Fprintf(os.Stderr, "authorize-uninstall: refused: cannot read this device's command key: %v\n", err)
		os.Exit(exitRefused)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "authorize-uninstall: identity: %v\n", err)
	}
	res := guard.Authorize(guard.AuthorizeInput{StateRoot: cfg.StateDir, DeviceID: deviceID, TenantID: tenantID, Enrolled: enrolled,
		Keys: keys, Token: token, Code: code, Purpose: purpose, Now: time.Now()})
	out, _ := json.Marshal(map[string]interface{}{"allowed": res.Allowed, "via": res.Via, "reason": res.Reason, "token_id": res.TokenID, "device_id": deviceID})
	fmt.Println(string(out))
	if !res.Allowed {
		fmt.Fprintf(os.Stderr, "authorize-uninstall: REFUSED: %s\n", res.Reason)
		os.Exit(exitRefused)
	}
}
