package guard

import (
	"context"
	"log"
	"time"
)

// WatchdogOptions configure RunWatchdog.
type WatchdogOptions struct {
	StateRoot string
	AgentUnit string
	Service   ServiceControl
	Interval  time.Duration // default 10 s
	Logger    *log.Logger
	Now       func() time.Time
}

// RunWatchdog is the `securityiq-agent watchdog` loop
// (AGENT-CONTROL-GUARDRAILS.md A.1, A.2): every Interval it checks the
// agent service and starts it again when it is not running, unless a valid
// planned-stop record says the stop was authorised or the system is
// shutting down. Each restart is a service_stopped tamper record for the
// agent to emit. At most 5 restarts in 10 minutes, then one per 10 minutes.
// It has no network access, no commands and no modules.
func RunWatchdog(ctx context.Context, o WatchdogOptions) {
	if o.Interval <= 0 {
		o.Interval = 10 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = log.Default()
	}
	var restarts []time.Time
	t := time.NewTicker(o.Interval)
	defer t.Stop()
	for {
		WatchdogTick(o, &restarts)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// WatchdogTick is one check (exported for tests).
func WatchdogTick(o WatchdogOptions, restarts *[]time.Time) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = log.Default()
	}
	now := o.Now()
	if o.Service.SystemStopping() {
		return
	}
	active, err := o.Service.Active(o.AgentUnit)
	if err != nil {
		o.Logger.Printf("watchdog: cannot query %s: %v", o.AgentUnit, err)
		return
	}
	if active {
		return
	}
	ps := ReadPlannedStop(o.StateRoot)
	if ps.Valid(now) && ps.Purpose != "restart" {
		return // authorised stop or uninstall
	}
	kept := (*restarts)[:0]
	for _, r := range *restarts {
		if now.Sub(r) <= 10*time.Minute {
			kept = append(kept, r)
		}
	}
	*restarts = kept
	if len(kept) >= 5 && now.Sub(kept[len(kept)-1]) < 10*time.Minute {
		return
	}
	*restarts = append(*restarts, now)
	startErr := o.Service.Start(o.AgentUnit)
	if ps.Valid(now) && ps.Purpose == "restart" {
		o.Logger.Printf("watchdog: planned restart of %s (err=%v)", o.AgentUnit, startErr)
		return
	}
	detail := map[string]interface{}{"unit": o.AgentUnit, "restarted": startErr == nil,
		"detail": "the agent service was not running and no stop or uninstall token authorised it; the watchdog started it again"}
	if startErr != nil {
		detail["error"] = startErr.Error()
	}
	o.Logger.Printf("watchdog: %s was not running; started it again (err=%v)", o.AgentUnit, startErr)
	_ = QueueRecord(o.StateRoot, Record{Event: "agent_tamper", Kind: "service_stopped", Severity: "high", Source: "watchdog", At: now.UTC(), Detail: detail})
}
