//go:build darwin

package config

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

func platformBackends() map[string]Backend {
	return map[string]Backend{
		"mac.firewall.enabled":   macFirewall{},
		"mac.gatekeeper.enabled": macGatekeeper{},
		"mac.auto_updates":       macAutoUpdates{},
	}
}

type onState struct {
	On bool `json:"on"`
}

func onTarget(cur json.RawMessage) bool {
	var s onState
	return json.Unmarshal(cur, &s) == nil && s.On
}

// ── application firewall (inbound only: the control plane is unaffected) ─

type macFirewall struct{}

func (macFirewall) Applicable(context.Context) error {
	if _, err := programPath("socketfilterfw"); err != nil {
		return fmt.Errorf("%w: %v", ErrNotApplicable, err)
	}
	return nil
}

func (macFirewall) Read(ctx context.Context) (json.RawMessage, error) {
	out, err := runFixed(ctx, "socketfilterfw", "--getglobalstate")
	if err != nil && out == "" {
		return nil, err
	}
	l := strings.ToLower(out)
	return mustJSON(onState{On: strings.Contains(l, "enabled") && !strings.Contains(l, "disabled")}), nil
}

func (macFirewall) InTarget(cur json.RawMessage, _ Params) bool { return onTarget(cur) }
func (macFirewall) Safe(context.Context, Params) error          { return nil }
func (macFirewall) Apply(ctx context.Context, _ Params) error {
	_, err := runFixed(ctx, "socketfilterfw", "--setglobalstate", "on")
	return err
}
func (macFirewall) Restore(ctx context.Context, prev json.RawMessage) error {
	var s onState
	if err := json.Unmarshal(prev, &s); err != nil {
		return err
	}
	if !s.On {
		_, err := runFixed(ctx, "socketfilterfw", "--setglobalstate", "off")
		return err
	}
	return nil
}

// ── Gatekeeper ────────────────────────────────────────────────────────────

type macGatekeeper struct{}

func (macGatekeeper) Applicable(context.Context) error {
	if _, err := programPath("spctl"); err != nil {
		return fmt.Errorf("%w: %v", ErrNotApplicable, err)
	}
	return nil
}

func (macGatekeeper) Read(ctx context.Context) (json.RawMessage, error) {
	out, _ := runFixed(ctx, "spctl", "--status") // exits non-zero when disabled
	if out == "" {
		return nil, fmt.Errorf("spctl --status printed nothing")
	}
	return mustJSON(onState{On: strings.Contains(strings.ToLower(out), "assessments enabled")}), nil
}

func (macGatekeeper) InTarget(cur json.RawMessage, _ Params) bool { return onTarget(cur) }
func (macGatekeeper) Safe(context.Context, Params) error          { return nil }

// set uses --global-enable/disable (macOS 15) and falls back to the older
// --master-enable/disable spelling.
func (macGatekeeper) set(ctx context.Context, on bool) error {
	newer, older := "--global-disable", "--master-disable"
	if on {
		newer, older = "--global-enable", "--master-enable"
	}
	if _, err := runFixed(ctx, "spctl", newer); err == nil {
		return nil
	}
	_, err := runFixed(ctx, "spctl", older)
	return err
}

func (g macGatekeeper) Apply(ctx context.Context, _ Params) error { return g.set(ctx, true) }
func (g macGatekeeper) Restore(ctx context.Context, prev json.RawMessage) error {
	var s onState
	if err := json.Unmarshal(prev, &s); err != nil {
		return err
	}
	if !s.On {
		return g.set(ctx, false)
	}
	return nil
}

// ── automatic updates ─────────────────────────────────────────────────────

type macAutoUpdates struct{}

const softwareUpdatePrefs = "/Library/Preferences/com.apple.SoftwareUpdate"

var macAutoUpdateKeys = []string{"AutomaticCheckEnabled", "AutomaticDownload", "CriticalUpdateInstall"}

func (macAutoUpdates) Applicable(context.Context) error {
	if _, err := programPath("defaults"); err != nil {
		return fmt.Errorf("%w: %v", ErrNotApplicable, err)
	}
	return nil
}

// Read: per key "1", "0" or "" (absent).
func (macAutoUpdates) Read(ctx context.Context) (json.RawMessage, error) {
	st := map[string]string{}
	for _, k := range macAutoUpdateKeys {
		out, err := runFixed(ctx, "defaults", "read", softwareUpdatePrefs, k)
		if err != nil {
			out = "" // absent key: defaults exits non-zero
		}
		st[k] = strings.TrimSpace(out)
	}
	return mustJSON(st), nil
}

func (macAutoUpdates) InTarget(cur json.RawMessage, _ Params) bool {
	var st map[string]string
	if json.Unmarshal(cur, &st) != nil {
		return false
	}
	for _, k := range macAutoUpdateKeys {
		if st[k] != "1" {
			return false
		}
	}
	return true
}

func (macAutoUpdates) Safe(context.Context, Params) error { return nil }

func (macAutoUpdates) Apply(ctx context.Context, _ Params) error {
	for _, k := range macAutoUpdateKeys {
		if _, err := runFixed(ctx, "defaults", "write", softwareUpdatePrefs, k, "-bool", "true"); err != nil {
			return err
		}
	}
	return nil
}

func (macAutoUpdates) Restore(ctx context.Context, prev json.RawMessage) error {
	var st map[string]string
	if err := json.Unmarshal(prev, &st); err != nil {
		return err
	}
	for _, k := range macAutoUpdateKeys {
		var err error
		switch st[k] {
		case "1":
			_, err = runFixed(ctx, "defaults", "write", softwareUpdatePrefs, k, "-bool", "true")
		case "0":
			_, err = runFixed(ctx, "defaults", "write", softwareUpdatePrefs, k, "-bool", "false")
		default:
			_, err = runFixed(ctx, "defaults", "delete", softwareUpdatePrefs, k)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
