package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/securityiq/agent/internal/events"
)

// summariseEvent is the one-line console form of an event.
func summariseEvent(e events.Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "EVENT %-16s %-8s module=%s", e.Type, e.Severity, e.Module)
	if e.ResponseStatus != "" {
		fmt.Fprintf(&b, " status=%s", e.ResponseStatus)
	}
	if e.CommandID != "" {
		fmt.Fprintf(&b, " cmd=%s", e.CommandID)
	}
	if p := e.Process; p != nil {
		name := p.Name
		if name == "" {
			name = p.Path
		}
		fmt.Fprintf(&b, " proc=%s", name)
		if p.PID != 0 {
			fmt.Fprintf(&b, "[%d]", p.PID)
		}
	}
	if f := e.File; f != nil && f.Path != "" {
		fmt.Fprintf(&b, " file=%s", f.Path)
	}
	if n := e.Network; n != nil {
		if n.Domain != "" {
			fmt.Fprintf(&b, " domain=%s", n.Domain)
		} else if n.DstIP != "" {
			fmt.Fprintf(&b, " dst=%s:%d", n.DstIP, n.DstPort)
		}
	}
	if r := e.Rule; r != nil && r.ID != "" {
		fmt.Fprintf(&b, " rule=%s", r.ID)
	}
	// A few raw keys that the VM tests look for.
	keys := []string{"action", "trigger", "change", "table", "key"}
	for _, k := range keys {
		if v, ok := e.Raw[k]; ok {
			fmt.Fprintf(&b, " %s=%v", k, v)
		}
	}
	return b.String()
}

func shortStatus(s string) string { return strings.TrimPrefix(s, "COMMAND_STATUS_") }

// summariseRecord is the one-line console form of a results.jsonl record.
func summariseRecord(r record) string {
	switch {
	case r.Result != nil:
		res := r.Result
		s := fmt.Sprintf("RESULT %s %s %s %s", r.DeviceID, res.Type, res.CommandID, shortStatus(res.Status))
		if res.Detail != "" {
			s += ": " + res.Detail
		}
		if len(res.Output) > 0 {
			keys := make([]string, 0, len(res.Output))
			for k := range res.Output {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var parts []string
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s=%v", k, res.Output[k]))
			}
			s += " {" + strings.Join(parts, " ") + "}"
		}
		return s
	case r.PolicyAck != nil:
		if len(r.PolicyAck.ModuleErrors) == 0 {
			return fmt.Sprintf("POLICY-ACK %s version %s applied by every module", r.DeviceID, r.PolicyAck.Version)
		}
		return fmt.Sprintf("POLICY-ACK %s version %s WITH ERRORS %v", r.DeviceID, r.PolicyAck.Version, r.PolicyAck.ModuleErrors)
	case r.UpdateStatus != nil:
		u := r.UpdateStatus
		s := fmt.Sprintf("UPDATE %s %s/%s %s", r.DeviceID, u.Kind, u.Version, u.State)
		if u.Detail != "" {
			s += ": " + u.Detail
		}
		return s
	}
	return "RECORD " + r.Kind
}
