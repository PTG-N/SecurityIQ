package respond

// Windows Firewall isolation through netsh.exe.
//
// This file has no build tag on purpose: the argument builders, output
// parsers and the isolate/release sequence are pure Go over an injected
// runner, so they are unit-tested on every CI runner. Only the runner that
// actually starts netsh.exe lives in responder_windows.go.
//
// Every netsh invocation is a FIXED argument list. Variable data is limited
// to IP prefixes that were parsed by net/netip and re-printed by it, and to
// profile/policy words from closed sets below. Nothing is passed through a
// shell, and no policy or command value is ever concatenated into a script.
//
// How isolation works:
//
//  1. Record each profile's firewall state and default policy to
//     <StateDir>/isolation.json (only if not already isolated, so a repeated
//     ISOLATE never records the isolated state as "original").
//  2. Add allow rules, all named isolationRuleName: in/out to the allow
//     hosts, out to DNS (53/udp+tcp), DHCPv4 and DHCPv6.
//  3. Turn every profile on and set its default policy to block inbound and
//     outbound. Windows Firewall evaluates allow rules before the default
//     action, so only the allow rules (ours and any pre-existing ones) pass.
//
// Release restores each profile's state and policy from step 1, then
// deletes every rule named isolationRuleName — nothing else.
//
// Known limitation (documented in docs/agent/proposals/windows-respond-policy.md):
// pre-existing outbound ALLOW rules on the host (e.g. "Core Networking")
// stay effective during isolation. Full isolation needs WFP filters via
// fwpuclnt.dll (user-mode API, no driver), the planned next step.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// isolationRuleName tags every rule the agent adds. netsh has no "group"
// argument for add rule, so one shared rule name is the group: delete rule
// name=<it> removes exactly these rules.
const isolationRuleName = "SecurityIQ-Isolation"

// netshRunner runs netsh.exe with args (no shell) and returns its output.
type netshRunner func(ctx context.Context, args ...string) (string, error)

var firewallProfiles = []string{"domainprofile", "privateprofile", "publicprofile"}

// profileState is one profile's pre-isolation configuration.
type profileState struct {
	On       bool   `json:"on"`
	Inbound  string `json:"inbound"`  // blockinboundalways | blockinbound | allowinbound | notconfigured
	Outbound string `json:"outbound"` // allowoutbound | blockoutbound | notconfigured
}

type isolationRecord struct {
	Profiles  map[string]profileState `json:"profiles"`
	Allow     []string                `json:"allow"`
	CommandID string                  `json:"command_id,omitempty"`
}

var (
	policyRe = regexp.MustCompile(`(?i)\b(BlockInboundAlways|BlockInbound|AllowInbound|NotConfigured),(AllowOutbound|BlockOutbound|NotConfigured)\b`)
	stateRe  = regexp.MustCompile(`(?im)^\S.*?\s(ON|OFF)\s*$`)
)

// parseFirewallPolicy extracts the "BlockInbound,AllowOutbound" pair from
// `netsh advfirewall show <profile> firewallpolicy`. The value words are not
// localised; the label is, so only the value is matched.
func parseFirewallPolicy(out string) (inbound, outbound string, err error) {
	m := policyRe.FindAllStringSubmatch(out, -1)
	if len(m) != 1 {
		return "", "", fmt.Errorf("cannot read firewall policy from netsh output (%d matches)", len(m))
	}
	return strings.ToLower(m[0][1]), strings.ToLower(m[0][2]), nil
}

// parseFirewallState extracts ON/OFF from `netsh advfirewall show <profile> state`.
func parseFirewallState(out string) (bool, error) {
	m := stateRe.FindAllStringSubmatch(out, -1)
	if len(m) != 1 {
		return false, fmt.Errorf("cannot read firewall state from netsh output (%d matches)", len(m))
	}
	return strings.EqualFold(m[0][1], "ON"), nil
}

func validPolicyWords(p profileState) bool {
	switch p.Inbound {
	case "blockinboundalways", "blockinbound", "allowinbound", "notconfigured":
	default:
		return false
	}
	switch p.Outbound {
	case "allowoutbound", "blockoutbound", "notconfigured":
	default:
		return false
	}
	return true
}

// netshPrefix prints a prefix the way netsh's remoteip= accepts it.
func netshPrefix(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.Masked().String()
}

// maxRemoteIPsPerRule keeps each remoteip= list short.
const maxRemoteIPsPerRule = 16

// isolationRuleArgs builds the argument lists that add every allow rule,
// with DNS and DHCP allowed.
func isolationRuleArgs(allow []netip.Prefix) [][]string {
	return isolationRuleArgsOpts(allow, DefaultIsolationOptions())
}

// isolationRuleArgsOpts is isolationRuleArgs honouring opts.AllowDNS and
// opts.AllowDHCP.
func isolationRuleArgsOpts(allow []netip.Prefix, opts IsolationOptions) [][]string {
	add := func(extra ...string) []string {
		base := []string{"advfirewall", "firewall", "add", "rule", "name=" + isolationRuleName}
		return append(base, append(extra, "enable=yes", "profile=any")...)
	}
	var out [][]string
	for i := 0; i < len(allow); i += maxRemoteIPsPerRule {
		j := min(i+maxRemoteIPsPerRule, len(allow))
		ips := make([]string, 0, j-i)
		for _, p := range allow[i:j] {
			ips = append(ips, netshPrefix(p))
		}
		list := "remoteip=" + strings.Join(ips, ",")
		out = append(out,
			add("dir=out", "action=allow", list),
			add("dir=in", "action=allow", list))
	}
	if opts.AllowDNS {
		out = append(out,
			add("dir=out", "action=allow", "protocol=UDP", "remoteport=53"),
			add("dir=out", "action=allow", "protocol=TCP", "remoteport=53"))
	}
	if !opts.AllowDHCP {
		return out
	}
	out = append(out,
		add("dir=out", "action=allow", "protocol=UDP", "localport=68", "remoteport=67"),
		add("dir=in", "action=allow", "protocol=UDP", "localport=68", "remoteport=67"),
		add("dir=out", "action=allow", "protocol=UDP", "localport=546", "remoteport=547"),
		add("dir=in", "action=allow", "protocol=UDP", "localport=546", "remoteport=547"),
	)
	return out
}

func deleteRuleArgs() []string {
	return []string{"advfirewall", "firewall", "delete", "rule", "name=" + isolationRuleName}
}

func showRuleArgs() []string {
	return []string{"advfirewall", "firewall", "show", "rule", "name=" + isolationRuleName}
}

func setPolicyArgs(profile, inbound, outbound string) []string {
	return []string{"advfirewall", "set", profile, "firewallpolicy", inbound + "," + outbound}
}

func setStateArgs(profile string, on bool) []string {
	s := "off"
	if on {
		s = "on"
	}
	return []string{"advfirewall", "set", profile, "state", s}
}

// netshFirewall implements Isolate/ReleaseIsolation over a runner.
type netshFirewall struct {
	run       netshRunner
	statePath string
	// opts: respond.isolation; the netsh path honours allow_dns and
	// allow_dhcp (allow_agent needs WFP's application-id condition).
	opts IsolationOptions
}

func newNetshFirewall(stateDir string, run netshRunner) *netshFirewall {
	return &netshFirewall{run: run, statePath: filepath.Join(stateDir, "isolation.json"), opts: DefaultIsolationOptions()}
}

func (f *netshFirewall) readRecord() (*isolationRecord, error) {
	b, err := os.ReadFile(f.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r isolationRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("isolation record is corrupt: %w", err)
	}
	for name, p := range r.Profiles {
		if !validPolicyWords(p) {
			return nil, fmt.Errorf("isolation record has invalid policy for %s", name)
		}
	}
	return &r, nil
}

func (f *netshFirewall) snapshot(ctx context.Context) (map[string]profileState, error) {
	out := map[string]profileState{}
	for _, prof := range firewallProfiles {
		pol, err := f.run(ctx, "advfirewall", "show", prof, "firewallpolicy")
		if err != nil {
			return nil, fmt.Errorf("read %s policy: %w", prof, err)
		}
		in, outb, err := parseFirewallPolicy(pol)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", prof, err)
		}
		st, err := f.run(ctx, "advfirewall", "show", prof, "state")
		if err != nil {
			return nil, fmt.Errorf("read %s state: %w", prof, err)
		}
		on, err := parseFirewallState(st)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", prof, err)
		}
		out[prof] = profileState{On: on, Inbound: in, Outbound: outb}
	}
	return out, nil
}

// Isolate applies isolation. On any failure it rolls back to the recorded
// state and returns the error; the device is never left half-isolated.
func (f *netshFirewall) Isolate(ctx context.Context, allow []netip.Prefix) error {
	if len(allow) == 0 {
		return errors.New("refused: empty allow list")
	}
	rec, err := f.readRecord()
	if err != nil {
		return err
	}
	if rec == nil {
		profiles, err := f.snapshot(ctx)
		if err != nil {
			return fmt.Errorf("refused: cannot record the current firewall configuration, so release could not restore it: %w", err)
		}
		rec = &isolationRecord{Profiles: profiles}
	}
	rec.Allow = rec.Allow[:0]
	for _, p := range allow {
		rec.Allow = append(rec.Allow, netshPrefix(p))
	}
	if err := writeJSONAtomic(f.statePath, rec); err != nil {
		return fmt.Errorf("record firewall state: %w", err)
	}
	fail := func(err error) error {
		if rbErr := f.release(ctx, rec); rbErr != nil {
			return fmt.Errorf("%v; rollback also failed: %v", err, rbErr)
		}
		_ = os.Remove(f.statePath)
		return err
	}
	// Re-isolation replaces the allow rules with the current list.
	_, _ = f.run(ctx, deleteRuleArgs()...)
	for _, args := range isolationRuleArgsOpts(allow, f.opts) {
		if _, err := f.run(ctx, args...); err != nil {
			return fail(fmt.Errorf("add isolation rule: %w", err))
		}
	}
	for _, prof := range firewallProfiles {
		inbound := "blockinbound"
		if rec.Profiles[prof].Inbound == "blockinboundalways" {
			inbound = "blockinboundalways" // never weaken a stricter setting
		}
		if _, err := f.run(ctx, setStateArgs(prof, true)...); err != nil {
			return fail(fmt.Errorf("enable %s: %w", prof, err))
		}
		if _, err := f.run(ctx, setPolicyArgs(prof, inbound, "blockoutbound")...); err != nil {
			return fail(fmt.Errorf("set %s policy: %w", prof, err))
		}
	}
	return nil
}

// ReleaseIsolation restores the recorded configuration and removes the
// isolation rules. With no record (state lost) it removes the rules and
// resets outbound to allow, so a device can always be released.
func (f *netshFirewall) ReleaseIsolation(ctx context.Context) error {
	rec, err := f.readRecord()
	if err != nil {
		return err
	}
	if rec == nil {
		if _, showErr := f.run(ctx, showRuleArgs()...); showErr != nil {
			return nil // no record and no rules: not isolated
		}
		rec = &isolationRecord{Profiles: map[string]profileState{}}
		for _, prof := range firewallProfiles {
			// Windows defaults; state is left as it is.
			rec.Profiles[prof] = profileState{On: true, Inbound: "blockinbound", Outbound: "allowoutbound"}
		}
	}
	if err := f.release(ctx, rec); err != nil {
		return err
	}
	if err := os.Remove(f.statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (f *netshFirewall) release(ctx context.Context, rec *isolationRecord) error {
	var errs []error
	for _, prof := range firewallProfiles {
		p, ok := rec.Profiles[prof]
		if !ok || !validPolicyWords(p) {
			errs = append(errs, fmt.Errorf("no recorded policy for %s", prof))
			continue
		}
		if _, err := f.run(ctx, setPolicyArgs(prof, p.Inbound, p.Outbound)...); err != nil {
			errs = append(errs, fmt.Errorf("restore %s policy: %w", prof, err))
		}
		if !p.On {
			if _, err := f.run(ctx, setStateArgs(prof, false)...); err != nil {
				errs = append(errs, fmt.Errorf("restore %s state: %w", prof, err))
			}
		}
	}
	if _, err := f.run(ctx, deleteRuleArgs()...); err != nil {
		// netsh exits non-zero when no rule matched; that is success here.
		if _, showErr := f.run(ctx, showRuleArgs()...); showErr == nil {
			errs = append(errs, fmt.Errorf("delete isolation rules: %w", err))
		}
	}
	return errors.Join(errs...)
}

// Isolated reports whether an isolation record exists.
func (f *netshFirewall) Isolated() bool {
	_, err := os.Stat(f.statePath)
	return err == nil
}
