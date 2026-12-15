//go:build linux

package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/securityiq/agent/internal/cfgfacts"
)

// fsRoot prefixes every path the Linux backends touch ("/" in production; a
// temporary tree in tests). Every path below is a constant.
var fsRoot cfgfacts.Root = "/"

// haveProgram is programPath's existence check; a variable for tests.
var haveProgram = func(name string) bool { _, err := programPath(name); return err == nil }

func platformBackends() map[string]Backend {
	m := map[string]Backend{
		"linux.sshd.permit_root_login": sshdBackend{option: "PermitRootLogin", value: "no", file: cfgfacts.SSHDropInDir + "/00-securityiq-permitrootlogin.conf"},
		"linux.sshd.password_auth":     sshdBackend{option: "PasswordAuthentication", value: "no", file: cfgfacts.SSHDropInDir + "/00-securityiq-passwordauth.conf"},
		"linux.unattended_upgrades":    autoUpdatesBackend{},
		"linux.auditd.enabled":         auditdBackend{},
	}
	for name, s := range cfgfacts.SysctlHardening {
		m["linux.sysctl."+name] = sysctlBackend{name: name, key: s.Key, value: s.Value}
	}
	return m
}

// fileState is an owned file's content, nil when absent.
type fileState struct {
	File *string `json:"file"`
}

func readOwned(p string) (*string, error) {
	b, err := fsRoot.ReadFile(p)
	if err != nil || b == nil {
		return nil, err
	}
	s := string(b)
	return &s, nil
}

// writeOwned writes (atomically) or, for nil, removes one of the module's
// own files at a fixed path.
func writeOwned(p string, content *string, perm os.FileMode) error {
	full := fsRoot.Path(p)
	if content == nil {
		if err := os.Remove(full); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	tmp := full + ".securityiq-tmp"
	if err := os.WriteFile(tmp, []byte(*content), perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, full); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func strp(s string) *string { return &s }

func sameFile(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// ── sysctl ────────────────────────────────────────────────────────────────

type sysctlBackend struct{ name, key, value string }

type sysctlState struct {
	Runtime string  `json:"runtime"`
	File    *string `json:"file"`
}

func (b sysctlBackend) dropIn() string { return cfgfacts.SysctlDropIn(b.name) }
func (b sysctlBackend) content() string {
	return "# Managed by SecurityIQ (APPLY_CONFIG_BASELINE linux.sysctl." + b.name + "); REVERT_CONFIG restores the previous state.\n" +
		b.key + " = " + b.value + "\n"
}

func (b sysctlBackend) Applicable(context.Context) error {
	if _, ok, err := fsRoot.ReadSysctl(b.key); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("%w: %s does not exist on this kernel", ErrNotApplicable, b.key)
	}
	return nil
}

func (b sysctlBackend) Read(context.Context) (json.RawMessage, error) {
	v, _, err := fsRoot.ReadSysctl(b.key)
	if err != nil {
		return nil, err
	}
	f, err := readOwned(b.dropIn())
	if err != nil {
		return nil, err
	}
	return mustJSON(sysctlState{Runtime: v, File: f}), nil
}

func (b sysctlBackend) InTarget(cur json.RawMessage, _ Params) bool {
	var s sysctlState
	return json.Unmarshal(cur, &s) == nil && s.Runtime == b.value && sameFile(s.File, strp(b.content()))
}

func (b sysctlBackend) Safe(context.Context, Params) error { return nil }

func (b sysctlBackend) writeRuntime(v string) error {
	f, err := os.OpenFile(fsRoot.Path(cfgfacts.SysctlProcPath(b.key)), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(v + "\n")
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func (b sysctlBackend) Apply(context.Context, Params) error {
	if err := writeOwned(b.dropIn(), strp(b.content()), 0o644); err != nil {
		return err
	}
	return b.writeRuntime(b.value)
}

func (b sysctlBackend) Restore(_ context.Context, prev json.RawMessage) error {
	var s sysctlState
	if err := json.Unmarshal(prev, &s); err != nil {
		return err
	}
	if err := b.writeRuntime(s.Runtime); err != nil {
		return err
	}
	return writeOwned(b.dropIn(), s.File, 0o644)
}

// ── sshd ──────────────────────────────────────────────────────────────────

type sshdBackend struct{ option, value, file string }

func (b sshdBackend) content() string {
	return "# Managed by SecurityIQ (APPLY_CONFIG_BASELINE); REVERT_CONFIG restores the previous state.\n" + b.option + " " + b.value + "\n"
}

func (b sshdBackend) Applicable(context.Context) error {
	c, err := fsRoot.ReadSSHConfig()
	if err != nil {
		return err
	}
	switch {
	case !c.Present:
		return fmt.Errorf("%w: OpenSSH server is not installed", ErrNotApplicable)
	case !c.IncludesDropIns:
		return fmt.Errorf("%w: sshd_config does not include %s/*.conf before its first Match block", ErrNotApplicable, cfgfacts.SSHDropInDir)
	case !haveProgram("sshd"):
		return fmt.Errorf("%w: no sshd binary at its fixed path", ErrNotApplicable)
	}
	return nil
}

func (b sshdBackend) Read(context.Context) (json.RawMessage, error) {
	f, err := readOwned(b.file)
	if err != nil {
		return nil, err
	}
	return mustJSON(fileState{File: f}), nil
}

func (b sshdBackend) InTarget(cur json.RawMessage, _ Params) bool {
	var s fileState
	return json.Unmarshal(cur, &s) == nil && sameFile(s.File, strp(b.content()))
}

// Safe: never lock out every administrator over SSH (CONFIG-ENFORCEMENT.md 5).
func (b sshdBackend) Safe(context.Context, Params) error {
	admins, err := fsRoot.Admins()
	if err != nil {
		return err
	}
	switch b.option {
	case "PermitRootLogin":
		for _, a := range admins {
			if a.Name != "root" && a.LoginShell {
				return nil
			}
		}
		return errors.New("no administrator other than root has a login shell; PermitRootLogin no would lock every admin out of SSH")
	case "PasswordAuthentication":
		for _, a := range admins {
			if a.AuthorizedK && a.LoginShell {
				return nil
			}
		}
		return errors.New("no administrator has an authorized_keys file; PasswordAuthentication no would lock every admin out of SSH")
	}
	return errors.New("unknown sshd option")
}

func (b sshdBackend) Apply(ctx context.Context, _ Params) error {
	return b.write(ctx, strp(b.content()))
}

func (b sshdBackend) Restore(ctx context.Context, prev json.RawMessage) error {
	var s fileState
	if err := json.Unmarshal(prev, &s); err != nil {
		return err
	}
	return b.write(ctx, s.File)
}

// write changes the drop-in, has sshd check the whole configuration, and
// reloads sshd (never a restart: existing sessions are kept). A rejected
// configuration puts the old file back.
func (b sshdBackend) write(ctx context.Context, content *string) error {
	old, err := readOwned(b.file)
	if err != nil {
		return err
	}
	if err := writeOwned(b.file, content, 0o600); err != nil {
		return err
	}
	if _, err := runFixed(ctx, "sshd", "-t"); err != nil {
		_ = writeOwned(b.file, old, 0o600)
		return fmt.Errorf("sshd rejected the configuration, previous file kept: %w", err)
	}
	unit := "ssh.service"
	if fsRoot.UnitFile(unit) == "" {
		unit = "sshd.service"
	}
	if fsRoot.UnitFile(unit) == "" {
		return errors.New("neither ssh.service nor sshd.service is installed; sshd not reloaded")
	}
	_, err = runFixed(ctx, "systemctl", "try-reload-or-restart", unit)
	return err
}

// ── automatic updates ─────────────────────────────────────────────────────

type autoUpdatesBackend struct{}

type autoUpdatesState struct {
	Provider string  `json:"provider"`
	File     *string `json:"file,omitempty"`
	Enabled  bool    `json:"enabled,omitempty"`
}

const aptAutoContent = "// Managed by SecurityIQ (APPLY_CONFIG_BASELINE linux.unattended_upgrades); REVERT_CONFIG restores the previous state.\n" +
	"APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"

func (autoUpdatesBackend) Applicable(context.Context) error {
	au, err := fsRoot.ReadAutoUpdates()
	if err != nil {
		return err
	}
	if au.Provider == "" {
		return fmt.Errorf("%w: neither unattended-upgrades nor dnf-automatic is installed (the agent does not install packages here)", ErrNotApplicable)
	}
	if au.Provider == "dnf-automatic" && !haveProgram("systemctl") {
		return fmt.Errorf("%w: systemctl not found", ErrNotApplicable)
	}
	return nil
}

func (autoUpdatesBackend) Read(context.Context) (json.RawMessage, error) {
	au, err := fsRoot.ReadAutoUpdates()
	if err != nil {
		return nil, err
	}
	s := autoUpdatesState{Provider: au.Provider}
	if au.Provider == "unattended-upgrades" {
		if s.File, err = readOwned(cfgfacts.AptAutoUpgradeDropIn); err != nil {
			return nil, err
		}
	} else {
		s.Enabled = au.Enabled
	}
	return mustJSON(s), nil
}

func (autoUpdatesBackend) InTarget(cur json.RawMessage, _ Params) bool {
	var s autoUpdatesState
	if json.Unmarshal(cur, &s) != nil {
		return false
	}
	if s.Provider == "unattended-upgrades" {
		return sameFile(s.File, strp(aptAutoContent))
	}
	return s.Enabled
}

func (autoUpdatesBackend) Safe(context.Context, Params) error { return nil }

func (autoUpdatesBackend) Apply(ctx context.Context, _ Params) error {
	au, err := fsRoot.ReadAutoUpdates()
	if err != nil {
		return err
	}
	if au.Provider == "unattended-upgrades" {
		return writeOwned(cfgfacts.AptAutoUpgradeDropIn, strp(aptAutoContent), 0o644)
	}
	_, err = runFixed(ctx, "systemctl", "enable", "--now", cfgfacts.DnfAutomaticTimer)
	return err
}

func (autoUpdatesBackend) Restore(ctx context.Context, prev json.RawMessage) error {
	var s autoUpdatesState
	if err := json.Unmarshal(prev, &s); err != nil {
		return err
	}
	if s.Provider == "unattended-upgrades" {
		return writeOwned(cfgfacts.AptAutoUpgradeDropIn, s.File, 0o644)
	}
	if !s.Enabled {
		_, err := runFixed(ctx, "systemctl", "disable", "--now", cfgfacts.DnfAutomaticTimer)
		return err
	}
	return nil
}

// ── auditd ────────────────────────────────────────────────────────────────

type auditdBackend struct{}

type auditdState struct {
	Enabled bool `json:"enabled"`
	Active  bool `json:"active"`
}

func (auditdBackend) Applicable(context.Context) error {
	if !fsRoot.ReadAuditd().Installed {
		return fmt.Errorf("%w: auditd is not installed", ErrNotApplicable)
	}
	if !haveProgram("systemctl") {
		return fmt.Errorf("%w: systemctl not found", ErrNotApplicable)
	}
	return nil
}

func (auditdBackend) Read(context.Context) (json.RawMessage, error) {
	a := fsRoot.ReadAuditd()
	return mustJSON(auditdState{Enabled: a.Enabled, Active: a.Active}), nil
}

func (auditdBackend) InTarget(cur json.RawMessage, _ Params) bool {
	var s auditdState
	return json.Unmarshal(cur, &s) == nil && s.Enabled && s.Active
}

func (auditdBackend) Safe(context.Context, Params) error { return nil }

func (auditdBackend) Apply(ctx context.Context, _ Params) error {
	_, err := runFixed(ctx, "systemctl", "enable", "--now", "auditd.service")
	return err
}

func (auditdBackend) Restore(ctx context.Context, prev json.RawMessage) error {
	var s auditdState
	if err := json.Unmarshal(prev, &s); err != nil {
		return err
	}
	var errs []string
	if !s.Active {
		// Some distributions refuse a manual stop of auditd (RefuseManualStop);
		// that is reported, never forced.
		if _, err := runFixed(ctx, "systemctl", "stop", "auditd.service"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if !s.Enabled {
		if _, err := runFixed(ctx, "systemctl", "disable", "auditd.service"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
