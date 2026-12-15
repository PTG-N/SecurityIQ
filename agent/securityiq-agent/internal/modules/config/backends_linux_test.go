//go:build linux

package config

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/securityiq/agent/internal/cfgfacts"
)

type invocations struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]error
}

func (iv *invocations) run(_ context.Context, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	iv.mu.Lock()
	defer iv.mu.Unlock()
	iv.calls = append(iv.calls, line)
	if err := iv.fail[line]; err != nil {
		return "", err
	}
	return "", nil
}

// withRoot points the Linux backends at a temporary tree and records every
// program invocation instead of running it.
func withRoot(t *testing.T) (cfgfacts.Root, *invocations) {
	t.Helper()
	root := cfgfacts.Root(t.TempDir())
	iv := &invocations{fail: map[string]error{}}
	oldRoot, oldRun, oldHave := fsRoot, runFixed, haveProgram
	fsRoot, runFixed, haveProgram = root, iv.run, func(string) bool { return true }
	t.Cleanup(func() { fsRoot, runFixed, haveProgram = oldRoot, oldRun, oldHave })
	return root, iv
}

func put(t *testing.T, root cfgfacts.Root, p, content string) {
	t.Helper()
	full := root.Path(p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, root cfgfacts.Root, p string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(root.Path(p))
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

func TestSysctlBackendApplyRestore(t *testing.T) {
	root, _ := withRoot(t)
	ctx := context.Background()
	b := platformBackends()["linux.sysctl.send_redirects"]
	if err := b.Applicable(ctx); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("missing key: %v", err)
	}
	proc := cfgfacts.SysctlProcPath("net.ipv4.conf.all.send_redirects")
	put(t, root, proc, "1\n")
	prev, err := b.Read(ctx)
	if err != nil || b.InTarget(prev, nil) {
		t.Fatalf("read: %s %v", prev, err)
	}
	if err := b.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if v, _ := get(t, root, proc); strings.TrimSpace(v) != "0" {
		t.Fatalf("runtime %q", v)
	}
	drop, ok := get(t, root, "/etc/sysctl.d/90-securityiq-send-redirects.conf")
	if !ok || !strings.Contains(drop, "net.ipv4.conf.all.send_redirects = 0") {
		t.Fatalf("drop-in %q", drop)
	}
	cur, _ := b.Read(ctx)
	if !b.InTarget(cur, nil) {
		t.Fatalf("not in target after apply: %s", cur)
	}
	if err := b.Restore(ctx, prev); err != nil {
		t.Fatal(err)
	}
	if v, _ := get(t, root, proc); strings.TrimSpace(v) != "1" {
		t.Fatalf("restored runtime %q", v)
	}
	if _, ok := get(t, root, "/etc/sysctl.d/90-securityiq-send-redirects.conf"); ok {
		t.Fatal("drop-in left after restore")
	}
	if now, _ := b.Read(ctx); !jsonEqual(now, prev) {
		t.Fatalf("read after restore %s, want %s", now, prev)
	}
}

func TestSSHDBackendSafetyAndReload(t *testing.T) {
	root, iv := withRoot(t)
	ctx := context.Background()
	b := platformBackends()["linux.sshd.password_auth"]
	if err := b.Applicable(ctx); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("no sshd: %v", err)
	}
	put(t, root, "/etc/ssh/sshd_config", "PermitRootLogin yes\n")
	if err := b.Applicable(ctx); !errors.Is(err, ErrNotApplicable) || !strings.Contains(err.Error(), "include") {
		t.Fatalf("no Include: %v", err)
	}
	put(t, root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
	if err := b.Applicable(ctx); err != nil {
		t.Fatal(err)
	}
	put(t, root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
	put(t, root, "/etc/group", "sudo:x:27:alice\n")
	// Nobody has a key: refusing passwords would lock every admin out.
	if err := b.Safe(ctx, nil); err == nil {
		t.Fatal("password auth off allowed with no admin key")
	}
	put(t, root, "/home/alice/.ssh/authorized_keys", "ssh-ed25519 AAAA alice\n")
	if err := b.Safe(ctx, nil); err != nil {
		t.Fatal(err)
	}
	root2 := platformBackends()["linux.sshd.permit_root_login"]
	if err := root2.Safe(ctx, nil); err != nil {
		t.Fatalf("alice is a second admin: %v", err)
	}

	put(t, root, "/lib/systemd/system/ssh.service", "[Unit]\n")
	prev, _ := b.Read(ctx)
	if err := b.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if c, _ := fsRoot.ReadSSHConfig(); c.PasswordAuthentication != "no" {
		t.Fatalf("effective %+v", c)
	}
	if strings.Join(iv.calls, "|") != "sshd -t|systemctl try-reload-or-restart ssh.service" {
		t.Fatalf("calls %v", iv.calls)
	}
	fi, _ := os.Stat(root.Path(cfgfacts.SSHDropInDir + "/00-securityiq-passwordauth.conf"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("drop-in mode %v", fi.Mode())
	}
	// sshd -t rejects: the previous file is kept, nothing is reloaded.
	iv.calls = nil
	iv.fail["sshd -t"] = errors.New("bad config")
	if err := b.Restore(ctx, prev); err == nil {
		t.Fatal("restore succeeded although sshd -t failed")
	}
	if c, _ := fsRoot.ReadSSHConfig(); c.PasswordAuthentication != "no" {
		t.Fatalf("file changed although sshd -t failed: %+v", c)
	}
	delete(iv.fail, "sshd -t")
	if err := b.Restore(ctx, prev); err != nil {
		t.Fatal(err)
	}
	if c, _ := fsRoot.ReadSSHConfig(); c.PasswordAuthentication != "yes" {
		t.Fatalf("after restore %+v", c)
	}
}

func TestSSHDRootLoginRefusedWhenRootIsTheOnlyAdmin(t *testing.T) {
	root, _ := withRoot(t)
	put(t, root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nsvc:x:999:999::/var/svc:/usr/sbin/nologin\n")
	put(t, root, "/etc/group", "sudo:x:27:svc\n")
	if err := platformBackends()["linux.sshd.permit_root_login"].Safe(context.Background(), nil); err == nil {
		t.Fatal("PermitRootLogin no allowed with root as the only usable admin")
	}
}

func TestAutoUpdatesAndAuditdBackends(t *testing.T) {
	root, iv := withRoot(t)
	ctx := context.Background()
	au := platformBackends()["linux.unattended_upgrades"]
	if err := au.Applicable(ctx); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("no provider: %v", err)
	}
	put(t, root, "/usr/bin/unattended-upgrade", "")
	put(t, root, "/etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"0\";\n")
	prev, _ := au.Read(ctx)
	if err := au.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if s, _ := fsRoot.ReadAutoUpdates(); !s.Enabled {
		t.Fatal("apt drop-in did not enable unattended upgrades")
	}
	if err := au.Restore(ctx, prev); err != nil {
		t.Fatal(err)
	}
	if s, _ := fsRoot.ReadAutoUpdates(); s.Enabled {
		t.Fatal("restore left unattended upgrades on")
	}

	ad := platformBackends()["linux.auditd.enabled"]
	if err := ad.Applicable(ctx); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("no auditd: %v", err)
	}
	put(t, root, "/usr/lib/systemd/system/auditd.service", "[Unit]\n")
	prev, _ = ad.Read(ctx)
	var st auditdState
	_ = json.Unmarshal(prev, &st)
	if st.Enabled || st.Active || ad.InTarget(prev, nil) {
		t.Fatalf("auditd prev %s", prev)
	}
	iv.calls = nil
	if err := ad.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := ad.Restore(ctx, prev); err != nil {
		t.Fatal(err)
	}
	if strings.Join(iv.calls, "|") != "systemctl enable --now auditd.service|systemctl stop auditd.service|systemctl disable auditd.service" {
		t.Fatalf("calls %v", iv.calls)
	}
}

// Every program the Linux backends start is in the fixed table.
func TestLinuxProgramsAreFixed(t *testing.T) {
	progs := fixedPrograms()
	for _, name := range []string{"systemctl", "sshd"} {
		for _, p := range progs[name] {
			if !filepath.IsAbs(p) {
				t.Errorf("%s: %s is not absolute", name, p)
			}
		}
	}
	if len(progs) != 2 {
		t.Errorf("unexpected programs: %v", progs)
	}
}
