package cfgfacts

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, root Root, p, content string) {
	t.Helper()
	full := root.Path(p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadSSHConfigFirstValueWinsAndIncludes(t *testing.T) {
	root := Root(t.TempDir())
	if c, err := root.ReadSSHConfig(); err != nil || c.Present {
		t.Fatalf("absent config: %+v %v", c, err)
	}
	write(t, root, "/etc/ssh/sshd_config", "# test\nInclude /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nMatch User x\n  PasswordAuthentication no\n")
	c, err := root.ReadSSHConfig()
	if err != nil || !c.Present || !c.IncludesDropIns || c.PermitRootLogin != "yes" || c.PasswordAuthentication != "yes" {
		t.Fatalf("defaults and Match: %+v %v", c, err)
	}
	// A drop-in sorted first wins over the main file and over a later drop-in.
	write(t, root, "/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n")
	write(t, root, "/etc/ssh/sshd_config.d/00-securityiq-passwordauth.conf", "PasswordAuthentication no\n")
	write(t, root, "/etc/ssh/sshd_config.d/00-securityiq-permitrootlogin.conf", "PermitRootLogin=no\n")
	c, _ = root.ReadSSHConfig()
	if c.PermitRootLogin != "no" || c.PasswordAuthentication != "no" {
		t.Fatalf("drop-ins: %+v", c)
	}
	// Include after a Match block does not count.
	write(t, root, "/etc/ssh/sshd_config", "Match all\nInclude /etc/ssh/sshd_config.d/*.conf\n")
	c, _ = root.ReadSSHConfig()
	if c.IncludesDropIns || c.PermitRootLogin != "prohibit-password" {
		t.Fatalf("include in Match: %+v", c)
	}
}

func TestAdmins(t *testing.T) {
	root := Root(t.TempDir())
	write(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nsvc:x:999:999::/var/svc:/usr/sbin/nologin\nbob:x:1001:1001::/home/bob:/bin/sh\n")
	write(t, root, "/etc/group", "sudo:x:27:alice,svc\nusers:x:100:bob\n")
	write(t, root, "/home/alice/.ssh/authorized_keys", "ssh-ed25519 AAAA test\n")
	write(t, root, "/root/.ssh/authorized_keys", "\n")
	admins, err := root.Admins()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Admin{}
	for _, a := range admins {
		got[a.Name] = a
	}
	if len(got) != 3 || got["bob"].Name != "" {
		t.Fatalf("admins: %+v", admins)
	}
	if !got["alice"].AuthorizedK || !got["alice"].LoginShell || got["root"].AuthorizedK || got["svc"].LoginShell {
		t.Fatalf("admin details: %+v", got)
	}
}

func TestSysctlAndAutoUpdatesAndAuditd(t *testing.T) {
	root := Root(t.TempDir())
	write(t, root, SysctlProcPath("net.ipv4.conf.all.send_redirects"), "1\n")
	if v, ok, err := root.ReadSysctl("net.ipv4.conf.all.send_redirects"); err != nil || !ok || v != "1" {
		t.Fatalf("sysctl: %q %v %v", v, ok, err)
	}
	if _, ok, _ := root.ReadSysctl("kernel.dmesg_restrict"); ok {
		t.Fatal("absent key reported present")
	}
	if SysctlDropIn("send_redirects") != "/etc/sysctl.d/90-securityiq-send-redirects.conf" {
		t.Fatal(SysctlDropIn("send_redirects"))
	}
	if au, _ := root.ReadAutoUpdates(); au.Provider != "" {
		t.Fatalf("no provider: %+v", au)
	}
	write(t, root, "/usr/bin/unattended-upgrade", "")
	write(t, root, "/etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n")
	if au, _ := root.ReadAutoUpdates(); au.Provider != "unattended-upgrades" || au.Enabled {
		t.Fatalf("apt off: %+v", au)
	}
	write(t, root, AptAutoUpgradeDropIn, "// SecurityIQ\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
	if au, _ := root.ReadAutoUpdates(); !au.Enabled {
		t.Fatalf("apt on (later file wins): %+v", au)
	}
	if a := root.ReadAuditd(); a.Installed {
		t.Fatalf("auditd: %+v", a)
	}
	write(t, root, "/lib/systemd/system/auditd.service", "[Unit]\n")
	write(t, root, "/etc/systemd/system/multi-user.target.wants/auditd.service", "[Unit]\n")
	write(t, root, "/run/auditd.pid", "4242\n")
	if err := os.MkdirAll(root.Path("/proc/4242"), 0o755); err != nil {
		t.Fatal(err)
	}
	if a := root.ReadAuditd(); !a.Installed || !a.Enabled || !a.Active {
		t.Fatalf("auditd on: %+v", a)
	}
}
