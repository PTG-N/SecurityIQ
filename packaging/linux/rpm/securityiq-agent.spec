# RPM for the SecurityIQ endpoint agent. Built by packaging/linux/build-packages.sh
# from the same staged file tree as the .deb:
#
#   rpmbuild -bb packaging/linux/rpm/securityiq-agent.spec \
#     --define "agent_version 1.2.3" --define "stageroot /path/to/root" \
#     --target x86_64
#
# The binary is a static, already-stripped Go build: no debuginfo, no
# build-id links, no brp post-processing.

%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}

Name:           securityiq-agent
Version:        %{agent_version}
Release:        1
Summary:        SecurityIQ endpoint agent
License:        Proprietary
URL:            https://github.com/PTG-N/securityiq
Requires:       systemd
Recommends:     nftables
AutoReqProv:    no

%description
In-house endpoint agent: posture, telemetry, response, prevention and
patching under signed commands from the SecurityIQ control plane. Runs as
the hardened systemd service securityiq-agent.service. Enrol with
/usr/libexec/securityiq-agent/securityiq-enrol and a one-time token.

%prep
test -x %{stageroot}/usr/bin/securityiq-agent

%build

%install
mkdir -p %{buildroot}
cp -a %{stageroot}/. %{buildroot}/

%pre
# Lane agentctl: an upgrade replaces the unit files, which `harden` made
# immutable. $1: 1 = install, 2 = upgrade.
if [ "$1" -ge 2 ] && [ -x /usr/libexec/securityiq-agent/package-hooks ]; then
  /usr/libexec/securityiq-agent/package-hooks pre-upgrade || :
fi

%post
# $1: 1 = install, 2 = upgrade. SECURITYIQ_* enrolment variables come from
# the environment of the rpm/dnf command (see package-hooks).
/usr/libexec/securityiq-agent/package-hooks configure

%preun
if [ "$1" -eq 0 ]; then
  /usr/libexec/securityiq-agent/package-hooks remove
fi

%postun
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files
%attr(0755,root,root) /usr/bin/securityiq-agent
%dir /usr/libexec/securityiq-agent
%attr(0755,root,root) /usr/libexec/securityiq-agent/securityiq-enrol
%attr(0755,root,root) /usr/libexec/securityiq-agent/apply-update
%attr(0755,root,root) /usr/libexec/securityiq-agent/secure-dir
%attr(0755,root,root) /usr/libexec/securityiq-agent/package-hooks
/usr/lib/systemd/system/securityiq-agent.service
/usr/lib/systemd/system/securityiq-agent-watchdog.service
/usr/lib/systemd/system/securityiq-agent-update.service
/usr/lib/systemd/system/securityiq-agent-update.path
/usr/lib/systemd/system/securityiq-agent-update.timer
/usr/share/securityiq-agent
%doc /usr/share/doc/securityiq-agent/README.md
