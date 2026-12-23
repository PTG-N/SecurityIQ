#!/usr/bin/env bash
# Tests for the installer packaging. Runs on a developer machine or an
# ubuntu CI runner; needs bash, Go (unless --binary), tar and coreutils.
#
#   scripts/test-packaging.sh [--binary PATH-to-linux-amd64-agent] [--devcp PATH] [--no-sandbox]
#
#  1. syntax: `bash -n` / `sh -n` on every shell script we ship; shellcheck
#     when installed
#  2. systemd units: `systemd-analyze verify` when available, plus a lint of
#     the fields the agent depends on (early start, restart, hardening)
#  3. launchd plists and the WiX source parse as XML (xmllint when installed)
#  4. builds the .tar.gz (and .deb when dpkg-deb exists) into a temp dir and
#     checks layout, owners and modes
#  5. secure-dir (SR-06) in a temp dir: symlinked, world-writable and
#     foreign-owned state directories are moved aside, a clean one is kept.
#     As root the foreign owner is a real other uid; without root the same
#     checks run with the caller as the trusted owner, plus --check mode.
#  6. sandbox (root only, needs unshare + overlayfs): installs the tarball into
#     overlay copies of /usr, /etc and /var inside a private mount namespace,
#     then checks the mandatory CA pin (SR-05), pre-owned state and config
#     directories (SR-06), enrolment input handling (incl. the token file
#     rules, SR-10), upgrade, uninstall and purge. With devcp (built here
#     unless --binary is given without --devcp) it then enrols the installed
#     package against a real devcp control plane and runs the unit's own
#     ExecStart (`serve --ca /etc/securityiq/ca.pem`): the agent's start-up
#     state check (config.SecureStateDir) must pass on what the installer
#     created, and refuse once the state is tampered with. Nothing on the
#     host changes.
#  7. isolation break-glass (root only, needs unshare and nft): in a private
#     network and mount namespace, loads a SecurityIQ-shaped isolation table
#     and a decoy table, and checks that release-isolation-breakglass.sh
#     refuses without --reason, changes nothing with --list, deletes only
#     `inet securityiq_isolation`, moves the isolation record aside and logs.
# Nothing is written into the repository.
# Whole file: `test && pass || fail` is exact here, pass() only prints and cannot fail.
# shellcheck disable=SC2015
# Whole file: $ in grep patterns and `sh -c` scripts is literal on purpose.
# shellcheck disable=SC2016
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BINARY="" DEVCP="" SANDBOX=1
while [ $# -gt 0 ]; do
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --devcp) DEVCP="$2"; shift 2 ;;
    --no-sandbox) SANDBOX=0; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

FAILS=0
pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
skip() { printf '  skip  %s\n' "$*"; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }
# Like check, but shows the tool's findings when it fails (linters).
check_shown() {
  local what="$1" out; shift
  if out="$("$@" 2>&1)"; then pass "$what"; else fail "$what"; printf '%s\n' "$out" | sed 's/^/        /'; fi
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ── 1. shell syntax ─────────────────────────────────────────────────────────
echo "1. shell scripts"
SH_SCRIPTS=(
  packaging/common/securityiq-enrol packaging/common/apply-update packaging/common/secure-dir
  packaging/linux/package-hooks packaging/linux/tarball-install.sh
  packaging/linux/deb/postinst packaging/linux/deb/prerm packaging/linux/deb/postrm
  packaging/macos/scripts/preinstall packaging/macos/scripts/postinstall
)
BASH_SCRIPTS=(
  packaging/linux/build-packages.sh packaging/macos/build-pkg.sh
  scripts/package-linux.sh scripts/package-macos.sh scripts/test-packaging.sh
  scripts/install-agent.sh scripts/build-agent.sh
  scripts/deploy/jamf/stage-ca.sh scripts/deploy/jamf/enrol-agent.sh scripts/deploy/jamf/build-pkg.sh
  scripts/deploy/intune/macos-platform-script.sh
  scripts/test-signing.sh scripts/sign/sign-detached.sh scripts/sign/sign-rpms.sh
  scripts/sign/make-apt-repo.sh scripts/sign/make-yum-repo.sh
  scripts/linux/release-isolation-breakglass.sh
  agent/securityiq-agent/cmd/devcp/scripts/linux-soak.sh
)
# Sourced, not run: syntax only.
BASH_LIBS=(scripts/sign/gpg-lib.sh)
for f in "${SH_SCRIPTS[@]}"; do check "sh -n $f" sh -n "$ROOT/$f"; done
for f in "${BASH_SCRIPTS[@]}" "${BASH_LIBS[@]}"; do check "bash -n $f" bash -n "$ROOT/$f"; done
if command -v shellcheck >/dev/null 2>&1; then
  for f in "${SH_SCRIPTS[@]}"; do check_shown "shellcheck $f" shellcheck -s sh "$ROOT/$f"; done
  for f in "${BASH_SCRIPTS[@]}" "${BASH_LIBS[@]}"; do check_shown "shellcheck $f" shellcheck -s bash -x "$ROOT/$f"; done
else
  skip "shellcheck not installed"
fi
for f in "${SH_SCRIPTS[@]}" "${BASH_SCRIPTS[@]}"; do
  [ -x "$ROOT/$f" ] || fail "$f is not executable in git"
done

# ── 2. systemd units ────────────────────────────────────────────────────────
echo "2. systemd units"
UNIT="$ROOT/packaging/linux/systemd/securityiq-agent.service"
want() { # want <file> <regex> <description>
  if grep -Eq "$2" "$1"; then pass "$3"; else fail "$3"; fi
}
want "$UNIT" '^DefaultDependencies=no$'                       "agent unit: DefaultDependencies=no"
want "$UNIT" '^Before=network-pre\.target$'                   "agent unit: Before=network-pre.target"
want "$UNIT" '^Wants=network-pre\.target$'                    "agent unit: Wants=network-pre.target"
want "$UNIT" '^ExecStartPre=-\+/usr/sbin/restorecon -i /usr/bin/securityiq-agent( |$)' "agent unit: restorecon of the binary before start (SELinux label after self-update)"
want "$ROOT/packaging/linux/selinux/securityiq.fc" '^/usr/bin/securityiq-agent\(\\\.new\|\\\.previous\)\?' "SELinux .fc: covers .new and .previous"
want "$ROOT/packaging/linux/package-hooks" 'NETWORK-ISOLATED' "package-hooks remove: warns when the host is isolated"
want "$UNIT" '^After=local-fs\.target'                        "agent unit: After=local-fs.target"
want "$UNIT" '^Conflicts=shutdown\.target$'                   "agent unit: Conflicts=shutdown.target"
want "$UNIT" '^RequiresMountsFor=.*/var/lib/securityiq'       "agent unit: RequiresMountsFor state dir"
want "$UNIT" '^Restart=always$'                               "agent unit: Restart=always"
want "$UNIT" '^StartLimitIntervalSec=0$'                      "agent unit: never stops restarting"
want "$UNIT" '^NoNewPrivileges=yes$'                          "agent unit: NoNewPrivileges=yes"
want "$UNIT" '^ProtectSystem=full$'                           "agent unit: ProtectSystem=full"
want "$UNIT" '^ReadWritePaths=/var/lib/securityiq$'           "agent unit: ReadWritePaths state dir"
want "$UNIT" '^StateDirectory=securityiq$'                    "agent unit: StateDirectory=securityiq"
want "$UNIT" '^StateDirectoryMode=0700$'                      "agent unit: StateDirectoryMode=0700"
want "$UNIT" '^ExecStart=/usr/bin/securityiq-agent serve --ca /etc/securityiq/ca\.pem$' "agent unit: ExecStart runs serve with the CA pin (SR-05)"
want "$UNIT" '^ConditionPathExists=/var/lib/securityiq/controlplane\.json$' "agent unit: waits for enrolment"
want "$UNIT" '^CapabilityBoundingSet=.*CAP_NET_ADMIN'         "agent unit: keeps CAP_NET_ADMIN for nft"
if grep -Eq '^(After|Wants|Requires)=.*network-online\.target' "$UNIT"; then
  fail "agent unit must not wait for network-online.target"
else
  pass "agent unit: does not wait for network-online.target"
fi
if grep -Eq '^ProtectSystem=strict' "$UNIT"; then fail "agent unit: ProtectSystem=strict would block quarantine"; fi
if command -v systemd-analyze >/dev/null 2>&1; then
  # Verify against a root holding the executables the units name.
  VR="$WORK/verify-root"
  install -D -m 0755 /bin/true "$VR/usr/bin/securityiq-agent"
  install -D -m 0755 /bin/true "$VR/usr/libexec/securityiq-agent/apply-update"
  install -d "$VR/usr/lib/systemd/system"
  # The host's standard targets, slices and sockets, so dependencies resolve.
  for u in /usr/lib/systemd/system/*.target /usr/lib/systemd/system/*.slice /usr/lib/systemd/system/*.socket; do
    [ -f "$u" ] && cp "$u" "$VR/usr/lib/systemd/system/"
  done
  cp "$ROOT"/packaging/linux/systemd/securityiq-agent*.service \
     "$ROOT"/packaging/linux/systemd/securityiq-agent-update.{path,timer} "$VR/usr/lib/systemd/system/"
  out="$(cd "$VR/usr/lib/systemd/system" && systemd-analyze verify --root="$VR" \
          securityiq-agent.service securityiq-agent-watchdog.service securityiq-agent-update.service \
          securityiq-agent-update.path securityiq-agent-update.timer 2>&1 || true)"
  # Without --root support, the only acceptable complaints are missing executables.
  out="$(printf '%s\n' "$out" | grep -v 'is not executable' | grep -v '^$' || true)"
  if [ -z "$out" ]; then pass "systemd-analyze verify (5 units)"; else fail "systemd-analyze verify: $out"; fi
  score="$(systemd-analyze security --offline=yes "$UNIT" 2>/dev/null | tail -n 1 || true)"
  [ -n "$score" ] && echo "        $score"
else
  skip "systemd-analyze not installed (field lint above still ran)"
fi

# ── 3. XML (plists, WiX) ────────────────────────────────────────────────────
echo "3. launchd plists and WiX source"
XML_FILES=(packaging/macos/com.securityiq.agent.plist packaging/macos/com.securityiq.agent.updater.plist
           packaging/windows/agent.wxs)
if command -v xmllint >/dev/null 2>&1; then
  for f in "${XML_FILES[@]}"; do check "xmllint $f" xmllint --noout --nonet "$ROOT/$f"; done
elif command -v python3 >/dev/null 2>&1; then
  for f in "${XML_FILES[@]}"; do check "XML parse $f" python3 -I -c 'import sys,xml.dom.minidom as m; m.parse(sys.argv[1])' "$ROOT/$f"; done
else
  skip "no XML parser"
fi
PLIST="$ROOT/packaging/macos/com.securityiq.agent.plist"
want "$PLIST" '<key>RunAtLoad</key>'                         "plist: RunAtLoad present"
if tr -d ' \n\t' < "$PLIST" | grep -q '<key>RunAtLoad</key><true/>'; then pass "plist: RunAtLoad true"; else fail "plist: RunAtLoad true"; fi
want "$PLIST" '<key>KeepAlive</key>'                         "plist: KeepAlive"
if tr -d ' \n\t' < "$PLIST" | grep -q '<string>serve</string><string>--config</string><string>/Library/SecurityIQ/etc/config.json</string><string>--ca</string><string>/Library/SecurityIQ/etc/ca.pem</string></array>'; then
  pass "plist: serve pins the CA (SR-05)"
else
  fail "plist: ProgramArguments must end with --ca /Library/SecurityIQ/etc/ca.pem"
fi
want "$ROOT/packaging/macos/com.securityiq.agent.updater.plist" '/Library/Application Support/SecurityIQ/artifacts/' "updater plist: watches the new state path"
want "$ROOT/packaging/macos/scripts/preinstall" 'no CA pin'                  "pkg preinstall: refuses to install without a CA pin"
want "$ROOT/packaging/macos/scripts/postinstall" '^STATE="/Library/Application Support/SecurityIQ"$' "pkg postinstall: state in /Library/Application Support/SecurityIQ"
want "$ROOT/packaging/macos/scripts/postinstall" 'SECURE_DIR" --no-links --gid 0 0700 "\$STATE"' "pkg postinstall: state root:wheel 0700, no links (agent start-up check)"
WXS="$ROOT/packaging/windows/agent.wxs"
want "$WXS" '<Property Id="ENROLMENT_TOKEN"[^>]*Hidden="yes"'  "wxs: ENROLMENT_TOKEN is Hidden"
want "$WXS" '<Property Id="SERVER_URL"'                        "wxs: SERVER_URL property"
want "$WXS" 'HideTarget="yes"'                                 "wxs: configure action hides its command line"
want "$WXS" 'Sddl="D:PAI\(A;OICI;FA;;;SY\)\(A;OICI;FA;;;BA\)"' "wxs: state dir ACL SYSTEM + Administrators only"
want "$WXS" '<ServiceInstall'                                  "wxs: ServiceInstall"
want "$WXS" 'Name="SecurityIQAgent"'                           "wxs: service name matches service_windows.go"
# SR-10: the token never reaches a child command line.
if grep -E 'ExeCommand=' "$WXS" | grep -q 'ENROLMENT_TOKEN\]'; then
  fail "wxs: a custom action command line carries [ENROLMENT_TOKEN]"
else
  pass "wxs: no custom action command line carries the token"
fi
want "$WXS" '<Property Id="StageEnrolmentToken" Hidden="yes"'  "wxs: staged-token CustomActionData is Hidden"
want "$WXS" 'Id="SetStageEnrolmentToken"[^>]*'                  "wxs: token staged through CustomActionData"
grep -A5 'Id="SetStageEnrolmentToken"' "$WXS" | grep -q 'HideTarget="yes"' && pass "wxs: token-staging action hides its target" || fail "wxs: token-staging action must be HideTarget"
want "$WXS" 'Action="RollbackStagedToken"'                     "wxs: rollback removes a staged token"
# SR-06: the state folder is taken over before anything is written into it.
want "$WXS" '<Custom Action="PrepareStateDir" After="InstallFiles"' "wxs: state folder taken over right after InstallFiles"
# SR-05: the CA pin is mandatory: checked before anything changes, passed
# to the configure action, and on the service's command line.
want "$WXS" '<Custom Action="CheckCaPin" After="LaunchConditions"'  "wxs: CA pin checked before anything is installed"
want "$WXS" 'install-agent.ps1.* -CaFile &quot;\[CA_FILE\]&quot; -PackagePath &quot;\[OriginalDatabase\]&quot;' "wxs: configure action gets CA_FILE and the MSI's folder"
want "$WXS" 'Arguments="serve --config &quot;\[CommonAppDataFolder\]SecurityIQ\\config.json&quot; --ca &quot;\[CommonAppDataFolder\]SecurityIQ\\ca.pem&quot;"' "wxs: service pins the CA"
PS1="$ROOT/scripts/install-agent.ps1"
APS1="$ROOT/packaging/windows/apply-update.ps1"
if grep -Eq '^\s*\[string\]\$Token,' "$PS1"; then fail "install-agent.ps1 still takes -Token"; else pass "install-agent.ps1 has no -Token parameter"; fi
want "$PS1" "'\*S-1-5-18:\(OI\)\(CI\)F', '\*S-1-5-32-544:\(OI\)\(CI\)F'" "install-agent.ps1: icacls grants by well-known SID"
want "$PS1" "'/setowner', '\*S-1-5-32-544'"                   "install-agent.ps1: owner Administrators by SID"
want "$PS1" 'untrusted-'                                       "install-agent.ps1: untrusted state is moved aside"
want "$PS1" 'serve --config \\`"\$ConfigPath\\`" --ca \\`"\$CaPath\\`"'  "install-agent.ps1: service pins the CA"
want "$PS1" '^\$CaSource = Resolve-CaSource$'                "install-agent.ps1: CA resolved before anything changes"
want "$PS1" '^Set-StateDirAcl$'                               "install-agent.ps1: owner/DACL re-applied after join (agent start-up check)"

# SR-05: the waivers are gone everywhere (the refusal messages excepted).
waiver="$(cd "$ROOT" && grep -rnE 'allow-system-roots|ALLOW_SYSTEM_ROOTS|AllowSystemRoots|allow-insecure-http|ALLOW_INSECURE_HTTP|AllowInsecureHttp' \
           scripts packaging .github/workflows docs/AGENT-DEPLOYMENT.md | grep -v 'removed' | grep -v '^scripts/test-packaging.sh:' || true)"
if [ -z "$waiver" ]; then pass "no CA-pin or plain-http waiver left in scripts, packaging, CI or docs"; else fail "waiver references left: $waiver"; fi
if (cd "$ROOT" && grep -rn 'usr/local/var/securityiq' scripts .github/workflows docs/AGENT-DEPLOYMENT.md | grep -v '^scripts/test-packaging.sh:' >/dev/null); then
  fail "old macOS state path /usr/local/var/securityiq outside the postinstall migration"
else
  pass "old macOS state path only in the postinstall migration"
fi
# SR-13: no predictable temp files in SYSTEM-run scripts.
for f in "$PS1" "$APS1"; do
  if grep -Eq 'env:TEMP|\$PID\.(txt|out)' "$f"; then fail "$(basename "$f"): predictable temp file"; else pass "$(basename "$f"): no temp files"; fi
done

# ── 4. build and inspect the Linux packages ─────────────────────────────────
echo "4. Linux packages"
if [ -z "$BINARY" ]; then
  BINARY="$WORK/securityiq-agent-linux-amd64"
  (cd "$ROOT/agent/securityiq-agent" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/securityiq/agent/internal/collect.AgentVersion=9.8.7" -o "$BINARY" ./cmd/agent)
fi
if [ -z "$DEVCP" ] && command -v go >/dev/null 2>&1; then
  DEVCP="$WORK/devcp"
  (cd "$ROOT/agent/securityiq-agent" && CGO_ENABLED=0 go build -trimpath -o "$DEVCP" ./cmd/devcp) || DEVCP=""
fi
PK="$WORK/pkgs"
"$ROOT/packaging/linux/build-packages.sh" --version 9.8.7 --arch amd64 --binary "$BINARY" --out "$PK" >/dev/null
TGZ="$PK/securityiq-agent_9.8.7_linux_amd64.tar.gz"
check "tar.gz built" test -s "$TGZ"
listing="$(tar -tvzf "$TGZ")"
expect_mode() { # expect_mode <listing> <mode> <path suffix>
  if printf '%s\n' "$1" | grep -Eq "^$2 0/0 .* [^ ]*$3\$"; then pass "tar: $3 $2 root"; else fail "tar: $3 expected $2 owned 0/0"; fi
}
T=securityiq-agent_9.8.7_linux_amd64
expect_mode "$listing" '-rwxr-xr-x' "$T/install.sh"
expect_mode "$listing" '-rwxr-xr-x' "$T/root/usr/bin/securityiq-agent"
expect_mode "$listing" '-rwxr-xr-x' "$T/root/usr/libexec/securityiq-agent/securityiq-enrol"
expect_mode "$listing" '-rwxr-xr-x' "$T/root/usr/libexec/securityiq-agent/package-hooks"
expect_mode "$listing" '-rwxr-xr-x' "$T/root/usr/libexec/securityiq-agent/apply-update"
expect_mode "$listing" '-rwxr-xr-x' "$T/root/usr/libexec/securityiq-agent/secure-dir"
expect_mode "$listing" '-rw-r--r--' "$T/root/usr/lib/systemd/system/securityiq-agent.service"
expect_mode "$listing" '-rw-r--r--' "$T/root/usr/share/securityiq-agent/agent.env.example"
expect_mode "$listing" '-rw-r--r--' "$T/root/usr/share/doc/securityiq-agent/README.md"
if printf '%s\n' "$listing" | grep -Eq 'enrol\.env|controlplane\.json|\.pem$|\.key$|\.token$'; then
  fail "tar contains secret-looking files"
else
  pass "tar contains no secrets, state or keys"
fi
if printf '%s\n' "$listing" | grep -q '/var/lib/securityiq'; then fail "tar ships the state dir"; else pass "tar does not ship state"; fi
(mkdir -p "$WORK/x" && tar -xzf "$TGZ" -C "$WORK/x" && cd "$WORK/x/$T" && cd root && sha256sum -c --quiet ../SHA256SUMS) \
  && pass "tar SHA256SUMS verify" || fail "tar SHA256SUMS verify"
check "bundled binary reports 9.8.7" sh -c "'$WORK/x/$T/root/usr/bin/securityiq-agent' version | grep -q ' 9.8.7 '"

if command -v dpkg-deb >/dev/null 2>&1; then
  DEB="$PK/securityiq-agent_9.8.7_amd64.deb"
  check ".deb built" test -s "$DEB"
  dl="$(dpkg-deb -c "$DEB")"
  if printf '%s\n' "$dl" | grep -Eq '^-rwxr-xr-x root/root .* \./usr/bin/securityiq-agent$'; then pass "deb: binary 0755 root"; else fail "deb: binary mode/owner"; fi
  if printf '%s\n' "$dl" | grep -Eq '^-rw-r--r-- root/root .* \./usr/lib/systemd/system/securityiq-agent\.service$'; then pass "deb: unit 0644 root"; else fail "deb: unit mode/owner"; fi
  check "deb: control has version 9.8.7" sh -c "dpkg-deb -f '$DEB' Version | grep -qx 9.8.7"
  dpkg-deb -e "$DEB" "$WORK/debctl"
  for s in postinst prerm postrm; do check "deb: $s executable" test -x "$WORK/debctl/$s"; done
  check "deb: purge deletes state" grep -q 'rm -rf /var/lib/securityiq' "$WORK/debctl/postrm"
  if grep -q '/var/lib/securityiq' "$WORK/debctl/prerm"; then fail "deb: prerm touches state"; else pass "deb: prerm leaves state alone"; fi
else
  skip "dpkg-deb not installed"
fi

# ── 5. secure-dir: take over pre-owned directories (SR-06) ─────────────────
echo "5. secure-dir (pre-owned state directory)"
SD="$ROOT/packaging/common/secure-dir"
ME="$(id -u)" MYG="$(id -g)"
OTHER=4242
SDW="$WORK/sd"
mkdir -p "$SDW" && chmod 0755 "$SDW"
sd() { "$SD" --uid "$ME" --gid "$MYG" "$@"; }
aside_count() { find "$SDW" -maxdepth 1 -name "$1.untrusted-*" | wc -l; }
mode_owner() { stat -c '%a %u' "$1"; }

check "absent dir is created" sd 0700 "$SDW/fresh"
[ "$(mode_owner "$SDW/fresh")" = "700 $ME" ] && pass "created 0700, trusted owner" || fail "created as $(mode_owner "$SDW/fresh")"
echo keep > "$SDW/fresh/controlplane.json"
check "clean dir is kept" sd 0700 "$SDW/fresh"
[ -f "$SDW/fresh/controlplane.json" ] && [ "$(aside_count fresh)" -eq 0 ] && pass "clean dir keeps its files" || fail "clean dir was moved"
chmod 0755 "$SDW/fresh"; sd 0700 "$SDW/fresh"
[ "$(mode_owner "$SDW/fresh")" = "700 $ME" ] && pass "loose mode tightened to 0700" || fail "mode $(mode_owner "$SDW/fresh")"

mkdir -p "$SDW/target" && echo victim > "$SDW/target/file"
ln -s "$SDW/target" "$SDW/linked"
check "symlinked dir: --check exits 3" sh -c '"$0" --check --uid "$1" --gid "$2" 0700 "$3"; [ $? -eq 3 ]' "$SD" "$ME" "$MYG" "$SDW/linked"
sd 0700 "$SDW/linked" 2>/dev/null
[ -d "$SDW/linked" ] && [ ! -L "$SDW/linked" ] && [ "$(aside_count linked)" -eq 1 ] && pass "symlink moved aside, real dir created" || fail "symlinked state dir not replaced"
[ "$(cat "$SDW/target/file" 2>/dev/null)" = victim ] && pass "symlink target untouched" || fail "symlink target changed"

mkdir -p "$SDW/planted/sub" && chmod 0777 "$SDW/planted/sub" && echo planted > "$SDW/planted/controlplane.json"
sd 0700 "$SDW/planted" 2>/dev/null
[ ! -e "$SDW/planted/controlplane.json" ] && [ "$(aside_count planted)" -eq 1 ] && pass "world-writable child dir: tree moved aside" || fail "world-writable child dir accepted"
[ "$(cat "$SDW"/planted.untrusted-*/controlplane.json)" = planted ] && pass "moved-aside data kept for review" || fail "moved-aside data lost"


# A link the trusted owner made: allowed in the configuration directory,
# but the agent refuses ANY link in its state tree, so --no-links moves it.
mkdir -p "$SDW/ownlink" && echo keep > "$SDW/ownlink/controlplane.json" && ln -s controlplane.json "$SDW/ownlink/alias"
check "own link, default: kept" sd 0700 "$SDW/ownlink"
[ "$(aside_count ownlink)" -eq 0 ] && pass "own link without --no-links: dir kept" || fail "own link without --no-links: moved"
check "own link, --no-links --check: exits 3" sh -c '"$0" --check --no-links --uid "$1" --gid "$2" 0700 "$3"; [ $? -eq 3 ]' "$SD" "$ME" "$MYG" "$SDW/ownlink"
sd --no-links 0700 "$SDW/ownlink" 2>/dev/null
[ ! -e "$SDW/ownlink/alias" ] && [ "$(aside_count ownlink)" -eq 1 ] && pass "own link with --no-links: tree moved aside" || fail "own link with --no-links: kept"

mkdir -p "$SDW/unsafe-parent" && chmod 0777 "$SDW/unsafe-parent"
check "world-writable parent: refused" sh -c '! "$0" --uid "$1" --gid "$2" 0700 "$3" 2>/dev/null' "$SD" "$ME" "$MYG" "$SDW/unsafe-parent/state"
[ ! -e "$SDW/unsafe-parent/state" ] && pass "world-writable parent: nothing created" || fail "created under a world-writable parent"
check "relative path refused" sh -c '! "$0" 0700 relative/dir 2>/dev/null' "$SD"

if [ "$ME" -eq 0 ]; then
  # A directory another uid created before the install, holding a planted
  # credential file: the attack in SR-06.
  mkdir -p "$SDW/foreign" && echo planted > "$SDW/foreign/controlplane.json"
  chown -R "$OTHER:$OTHER" "$SDW/foreign"
  check "foreign-owned dir: --check exits 3" sh -c '"$0" --check 0700 "$1"; [ $? -eq 3 ]' "$SD" "$SDW/foreign"
  "$SD" 0700 "$SDW/foreign" 2>/dev/null
  [ "$(mode_owner "$SDW/foreign")" = "700 0" ] && [ ! -e "$SDW/foreign/controlplane.json" ] && pass "foreign-owned dir replaced by an empty root 0700 dir" || fail "foreign-owned dir: $(mode_owner "$SDW/foreign")"
  [ "$(stat -c %u "$SDW"/foreign.untrusted-*)" = "$OTHER" ] && pass "foreign dir moved aside unchanged" || fail "foreign dir not moved aside"
  # Root-owned top, foreign-owned file inside (an old installer fixed the top only).
  mkdir -p "$SDW/half" && echo planted > "$SDW/half/config.json" && chown "$OTHER" "$SDW/half/config.json"
  "$SD" 0700 "$SDW/half" 2>/dev/null
  [ ! -e "$SDW/half/config.json" ] && pass "root top, foreign file inside: moved aside" || fail "foreign file inside a root dir accepted"
  # A link another user made inside a root-owned tree.
  mkdir -p "$SDW/inner" && ln -s /etc/passwd "$SDW/inner/controlplane.json" && chown -h "$OTHER" "$SDW/inner/controlplane.json"
  "$SD" 0700 "$SDW/inner" 2>/dev/null
  [ ! -e "$SDW/inner/controlplane.json" ] && pass "foreign symlink inside the tree: moved aside" || fail "foreign symlink inside the tree accepted"
  # Quarantined samples keep their owner and must not cost the enrolment.
  mkdir -p "$SDW/q/modules/respond/quarantine" && echo x > "$SDW/q/controlplane.json"
  echo sample > "$SDW/q/modules/respond/quarantine/q0123.bin" && chown "$OTHER" "$SDW/q/modules/respond/quarantine/q0123.bin"
  "$SD" 0700 "$SDW/q" 2>/dev/null
  [ -f "$SDW/q/controlplane.json" ] && pass "quarantined sample owned by a user: state kept" || fail "quarantine sample made the state untrusted"
  # A foreign-owned parent: refuse, change nothing.
  mkdir -p "$SDW/fparent" && chown "$OTHER" "$SDW/fparent"
  check "foreign-owned parent: refused" sh -c '! "$0" 0700 "$1" 2>/dev/null' "$SD" "$SDW/fparent/state"
else
  skip "foreign-uid cases need root (chown); ran the symlink and permission cases with uid $ME as owner"
  check "own dir untrusted for root (--check)" sh -c 'mkdir -p "$1/mine" && "$0" --check --uid 0 --gid 0 0700 "$1/mine" >/dev/null 2>&1; [ $? -ne 0 ]' "$SD" "$SDW"
fi

# ── 6. sandbox install / upgrade / uninstall / purge ────────────────────────
echo "6. sandbox install (private mount namespace, overlay /usr /etc /var)"
sandbox_ok=0
if [ "$SANDBOX" -eq 1 ] && [ "$(id -u)" -eq 0 ] && command -v unshare >/dev/null 2>&1; then
  mkdir -p "$WORK/probe/u" "$WORK/probe/w"
  if unshare -m sh -c "mount --make-rprivate / && mount -t overlay overlay -o lowerdir=/usr,upperdir=$WORK/probe/u,workdir=$WORK/probe/w /usr" 2>/dev/null; then
    sandbox_ok=1
  fi
fi
if [ "$sandbox_ok" -eq 1 ]; then
  for d in usr etc var; do mkdir -p "$WORK/ovl/$d/u" "$WORK/ovl/$d/w"; done
  cat > "$WORK/sandbox.sh" <<'SANDBOX'
set -u
W="$1"; PKG="$2"; CAPEM="$3"; DEVCP="${4:-}"
mount --make-rprivate /
for d in usr etc var; do
  mount -t overlay overlay -o "lowerdir=/$d,upperdir=$W/ovl/$d/u,workdir=$W/ovl/$d/w" "/$d"
done
# No systemd in the sandbox: package-hooks must cope (have_systemd false).
mount -t tmpfs tmpfs /run
rc=0
ok()  { echo "  ok    $*"; }
bad() { echo "  FAIL  $*"; rc=1; }
mode_of() { stat -c '%a %U' "$1" 2>/dev/null; }
noenv() { env -u SECURITYIQ_ENROLMENT_SECRET -u SECURITYIQ_ENROLMENT_SECRET_FILE -u SECURITYIQ_CA_FILE -u SECURITYIQ_SERVER "$@"; }
ENROL=/usr/libexec/securityiq-agent/securityiq-enrol

cd "$PKG"
OTHER=4242
rm -rf /etc/securityiq /var/lib/securityiq

# SR-05: no CA pin anywhere -> the install stops before anything is copied.
out="$(noenv ./install.sh 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'no CA pin' && ok "install without a CA pin refused: $(echo "$out" | head -n 1)" || bad "install without a CA pin: exit $e: $out"
[ ! -e /usr/bin/securityiq-agent ] && ok "nothing installed without a CA pin" || bad "files copied before the CA check"

# SR-06: before the first install a non-root user owns the state and config
# directories, with a planted credential file and an agent.env that would run
# a command if it were ever sourced. The installer must move both aside.
# The CA pin is staged next to install.sh (as an admin would next to the tarball).
mkdir -p /var/lib/securityiq /etc/securityiq
echo '{"planted":true}' > /var/lib/securityiq/controlplane.json
printf 'SECURITYIQ_SERVER=https://127.0.0.1:9\ntouch /var/sandbox-pwned\n' > /etc/securityiq/agent.env
chown -R "$OTHER:$OTHER" /var/lib/securityiq /etc/securityiq
cp "$CAPEM" "$PKG/ca.pem"
out="$(noenv ./install.sh 2>&1)" || bad "install over pre-owned dirs exited non-zero: $out"
rm -f "$PKG/ca.pem"
echo "$out" | grep -q "using the CA pin $PKG/ca.pem" && ok "ca.pem staged next to install.sh used" || bad "staged ca.pem not used: $out"
cmp -s /etc/securityiq/ca.pem "$CAPEM" && [ "$(mode_of /etc/securityiq/ca.pem)" = "644 root" ] && ok "CA pin installed as /etc/securityiq/ca.pem (root 0644)" || bad "ca.pem: $(mode_of /etc/securityiq/ca.pem)"
[ "$(mode_of /var/lib/securityiq)" = "700 root" ] && [ ! -e /var/lib/securityiq/controlplane.json ] && ok "pre-owned state dir replaced (root 0700, empty)" || bad "pre-owned state dir: $(mode_of /var/lib/securityiq) $(ls -A /var/lib/securityiq)"
[ "$(stat -c %u /var/lib/securityiq.untrusted-* 2>/dev/null)" = "$OTHER" ] && ok "pre-owned state dir moved aside, not deleted" || bad "pre-owned state dir not moved aside"
[ "$(stat -c '%a %U' /etc/securityiq)" = "755 root" ] && ok "pre-owned config dir replaced (root 0755)" || bad "config dir is $(stat -c '%a %U' /etc/securityiq)"
grep -q sandbox-pwned /etc/securityiq/agent.env && bad "planted agent.env kept" || ok "planted agent.env not used"
$ENROL --no-start --timeout 1 >/dev/null 2>&1
[ ! -e /var/sandbox-pwned ] && ok "planted agent.env never sourced" || bad "planted agent.env was executed"
echo "$out" | grep -q 'moved it aside' && ok "installer reports the take-over" || bad "no take-over warning: $out"
rm -rf /var/lib/securityiq.untrusted-* /etc/securityiq.untrusted-* /var/lib/securityiq /etc/securityiq

# A symlinked state dir pointing at a root-only directory is replaced, and
# the link's target is not touched.
mkdir -p /var/sandbox-target && chmod 0711 /var/sandbox-target
ln -s /var/sandbox-target /var/lib/securityiq
noenv SECURITYIQ_CA_FILE="$CAPEM" ./install.sh >/dev/null 2>&1 || bad "install over a symlinked state dir failed"
[ -d /var/lib/securityiq ] && [ ! -L /var/lib/securityiq ] && ok "symlinked state dir replaced by a real dir" || bad "symlinked state dir kept"
[ "$(stat -c %a /var/sandbox-target)" = 711 ] && ok "symlink target left alone" || bad "symlink target changed"
rm -rf /var/lib/securityiq.untrusted-* /var/sandbox-target /var/lib/securityiq /etc/securityiq

out="$(noenv SECURITYIQ_CA_FILE="$CAPEM" ./install.sh 2>&1)" || bad "install without token exited non-zero: $out"
echo "$out" | grep -q 'NOT enrolled' && ok "install without token: installed, not enrolled" || bad "no 'NOT enrolled' notice: $out"
[ "$(mode_of /var/lib/securityiq)" = "700 root" ] && ok "state dir 0700 root" || bad "state dir is $(mode_of /var/lib/securityiq)"
[ "$(mode_of /usr/bin/securityiq-agent)" = "755 root" ] && ok "binary 0755 root" || bad "binary $(mode_of /usr/bin/securityiq-agent)"
[ "$(mode_of /etc/securityiq/agent.env)" = "644 root" ] && ok "agent.env 0644 (no secrets in it)" || bad "agent.env $(mode_of /etc/securityiq/agent.env)"
grep -q SECRET= /etc/securityiq/agent.env && bad "agent.env holds a secret" || ok "agent.env holds no secret"
grep -q '^SECURITYIQ_CA_ARGS' /etc/securityiq/agent.env && bad "agent.env still has SECURITYIQ_CA_ARGS" || ok "agent.env has no CA_ARGS (the unit pins the CA)"
grep -qx 'ExecStart=/usr/bin/securityiq-agent serve --ca /etc/securityiq/ca.pem' /usr/lib/systemd/system/securityiq-agent.service && ok "installed unit runs serve --ca /etc/securityiq/ca.pem" || bad "installed unit ExecStart"

# Upgrade from a release that wrote SECURITYIQ_CA_ARGS: the line is dropped.
echo 'SECURITYIQ_CA_ARGS=--ca /etc/securityiq/ca.pem' >> /etc/securityiq/agent.env
noenv ./install.sh >/dev/null 2>&1 || bad "upgrade with an installed ca.pem failed"
grep -q '^SECURITYIQ_CA_ARGS' /etc/securityiq/agent.env && bad "legacy SECURITYIQ_CA_ARGS kept" || ok "upgrade drops the legacy SECURITYIQ_CA_ARGS line"

# The package hooks (.deb postinst, .rpm %post) fail without a CA pin.
mv /etc/securityiq/ca.pem /var/sandbox-ca.keep
out="$(noenv /usr/libexec/securityiq-agent/package-hooks configure 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'no CA pin' && ok "package hook without a CA pin fails the install" || bad "package hook without CA: exit $e: $out"

# SR-05 in the enrol helper: no CA -> exit 3; waivers and http:// refused.
out="$(SECURITYIQ_ENROLMENT_SECRET=sandbox-not-a-real-token $ENROL --server https://127.0.0.1:9 --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -eq 3 ] && echo "$out" | grep -q 'no CA pin' && ok "enrolment without a CA pin refused (exit 3)" || bad "no-CA enrolment (exit $e): $out"
mv /var/sandbox-ca.keep /etc/securityiq/ca.pem
for opt in --allow-system-roots --allow-insecure-http; do
  out="$(SECURITYIQ_ENROLMENT_SECRET=sandbox-not-a-real-token $ENROL --server https://127.0.0.1:9 $opt --no-start --timeout 5 2>&1)"; e=$?
  [ "$e" -eq 2 ] && echo "$out" | grep -q 'was removed' && ok "$opt refused (removed)" || bad "$opt: exit $e: $out"
done
out="$(SECURITYIQ_ENROLMENT_SECRET=sandbox-not-a-real-token $ENROL --server http://127.0.0.1:9 --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'https://' && ok "http:// server URL refused" || bad "http:// accepted (exit $e): $out"

# enrol.env with a loose mode is refused (fail closed). Its CA pin is a
# different certificate path: it must replace the installed one.
cp "$CAPEM" /var/sandbox-ca.pem
rm -f /etc/securityiq/ca.pem
printf 'SECURITYIQ_SERVER=https://127.0.0.1:9\nSECURITYIQ_ENROLMENT_SECRET=sandbox-not-a-real-token\nSECURITYIQ_CA_FILE=/var/sandbox-ca.pem\n' > /etc/securityiq/enrol.env
chmod 0644 /etc/securityiq/enrol.env
out="$($ENROL --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'must be mode 0600' && ok "enrol.env 0644 refused" || bad "loose enrol.env accepted (exit $e): $out"

# 0600: token is used; unreachable server -> enrolment fails, file kept for a retry.
chmod 0600 /etc/securityiq/enrol.env
out="$($ENROL --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -eq 1 ] && ok "enrol.env 0600 used; unreachable server -> exit 1" || bad "expected exit 1, got $e: $out"
[ -f /etc/securityiq/enrol.env ] && ok "enrol.env kept after a failed enrolment" || bad "enrol.env deleted after a failure"
grep -q '^SECURITYIQ_SERVER=https://127.0.0.1:9$' /etc/securityiq/agent.env && ok "server URL from enrol.env written to agent.env" || bad "server URL not taken from enrol.env"
cmp -s /etc/securityiq/ca.pem /var/sandbox-ca.pem && ok "CA pin from enrol.env installed" || bad "CA pin from enrol.env not installed"
grep -rq 'sandbox-not-a-real-token' /etc/securityiq/agent.env /var/lib/securityiq 2>/dev/null && bad "token written to disk" || ok "token not written to config or state"

# Symlinked enrol.env is refused.
mv /etc/securityiq/enrol.env /etc/securityiq/enrol.real
ln -s /etc/securityiq/enrol.real /etc/securityiq/enrol.env
out="$($ENROL --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'regular file' && ok "symlinked enrol.env refused" || bad "symlink accepted: $out"
rm -f /etc/securityiq/enrol.env; mv /etc/securityiq/enrol.real /etc/securityiq/enrol.env

# SR-10: a token file must be root-only; a looser one is refused, a good one
# is used (and kept after a failed enrolment, for a retry).
mv /etc/securityiq/enrol.env /etc/securityiq/enrol.keep
TF=/var/sandbox.token
printf 'sandbox-not-a-real-token\n' > "$TF"; chmod 0644 "$TF"
out="$(SECURITYIQ_ENROLMENT_SECRET_FILE=$TF $ENROL --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'must be mode 0600' && ok "token file 0644 refused" || bad "loose token file accepted (exit $e): $out"
chmod 0600 "$TF"; chown "$OTHER" "$TF"
out="$(SECURITYIQ_ENROLMENT_SECRET_FILE=$TF $ENROL --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'owned by root' && ok "token file owned by another user refused" || bad "foreign token file accepted (exit $e): $out"
chown 0 "$TF"
out="$(SECURITYIQ_ENROLMENT_SECRET_FILE=$TF $ENROL --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -eq 1 ] && [ -f "$TF" ] && ok "root 0600 token file used; kept after a failed enrolment" || bad "root token file: exit $e: $out"
rm -f "$TF"
mv /etc/securityiq/enrol.keep /etc/securityiq/enrol.env

# Already enrolled (credentials present): env file removed, exit 0.
echo '{"tenant_id":"sandbox"}' > /var/lib/securityiq/controlplane.json
echo 'keep-me' > /var/lib/securityiq/spool-marker
out="$($ENROL --no-start 2>&1)"; e=$?
[ "$e" -eq 0 ] && ok "already enrolled -> exit 0" || bad "already enrolled exit $e: $out"
[ ! -e /etc/securityiq/enrol.env ] && ok "enrol.env removed once enrolled" || bad "enrol.env left behind"

# Upgrade: re-running install keeps state.
noenv ./install.sh >/dev/null 2>&1 || bad "re-install (upgrade) failed"
[ -f /var/lib/securityiq/spool-marker ] && [ -f /var/lib/securityiq/controlplane.json ] && ok "upgrade keeps state" || bad "upgrade lost state"

# Uninstall keeps state; purge deletes it.
./install.sh --uninstall >/dev/null 2>&1 || bad "uninstall failed"
[ ! -e /usr/bin/securityiq-agent ] && [ ! -e /usr/lib/systemd/system/securityiq-agent.service ] && ok "uninstall removes files" || bad "uninstall left files"
[ -f /var/lib/securityiq/controlplane.json ] && ok "uninstall keeps state" || bad "uninstall deleted state"
noenv ./install.sh >/dev/null 2>&1; ./install.sh --uninstall --purge >/dev/null 2>&1 || bad "purge failed"
[ ! -e /var/lib/securityiq ] && [ ! -e /etc/securityiq ] && ok "purge deletes state and config" || bad "purge left state or config"

# ── Real enrolment and `serve` against devcp: the agent's own start-up check
# (config.SecureStateDir) must accept exactly what the installer created.
if [ -z "$DEVCP" ]; then
  echo "  skip  real serve against devcp (no devcp binary)"
  exit $rc
fi
CP="$W/cp"
PORT=$((20000 + $$ % 20000)); APORT=$((PORT + 1))
TOKEN="sandbox-devcp-$$"
SECURITYIQ_ENV=test "$DEVCP" serve -dir "$CP" -addr "127.0.0.1:$PORT" -admin-addr "127.0.0.1:$APORT" -token "$TOKEN" > "$W/devcp.log" 2>&1 &
cpid=$!
i=0; while [ $i -lt 150 ] && { [ ! -s "$CP/ca.pem" ] || [ ! -s "$CP/admin.addr" ]; }; do sleep 0.2; i=$((i + 1)); done
if [ ! -s "$CP/ca.pem" ]; then bad "devcp did not start: $(tail -n 5 "$W/devcp.log")"; kill $cpid 2>/dev/null; exit 1; fi

# Fresh install with the devcp CA and a token in the environment: the
# postinst enrols (`join`) with the pinned CA.
out="$(noenv SECURITYIQ_SERVER="https://127.0.0.1:$PORT" SECURITYIQ_CA_FILE="$CP/ca.pem" SECURITYIQ_ENROLMENT_SECRET="$TOKEN" ./install.sh 2>&1)"; e=$?
[ "$e" -eq 0 ] && [ -s /var/lib/securityiq/controlplane.json ] && ok "install enrolled against devcp with the pinned CA" || bad "enrolment against devcp: exit $e: $out $(cat /var/lib/securityiq/enrol.log 2>/dev/null)"
cmp -s /etc/securityiq/ca.pem "$CP/ca.pem" && ok "devcp CA installed as /etc/securityiq/ca.pem" || bad "devcp CA not installed"

# What the agent checks: state dir and every parent root-owned, not
# group/other-writable; no link inside; every entry root-owned.
[ "$(stat -c '%a %u' /var/lib/securityiq)" = "700 0" ] && ok "state dir root 0700 after enrolment" || bad "state dir $(stat -c '%a %u' /var/lib/securityiq)"
for p in /var/lib /var /; do
  m="$(stat -L -c '%a %u' "$p")"
  case "$m" in *" 0") [ $((0${m% *} & 022)) -eq 0 ] && ok "parent $p root-owned, not group/other-writable ($m)" || bad "parent $p writable ($m)" ;; *) bad "parent $p owner ($m)" ;; esac
done
[ -z "$(find /var/lib/securityiq -type l)" ] && ok "no symbolic link in the state tree" || bad "link in state: $(find /var/lib/securityiq -type l)"
[ -z "$(find /var/lib/securityiq ! -uid 0)" ] && ok "every state entry root-owned" || bad "non-root entry: $(find /var/lib/securityiq ! -uid 0 | head -n 1)"

# Run the unit's own ExecStart, with the unit's EnvironmentFile, as systemd would.
execstart="$(sed -n 's/^ExecStart=//p' /usr/lib/systemd/system/securityiq-agent.service)"
start_agent() {
  (
    while IFS= read -r line; do
      case "$line" in ''|'#'*) continue ;; esac
      export "${line%%=*}=${line#*=}"
    done < /etc/securityiq/agent.env
    # shellcheck disable=SC2086
    exec $execstart
  ) > "$W/serve.log" 2>&1 &
  apid=$!
}
rm -f /var/lib/securityiq/health.json
start_agent
i=0; while [ $i -lt 60 ] && [ ! -s /var/lib/securityiq/health.json ] && kill -0 $apid 2>/dev/null; do sleep 0.5; i=$((i + 1)); done
if [ -s /var/lib/securityiq/health.json ]; then
  ok "unit ExecStart ($execstart) passed the start-up state check and reached devcp"
else
  bad "serve did not report healthy: $(tail -n 15 "$W/serve.log")"
fi
grep -q 'unsafe state directory' "$W/serve.log" && bad "serve logged an unsafe state directory" || ok "serve log has no state-dir complaint"
devs="$("$DEVCP" devices -dir "$CP" 2>&1)"
echo "$devs" | grep -qi "$(hostname)" && ok "devcp lists the enrolled device" || bad "devcp devices: $devs"
kill -TERM $apid 2>/dev/null; wait $apid 2>/dev/null
# What the running agent wrote must still pass the installer's own check, or
# the next upgrade would move the enrolment aside.
/usr/libexec/securityiq-agent/secure-dir --check --no-links 0700 /var/lib/securityiq >/dev/null 2>&1 && ok "state written by serve passes secure-dir --check --no-links" || bad "secure-dir rejects the state serve wrote: $(/usr/libexec/securityiq-agent/secure-dir --check --no-links 0700 /var/lib/securityiq 2>&1)"
noenv ./install.sh >/dev/null 2>&1 || bad "upgrade after serve failed"
[ -s /var/lib/securityiq/controlplane.json ] && ! ls -d /var/lib/securityiq.untrusted-* >/dev/null 2>&1 && ok "upgrade after serve keeps the enrolment" || bad "upgrade after serve moved the state aside"

# Tamper: a file another user owns. The agent's check and the installer's
# check must both refuse it.
echo x > /var/lib/securityiq/planted && chown "$OTHER" /var/lib/securityiq/planted
start_agent
wait $apid 2>/dev/null; e=$?
[ "$e" -ne 0 ] && grep -q 'unsafe state directory' "$W/serve.log" && ok "serve refuses a state dir holding another user's file (exit $e)" || bad "serve with a foreign file: exit $e: $(tail -n 5 "$W/serve.log")"
/usr/libexec/securityiq-agent/secure-dir --check --no-links 0700 /var/lib/securityiq >/dev/null 2>&1; e=$?
[ "$e" -eq 3 ] && ok "secure-dir --check agrees (exit 3)" || bad "secure-dir --check on a foreign file: exit $e"
rm -f /var/lib/securityiq/planted
# Tamper: a root-owned link inside the state tree.
ln -s /etc/passwd /var/lib/securityiq/link
start_agent
wait $apid 2>/dev/null; e=$?
[ "$e" -ne 0 ] && grep -q 'symbolic link' "$W/serve.log" && ok "serve refuses a link in the state tree (exit $e)" || bad "serve with a link: exit $e: $(tail -n 5 "$W/serve.log")"
/usr/libexec/securityiq-agent/secure-dir --check --no-links 0700 /var/lib/securityiq >/dev/null 2>&1; e=$?
[ "$e" -eq 3 ] && ok "secure-dir --check --no-links agrees (exit 3)" || bad "secure-dir --check on a link: exit $e"
rm -f /var/lib/securityiq/link
# No CA pin: the unit's ExecStart refuses to start.
mv /etc/securityiq/ca.pem /etc/securityiq/ca.keep
start_agent
wait $apid 2>/dev/null; e=$?
[ "$e" -ne 0 ] && grep -q 'control-plane CA' "$W/serve.log" && ok "serve refuses to start without /etc/securityiq/ca.pem (exit $e)" || bad "serve without ca.pem: exit $e: $(tail -n 5 "$W/serve.log")"
mv /etc/securityiq/ca.keep /etc/securityiq/ca.pem

kill -INT $cpid 2>/dev/null; wait $cpid 2>/dev/null
./install.sh --uninstall --purge >/dev/null 2>&1
exit $rc
SANDBOX
  set +e
  # Any PEM certificate will do as a CA pin for the input checks: nothing
  # there connects successfully. The devcp part uses devcp's own CA.
  CAPEM=""
  for c in /etc/ssl/certs/*.pem; do [ -f "$c" ] && { CAPEM="$c"; break; }; done
  if [ -z "$CAPEM" ]; then
    CAPEM="$WORK/ca.pem"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/ca.key" -subj /CN=sandbox -days 1 -out "$CAPEM" >/dev/null 2>&1
  fi
  unshare -m bash "$WORK/sandbox.sh" "$WORK" "$WORK/x/$T" "$CAPEM" "$DEVCP"
  src=$?
  set -e
  [ "$src" -eq 0 ] || FAILS=$((FAILS + 1))
else
  skip "sandbox needs root, unshare and overlayfs (or --no-sandbox was given)"
fi

# ── 7. isolation break-glass in a private network namespace ─────────────────
echo "7. isolation break-glass (Linux)"
if [ "$(id -u)" -eq 0 ] && command -v unshare >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 &&
   unshare -n true 2>/dev/null; then
  BG="$ROOT/scripts/linux/release-isolation-breakglass.sh"
  mkdir -p "$WORK/bg-state"
  echo '{"allow":["192.0.2.1/32"],"command_id":"ci"}' > "$WORK/bg-state/isolation-intent.json"
  cat > "$WORK/bg.sh" <<'BG'
set -u
BG=$1 S=$2
# Private /var/log: the script's log stays inside this namespace.
mount -t tmpfs tmpfs /var/log
r=0
ok() { printf '  ok    %s\n' "$*"; }
bad() { printf '  FAIL  %s\n' "$*"; r=1; }
nft add table inet securityiq_isolation
nft add chain inet securityiq_isolation output '{ type filter hook output priority 0; policy drop; }'
nft add table inet decoy
"$BG" --state-dir "$S" >/dev/null 2>&1; e=$?
[ "$e" -eq 2 ] && nft list table inet securityiq_isolation >/dev/null 2>&1 && ok "refuses without --reason (exit 2), table kept" || bad "no --reason: exit $e"
"$BG" --reason "CI-1 list" --list --state-dir "$S" >/dev/null 2>&1; e=$?
[ "$e" -eq 0 ] && nft list table inet securityiq_isolation >/dev/null 2>&1 && [ -f "$S/isolation-intent.json" ] && ok "--list changes nothing" || bad "--list: exit $e"
"$BG" --reason "CI-1 break-glass test" --state-dir "$S" >/dev/null 2>&1; e=$?
[ "$e" -eq 0 ] && ok "release exits 0" || bad "release: exit $e"
nft list table inet securityiq_isolation >/dev/null 2>&1 && bad "isolation table still loaded" || ok "inet securityiq_isolation deleted"
nft list table inet decoy >/dev/null 2>&1 && ok "decoy table kept" || bad "decoy table deleted"
[ ! -e "$S/isolation-intent.json" ] && ls "$S"/isolation-intent.json.breakglass-* >/dev/null 2>&1 && ok "isolation record moved aside" || bad "isolation record not moved aside"
grep -q 'reason: CI-1 break-glass test' /var/log/securityiq/breakglass.log && grep -q 'removed: nftables table inet securityiq_isolation' /var/log/securityiq/breakglass.log &&
  ok "breakglass.log names the reason and what was removed" || bad "breakglass.log incomplete"
"$BG" --reason "CI-1 second run" --state-dir "$S" 2>&1 | grep -q 'nothing to release' && ok "second run: nothing to release" || bad "second run"
exit $r
BG
  set +e
  unshare -n -m bash "$WORK/bg.sh" "$BG" "$WORK/bg-state"
  bgr=$?
  set -e
  [ "$bgr" -eq 0 ] || FAILS=$((FAILS + 1))
else
  skip "break-glass test needs root, unshare -n and nft"
fi

echo
if [ "$FAILS" -eq 0 ]; then echo "packaging tests passed"; else echo "$FAILS packaging test(s) FAILED"; exit 1; fi
