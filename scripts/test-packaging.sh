#!/usr/bin/env bash
# Tests for the installer packaging. Runs on a developer machine or an
# ubuntu CI runner; needs bash, Go (unless --binary), tar and coreutils.
#
#   scripts/test-packaging.sh [--binary PATH-to-linux-amd64-agent] [--no-sandbox]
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
#     then checks pre-owned state and config directories (SR-06), enrolment
#     input handling (incl. the token file rules, SR-10), upgrade, uninstall
#     and purge. Nothing on the host changes.
# Nothing is written into the repository.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BINARY="" SANDBOX=1
while [ $# -gt 0 ]; do
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --no-sandbox) SANDBOX=0; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

FAILS=0
pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
skip() { printf '  skip  %s\n' "$*"; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }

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
)
for f in "${SH_SCRIPTS[@]}"; do check "sh -n $f" sh -n "$ROOT/$f"; done
for f in "${BASH_SCRIPTS[@]}"; do check "bash -n $f" bash -n "$ROOT/$f"; done
if command -v shellcheck >/dev/null 2>&1; then
  for f in "${SH_SCRIPTS[@]}"; do check "shellcheck $f" shellcheck -s sh "$ROOT/$f"; done
  for f in "${BASH_SCRIPTS[@]}"; do check "shellcheck $f" shellcheck -s bash "$ROOT/$f"; done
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
want "$UNIT" '^ExecStart=/usr/bin/securityiq-agent serve( |$)' "agent unit: ExecStart runs serve"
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
          securityiq-agent.service securityiq-agent-update.service \
          securityiq-agent-update.path securityiq-agent-update.timer 2>&1 || true)"
  # Without --root support, the only acceptable complaints are missing executables.
  out="$(printf '%s\n' "$out" | grep -v 'is not executable' | grep -v '^$' || true)"
  if [ -z "$out" ]; then pass "systemd-analyze verify (4 units)"; else fail "systemd-analyze verify: $out"; fi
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
want "$WXS" 'install-agent.ps1.* -AllowSystemRoots &quot;\[ALLOW_SYSTEM_ROOTS\]&quot;'  "wxs: CA pin waiver is explicit (SR-05)"
PS1="$ROOT/scripts/install-agent.ps1"
APS1="$ROOT/packaging/windows/apply-update.ps1"
if grep -Eq '^\s*\[string\]\$Token,' "$PS1"; then fail "install-agent.ps1 still takes -Token"; else pass "install-agent.ps1 has no -Token parameter"; fi
want "$PS1" "'\*S-1-5-18:\(OI\)\(CI\)F', '\*S-1-5-32-544:\(OI\)\(CI\)F'" "install-agent.ps1: icacls grants by well-known SID"
want "$PS1" "'/setowner', '\*S-1-5-32-544'"                   "install-agent.ps1: owner Administrators by SID"
want "$PS1" 'untrusted-'                                       "install-agent.ps1: untrusted state is moved aside"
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
W="$1"; PKG="$2"; CAPEM="$3"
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

cd "$PKG"
OTHER=4242
# SR-06: before the first install a non-root user owns the state and config
# directories, with a planted credential file and an agent.env that would run
# a command if it were ever sourced. The installer must move both aside.
mkdir -p /var/lib/securityiq /etc/securityiq
echo '{"planted":true}' > /var/lib/securityiq/controlplane.json
printf 'SECURITYIQ_SERVER=https://127.0.0.1:9\ntouch /var/sandbox-pwned\n' > /etc/securityiq/agent.env
chown -R "$OTHER:$OTHER" /var/lib/securityiq /etc/securityiq
out="$(env -u SECURITYIQ_ENROLMENT_SECRET -u SECURITYIQ_ENROLMENT_SECRET_FILE ./install.sh 2>&1)" || bad "install over pre-owned dirs exited non-zero: $out"
[ "$(mode_of /var/lib/securityiq)" = "700 root" ] && [ ! -e /var/lib/securityiq/controlplane.json ] && ok "pre-owned state dir replaced (root 0700, empty)" || bad "pre-owned state dir: $(mode_of /var/lib/securityiq) $(ls -A /var/lib/securityiq)"
[ "$(stat -c %u /var/lib/securityiq.untrusted-* 2>/dev/null)" = "$OTHER" ] && ok "pre-owned state dir moved aside, not deleted" || bad "pre-owned state dir not moved aside"
[ "$(stat -c '%a %U' /etc/securityiq)" = "755 root" ] && ok "pre-owned config dir replaced (root 0755)" || bad "config dir is $(stat -c '%a %U' /etc/securityiq)"
grep -q sandbox-pwned /etc/securityiq/agent.env && bad "planted agent.env kept" || ok "planted agent.env not used"
/usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 1 >/dev/null 2>&1
[ ! -e /var/sandbox-pwned ] && ok "planted agent.env never sourced" || bad "planted agent.env was executed"
echo "$out" | grep -q 'moved it aside' && ok "installer reports the take-over" || bad "no take-over warning: $out"
rm -rf /var/lib/securityiq.untrusted-* /etc/securityiq.untrusted-* /var/lib/securityiq /etc/securityiq

# A symlinked state dir pointing at a root-only directory is replaced, and
# the link's target is not touched.
mkdir -p /var/sandbox-target && chmod 0711 /var/sandbox-target
ln -s /var/sandbox-target /var/lib/securityiq
env -u SECURITYIQ_ENROLMENT_SECRET -u SECURITYIQ_ENROLMENT_SECRET_FILE ./install.sh >/dev/null 2>&1 || bad "install over a symlinked state dir failed"
[ -d /var/lib/securityiq ] && [ ! -L /var/lib/securityiq ] && ok "symlinked state dir replaced by a real dir" || bad "symlinked state dir kept"
[ "$(stat -c %a /var/sandbox-target)" = 711 ] && ok "symlink target left alone" || bad "symlink target changed"
rm -rf /var/lib/securityiq.untrusted-* /var/sandbox-target /var/lib/securityiq /etc/securityiq

out="$(env -u SECURITYIQ_ENROLMENT_SECRET -u SECURITYIQ_ENROLMENT_SECRET_FILE ./install.sh 2>&1)" || bad "install without token exited non-zero: $out"
echo "$out" | grep -q 'NOT enrolled' && ok "install without token: installed, not enrolled" || bad "no 'NOT enrolled' notice: $out"
[ "$(mode_of /var/lib/securityiq)" = "700 root" ] && ok "state dir 0700 root" || bad "state dir is $(mode_of /var/lib/securityiq)"
[ "$(mode_of /usr/bin/securityiq-agent)" = "755 root" ] && ok "binary 0755 root" || bad "binary $(mode_of /usr/bin/securityiq-agent)"
[ "$(mode_of /etc/securityiq/agent.env)" = "644 root" ] && ok "agent.env 0644 (no secrets in it)" || bad "agent.env $(mode_of /etc/securityiq/agent.env)"
grep -q SECRET= /etc/securityiq/agent.env && bad "agent.env holds a secret" || ok "agent.env holds no secret"

# SR-05: a first enrolment without a CA pin is refused unless waived.
out="$(SECURITYIQ_ENROLMENT_SECRET=sandbox-not-a-real-token /usr/libexec/securityiq-agent/securityiq-enrol --server https://127.0.0.1:9 --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'no CA pin' && ok "enrolment without a CA pin refused" || bad "no-CA enrolment not refused (exit $e): $out"
out="$(SECURITYIQ_ENROLMENT_SECRET=sandbox-not-a-real-token /usr/libexec/securityiq-agent/securityiq-enrol --server https://127.0.0.1:9 --allow-system-roots --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -eq 1 ] && ! echo "$out" | grep -q 'no CA pin' && ok "--allow-system-roots waives the CA pin" || bad "--allow-system-roots: exit $e: $out"

# enrol.env with a loose mode is refused (fail closed).
cp "$CAPEM" /var/sandbox-ca.pem
printf 'SECURITYIQ_SERVER=https://127.0.0.1:9\nSECURITYIQ_ENROLMENT_SECRET=sandbox-not-a-real-token\nSECURITYIQ_CA_FILE=/var/sandbox-ca.pem\n' > /etc/securityiq/enrol.env
chmod 0644 /etc/securityiq/enrol.env
out="$(/usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'must be mode 0600' && ok "enrol.env 0644 refused" || bad "loose enrol.env accepted (exit $e): $out"

# 0600: token is used; unreachable server -> enrolment fails, file kept for a retry.
chmod 0600 /etc/securityiq/enrol.env
out="$(/usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -eq 1 ] && ok "enrol.env 0600 used; unreachable server -> exit 1" || bad "expected exit 1, got $e: $out"
[ -f /etc/securityiq/enrol.env ] && ok "enrol.env kept after a failed enrolment" || bad "enrol.env deleted after a failure"
grep -q '^SECURITYIQ_SERVER=https://127.0.0.1:9$' /etc/securityiq/agent.env && ok "server URL from enrol.env written to agent.env" || bad "server URL not taken from enrol.env"
[ -s /etc/securityiq/ca.pem ] && grep -q '^SECURITYIQ_CA_ARGS=--ca /etc/securityiq/ca.pem$' /etc/securityiq/agent.env && ok "CA pin from enrol.env installed" || bad "CA pin from enrol.env not installed"
grep -rq 'sandbox-not-a-real-token' /etc/securityiq/agent.env /var/lib/securityiq 2>/dev/null && bad "token written to disk" || ok "token not written to config or state"

# Symlinked enrol.env is refused.
mv /etc/securityiq/enrol.env /etc/securityiq/enrol.real
ln -s /etc/securityiq/enrol.real /etc/securityiq/enrol.env
out="$(/usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'regular file' && ok "symlinked enrol.env refused" || bad "symlink accepted: $out"
rm -f /etc/securityiq/enrol.env; mv /etc/securityiq/enrol.real /etc/securityiq/enrol.env

# SR-10: a token file must be root-only; a looser one is refused, a good one
# is used (and kept after a failed enrolment, for a retry).
mv /etc/securityiq/enrol.env /etc/securityiq/enrol.keep
TF=/var/sandbox.token
printf 'sandbox-not-a-real-token\n' > "$TF"; chmod 0644 "$TF"
out="$(SECURITYIQ_ENROLMENT_SECRET_FILE=$TF /usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'must be mode 0600' && ok "token file 0644 refused" || bad "loose token file accepted (exit $e): $out"
chmod 0600 "$TF"; chown "$OTHER" "$TF"
out="$(SECURITYIQ_ENROLMENT_SECRET_FILE=$TF /usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'owned by root' && ok "token file owned by another user refused" || bad "foreign token file accepted (exit $e): $out"
chown 0 "$TF"
out="$(SECURITYIQ_ENROLMENT_SECRET_FILE=$TF /usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -eq 1 ] && [ -f "$TF" ] && ok "root 0600 token file used; kept after a failed enrolment" || bad "root token file: exit $e: $out"
rm -f "$TF"
mv /etc/securityiq/enrol.keep /etc/securityiq/enrol.env

# Already enrolled (credentials present): env file removed, exit 0.
echo '{"tenant_id":"sandbox"}' > /var/lib/securityiq/controlplane.json
echo 'keep-me' > /var/lib/securityiq/spool-marker
out="$(/usr/libexec/securityiq-agent/securityiq-enrol --no-start 2>&1)"; e=$?
[ "$e" -eq 0 ] && ok "already enrolled -> exit 0" || bad "already enrolled exit $e: $out"
[ ! -e /etc/securityiq/enrol.env ] && ok "enrol.env removed once enrolled" || bad "enrol.env left behind"

# Upgrade: re-running install keeps state.
./install.sh >/dev/null 2>&1 || bad "re-install (upgrade) failed"
[ -f /var/lib/securityiq/spool-marker ] && [ -f /var/lib/securityiq/controlplane.json ] && ok "upgrade keeps state" || bad "upgrade lost state"

# Uninstall keeps state; purge deletes it.
./install.sh --uninstall >/dev/null 2>&1 || bad "uninstall failed"
[ ! -e /usr/bin/securityiq-agent ] && [ ! -e /usr/lib/systemd/system/securityiq-agent.service ] && ok "uninstall removes files" || bad "uninstall left files"
[ -f /var/lib/securityiq/controlplane.json ] && ok "uninstall keeps state" || bad "uninstall deleted state"
./install.sh >/dev/null 2>&1; ./install.sh --uninstall --purge >/dev/null 2>&1 || bad "purge failed"
[ ! -e /var/lib/securityiq ] && [ ! -e /etc/securityiq ] && ok "purge deletes state and config" || bad "purge left state or config"
exit $rc
SANDBOX
  set +e
  # Any PEM certificate will do as a CA pin: nothing connects successfully.
  CAPEM="$(ls /etc/ssl/certs/*.pem 2>/dev/null | head -n 1)"
  if [ -z "$CAPEM" ]; then
    CAPEM="$WORK/ca.pem"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/ca.key" -subj /CN=sandbox -days 1 -out "$CAPEM" >/dev/null 2>&1
  fi
  unshare -m bash "$WORK/sandbox.sh" "$WORK" "$WORK/x/$T" "$CAPEM"
  src=$?
  set -e
  [ "$src" -eq 0 ] || FAILS=$((FAILS + 1))
else
  skip "sandbox needs root, unshare and overlayfs (or --no-sandbox was given)"
fi

echo
if [ "$FAILS" -eq 0 ]; then echo "packaging tests passed"; else echo "$FAILS packaging test(s) FAILED"; exit 1; fi
