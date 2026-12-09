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
#  5. sandbox (root only, needs unshare + overlayfs): installs the tarball into
#     overlay copies of /usr, /etc and /var inside a private mount namespace,
#     then checks enrolment input handling, upgrade, uninstall and purge.
#     Nothing on the host changes.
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
  packaging/common/securityiq-enrol packaging/common/apply-update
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

# ── 5. sandbox install / upgrade / uninstall / purge ────────────────────────
echo "5. sandbox install (private mount namespace, overlay /usr /etc /var)"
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
W="$1"; PKG="$2"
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
out="$(env -u SECURITYIQ_ENROLMENT_SECRET -u SECURITYIQ_ENROLMENT_SECRET_FILE ./install.sh 2>&1)" || bad "install without token exited non-zero: $out"
echo "$out" | grep -q 'NOT enrolled' && ok "install without token: installed, not enrolled" || bad "no 'NOT enrolled' notice: $out"
[ "$(mode_of /var/lib/securityiq)" = "700 root" ] && ok "state dir 0700 root" || bad "state dir is $(mode_of /var/lib/securityiq)"
[ "$(mode_of /usr/bin/securityiq-agent)" = "755 root" ] && ok "binary 0755 root" || bad "binary $(mode_of /usr/bin/securityiq-agent)"
[ "$(mode_of /etc/securityiq/agent.env)" = "644 root" ] && ok "agent.env 0644 (no secrets in it)" || bad "agent.env $(mode_of /etc/securityiq/agent.env)"
grep -q SECRET= /etc/securityiq/agent.env && bad "agent.env holds a secret" || ok "agent.env holds no secret"

# enrol.env with a loose mode is refused (fail closed).
printf 'SECURITYIQ_SERVER=https://127.0.0.1:9\nSECURITYIQ_ENROLMENT_SECRET=sandbox-not-a-real-token\n' > /etc/securityiq/enrol.env
chmod 0644 /etc/securityiq/enrol.env
out="$(/usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'must be mode 0600' && ok "enrol.env 0644 refused" || bad "loose enrol.env accepted (exit $e): $out"

# 0600: token is used; unreachable server -> enrolment fails, file kept for a retry.
chmod 0600 /etc/securityiq/enrol.env
out="$(/usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -eq 1 ] && ok "enrol.env 0600 used; unreachable server -> exit 1" || bad "expected exit 1, got $e: $out"
[ -f /etc/securityiq/enrol.env ] && ok "enrol.env kept after a failed enrolment" || bad "enrol.env deleted after a failure"
grep -q '^SECURITYIQ_SERVER=https://127.0.0.1:9$' /etc/securityiq/agent.env && ok "server URL from enrol.env written to agent.env" || bad "server URL not taken from enrol.env"
grep -rq 'sandbox-not-a-real-token' /etc/securityiq/agent.env /var/lib/securityiq 2>/dev/null && bad "token written to disk" || ok "token not written to config or state"

# Symlinked enrol.env is refused.
mv /etc/securityiq/enrol.env /etc/securityiq/enrol.real
ln -s /etc/securityiq/enrol.real /etc/securityiq/enrol.env
out="$(/usr/libexec/securityiq-agent/securityiq-enrol --no-start --timeout 5 2>&1)"; e=$?
[ "$e" -ne 0 ] && echo "$out" | grep -q 'regular file' && ok "symlinked enrol.env refused" || bad "symlink accepted: $out"
rm -f /etc/securityiq/enrol.env; mv /etc/securityiq/enrol.real /etc/securityiq/enrol.env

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
  unshare -m bash "$WORK/sandbox.sh" "$WORK" "$WORK/x/$T"
  src=$?
  set -e
  [ "$src" -eq 0 ] || FAILS=$((FAILS + 1))
else
  skip "sandbox needs root, unshare and overlayfs (or --no-sandbox was given)"
fi

echo
if [ "$FAILS" -eq 0 ]; then echo "packaging tests passed"; else echo "$FAILS packaging test(s) FAILED"; exit 1; fi
