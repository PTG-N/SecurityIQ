// Package linux holds the user-mode Linux sensors and responders behind the
// telemetry and respond modules. It is owned by the linux lane and fills the
// slot CLAUDE.md calls internal/sensors/ebpf/: today it uses no eBPF at all,
// only stable kernel interfaces that need no program loading.
//
//   - process start/exit: netlink proc connector (CN_IDX_PROC), falling back
//     to /proc polling when the socket is not permitted (no CAP_NET_ADMIN, or
//     not in the initial network namespace)
//   - network connections: NETLINK_SOCK_DIAG (inet_diag) snapshots, with
//     /proc/net/{tcp,tcp6,udp,udp6} per table as fallback; inode → pid
//   - DNS: systemd-resolved's query monitor (varlink), where it runs
//   - file integrity: inotify on configured paths (local filesystems only),
//     SHA-256 of changed files, rescan after a queue overflow
//   - logon/logoff: wtmp tailing and utmp (struct utmp); failed logons from
//     btmp
//   - response: pidfd-based process kill with identity checks, nftables
//     isolation in a dedicated table (inet securityiq_isolation), and
//     SOCK_DESTROY of TCP connections isolation no longer allows
//
// Everything that touches the kernel lives in *_linux.go files. The nftables
// ruleset builder is pure and platform-neutral so it is tested everywhere.
// Nothing here runs a shell, and the only external binary is nft, invoked
// with a fixed argument vector and a generated file.
package linux
