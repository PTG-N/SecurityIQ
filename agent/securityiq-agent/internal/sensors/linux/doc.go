// Package linux holds the user-mode Linux sensors and responders behind the
// telemetry and respond modules. It is owned by the linux lane and fills the
// slot CLAUDE.md calls internal/sensors/ebpf/: today it uses no eBPF at all,
// only stable kernel interfaces that need no program loading.
//
//   - process start/exit: netlink proc connector (CN_IDX_PROC), falling back
//     to /proc polling when the socket is not permitted (no CAP_NET_ADMIN, or
//     not in the initial network namespace)
//   - network connections: /proc/net/{tcp,tcp6,udp,udp6} with inode → pid
//   - file integrity: inotify on configured paths, SHA-256 of changed files
//   - logon/logoff: wtmp tailing (utmp record format)
//   - response: pidfd-based process kill with identity checks, and nftables
//     isolation in a dedicated table (inet securityiq_isolation)
//
// Everything that touches the kernel lives in *_linux.go files. The nftables
// ruleset builder is pure and platform-neutral so it is tested everywhere.
// Nothing here runs a shell, and the only external binary is nft, invoked
// with a fixed argument vector and a generated file.
package linux
