//go:build linux

package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// nftCandidates are the only places nft is taken from. PATH is never
// consulted, so a writable directory early in PATH cannot plant an nft.
var nftCandidates = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"}

// resolvConfPaths are read for the host's DNS servers at isolation time.
// The second is systemd-resolved's list of upstream servers, which matters
// when /etc/resolv.conf points at its 127.0.0.53 stub.
var resolvConfPaths = []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"}

// Resolvers returns the host's configured DNS servers.
func Resolvers() []netip.Addr {
	var out []netip.Addr
	for _, p := range resolvConfPaths {
		if raw, err := os.ReadFile(p); err == nil && len(raw) < 1<<20 {
			out = append(out, ParseResolvConf(string(raw))...)
		}
	}
	return out
}

// Firewall applies and removes the isolation table with nft(8).
type Firewall struct {
	// Dir holds the generated ruleset file for the duration of one nft run.
	// Use the module's StateDir; "" means os.TempDir().
	Dir string
	// NFT overrides the binary (tests). Must be an absolute path.
	NFT string
	// Resolvers overrides how DNS servers are found (tests); nil reads
	// resolv.conf.
	Resolvers func() []netip.Addr
	// CutFlows closes the TCP connections keep rejects; nil means
	// DestroyTCP. Tests that fake nft must fake this too, or they would
	// close the test machine's own connections.
	CutFlows func(keep func(local, remote netip.AddrPort) bool) (int, error)
	// OnCut, if set, is told how many connections were closed after an
	// isolation and why closing stopped, if it did.
	OnCut func(closed int, err error)
	// Scope narrows the permits (IsolationScope); the zero value is the
	// unscoped ruleset.
	Scope IsolationScope
}

// passwdPath is read for the systemd-resolved account (tests override it).
var passwdPath = "/etc/passwd"

// ServiceUID returns the uid of a local account from /etc/passwd, for the
// DNS scope (systemd-resolved runs as "systemd-resolve"). ok is false when
// the account does not exist.
func ServiceUID(name string) (uint32, bool) {
	raw, err := os.ReadFile(passwdPath)
	if err != nil || len(raw) > 4<<20 {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 && f[0] == name {
			u, err := strconv.ParseUint(f[2], 10, 32)
			if err != nil {
				return 0, false
			}
			return uint32(u), true
		}
	}
	return 0, false
}

// FindNFT returns the nft binary or an error if none of the fixed paths has
// one.
func FindNFT() (string, error) {
	for _, p := range nftCandidates {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("nft not found in " + strings.Join(nftCandidates, ", ") + "; install nftables to support isolation")
}

func (fw Firewall) nft() (string, error) {
	if fw.NFT != "" {
		if !strings.HasPrefix(fw.NFT, "/") {
			return "", errors.New("nft path must be absolute")
		}
		return fw.NFT, nil
	}
	return FindNFT()
}

// Isolate loads IsolationRuleset(allow, Resolvers()) in one nft transaction. Idempotent:
// a second call replaces the table. On failure nothing is changed.
func (fw Firewall) Isolate(ctx context.Context, allow []netip.Prefix) error {
	find := fw.Resolvers
	if find == nil {
		find = Resolvers
	}
	var resolvers []netip.Addr
	if !fw.Scope.NoDNS {
		resolvers = find()
	}
	rs, err := IsolationRulesetScoped(allow, resolvers, fw.Scope)
	if err != nil {
		return err
	}
	if err := fw.load(ctx, rs, false); err != nil {
		return err
	}
	// The table now drops every packet of a flow that is not allowed,
	// including flows opened before. Close those sockets too, so programs
	// (a C2 implant) fail at once instead of retransmitting into the void.
	// Best effort: the isolation stands either way.
	cut := fw.CutFlows
	if cut == nil {
		cut = DestroyTCP
	}
	n, cerr := cut(KeepFlow(allow, resolvers))
	if fw.OnCut != nil {
		fw.OnCut(n, cerr)
	}
	return nil
}

// KeepFlow reports which connections survive isolation: loopback, the
// allow list, and TCP/53 to a resolver - the same flows the ruleset lets
// through.
func KeepFlow(allow []netip.Prefix, resolvers []netip.Addr) func(local, remote netip.AddrPort) bool {
	dns := map[netip.Addr]bool{}
	for _, r := range resolvers {
		dns[r.Unmap().WithZone("")] = true
	}
	return func(local, remote netip.AddrPort) bool {
		ra := remote.Addr().Unmap().WithZone("")
		if ra.IsLoopback() || local.Addr().Unmap().IsLoopback() {
			return true
		}
		if remote.Port() == 53 && dns[ra] {
			return true
		}
		for _, p := range allow {
			if p.Contains(ra) || (p.Addr().Is4In6() && p.Bits() >= 96 &&
				netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Contains(ra)) {
				return true
			}
		}
		return false
	}
}

// Release deletes the isolation table only. Releasing a host that is not
// isolated succeeds.
func (fw Firewall) Release(ctx context.Context) error {
	return fw.load(ctx, ReleaseRuleset(), false)
}

// Check validates a ruleset with `nft -c` without applying it.
func (fw Firewall) Check(ctx context.Context, ruleset string) error {
	return fw.load(ctx, ruleset, true)
}

// Isolated reports whether the isolation table is present.
func (fw Firewall) Isolated(ctx context.Context) (bool, error) {
	bin, err := fw.nft()
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "list", "table", "inet", IsolationTable)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if strings.Contains(stderr.String(), "No such file or directory") {
			return false, nil
		}
		return false, fmt.Errorf("nft list: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return true, nil
}

func (fw Firewall) load(ctx context.Context, ruleset string, checkOnly bool) error {
	bin, err := fw.nft()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(fw.Dir, "isolation-*.nft") // mode 0600
	if err != nil {
		return fmt.Errorf("write ruleset: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(ruleset); err != nil {
		f.Close()
		return fmt.Errorf("write ruleset: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write ruleset: %w", err)
	}
	args := []string{"-f", f.Name()}
	if checkOnly {
		args = []string{"-c", "-f", f.Name()}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Fixed binary, fixed argument vector, generated file: no shell.
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 2048 {
			msg = msg[:2048]
		}
		return fmt.Errorf("nft: %v: %s", err, msg)
	}
	return nil
}
