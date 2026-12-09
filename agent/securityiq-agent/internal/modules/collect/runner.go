package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// This file is the only exec path of the collect module.
//
// Every process the module starts is an *approved invocation*: a binary from
// a fixed per-OS allow-list plus an argument vector written in this package
// as a constant. Invocations are registered at package initialisation with
// approve(); the registry is sealed on first use, and the runner refuses any
// invocation that is not byte-for-byte one of the registered ones. Nothing a
// command, the policy or the query catalogue carries can reach an argument,
// so there is no parameter passthrough (CLAUDE.md rule 1).

// progName is a logical program name from the allow-list.
type progName string

const (
	binPowerShell     progName = "powershell"
	binWevtutil       progName = "wevtutil"
	binSystemctl      progName = "systemctl"
	binRpm            progName = "rpm"
	binPs             progName = "ps"
	binLsof           progName = "lsof"
	binWho            progName = "who"
	binLaunchctl      progName = "launchctl"
	binDscl           progName = "dscl"
	binKextstat       progName = "kextstat"
	binSystemProfiler progName = "system_profiler"
)

// binaryPaths lists, per GOOS, the only absolute paths each progName may be
// started from. The first existing regular file wins; $PATH is never used.
var binaryPaths = map[string]map[progName][]string{
	"linux": {
		binSystemctl: {"/usr/bin/systemctl", "/bin/systemctl"},
		binRpm:       {"/usr/bin/rpm", "/bin/rpm"},
	},
	"darwin": {
		binPs:             {"/bin/ps"},
		binLsof:           {"/usr/sbin/lsof"},
		binWho:            {"/usr/bin/who"},
		binLaunchctl:      {"/bin/launchctl"},
		binDscl:           {"/usr/bin/dscl"},
		binKextstat:       {"/usr/sbin/kextstat"},
		binSystemProfiler: {"/usr/sbin/system_profiler"},
	},
	"windows": {
		binPowerShell: {`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
		binWevtutil:   {`C:\Windows\System32\wevtutil.exe`},
	},
}

// invocation is one fixed process start.
type invocation struct {
	Bin       progName
	Args      []string
	Timeout   time.Duration
	MaxOutput int
}

func (i invocation) key() string {
	return string(i.Bin) + "\x00" + strings.Join(i.Args, "\x00")
}

var (
	approvedMu  sync.Mutex
	approvedSet = map[string]bool{}
	approvedAll []invocation
	sealed      bool
)

// approve registers a fixed invocation. It must only be called from package
// variable initialisers; calling it after the first run panics, so no code
// path can approve an invocation built at run time.
func approve(bin progName, timeout time.Duration, maxOut int, args ...string) invocation {
	approvedMu.Lock()
	defer approvedMu.Unlock()
	if sealed {
		panic("collect: approve called after the invocation registry was sealed")
	}
	inv := invocation{Bin: bin, Args: append([]string(nil), args...), Timeout: timeout, MaxOutput: maxOut}
	approvedSet[inv.key()] = true
	approvedAll = append(approvedAll, inv)
	return inv
}

func sealRegistry() {
	approvedMu.Lock()
	sealed = true
	approvedMu.Unlock()
}

// isApproved reports whether inv is exactly a registered invocation.
func isApproved(inv invocation) bool {
	sealRegistry()
	approvedMu.Lock()
	defer approvedMu.Unlock()
	return approvedSet[inv.key()]
}

// approvedInvocations returns every registered invocation (for tests).
func approvedInvocations() []invocation {
	approvedMu.Lock()
	defer approvedMu.Unlock()
	return append([]invocation(nil), approvedAll...)
}

// Runner errors callers can test for.
var (
	errNotApproved = errors.New("invocation is not one of the module's fixed, approved invocations")
	errNotFound    = errors.New("progName not found at any approved path")
	errTimeout     = errors.New("process timed out")
)

// Runner starts approved invocations. Tests inject a fake.
type Runner interface {
	Run(ctx context.Context, inv invocation) ([]byte, error)
}

// execRunner is the production Runner.
type execRunner struct{}

const (
	defaultTimeout   = 60 * time.Second
	defaultMaxOutput = 8 << 20
)

func resolve(bin progName) (string, error) {
	for _, p := range binaryPaths[runtime.GOOS][bin] {
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o002 != 0 {
			continue // world-writable: someone else could replace it
		}
		return p, nil
	}
	return "", fmt.Errorf("%w: %s", errNotFound, bin)
}

func (execRunner) Run(ctx context.Context, inv invocation) ([]byte, error) {
	if !isApproved(inv) {
		return nil, errNotApproved
	}
	path, err := resolve(inv.Bin)
	if err != nil {
		return nil, err
	}
	timeout := inv.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	max := inv.MaxOutput
	if max <= 0 {
		max = defaultMaxOutput
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, path, inv.Args...)
	cmd.Env = baseEnv()
	cmd.Dir = workDir()
	out := &capped{max: max}
	cmd.Stdout = out
	cmd.Stderr = &capped{max: 4096}
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		return out.buf.Bytes(), fmt.Errorf("%w after %s: %s", errTimeout, timeout, inv.Bin)
	}
	if ctx.Err() != nil {
		return out.buf.Bytes(), ctx.Err()
	}
	if runErr != nil {
		// Several tools exit non-zero with useful output (who with no
		// sessions, systemctl with failed units). Callers decide.
		if out.buf.Len() > 0 {
			return out.buf.Bytes(), nil
		}
		return nil, fmt.Errorf("%s: %v", inv.Bin, runErr)
	}
	return out.buf.Bytes(), nil
}

func baseEnv() []string {
	if runtime.GOOS == "windows" {
		var env []string
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles", "ALLUSERSPROFILE", "TEMP", "TMP", "PATHEXT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"} {
			if v, ok := os.LookupEnv(k); ok {
				env = append(env, k+"="+v)
			}
		}
		return append(env, `PATH=C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0`)
	}
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
}

func workDir() string {
	if runtime.GOOS == "windows" {
		return `C:\Windows\System32`
	}
	return "/"
}

// capped keeps the first max bytes and discards the rest without blocking
// the child on a full pipe.
type capped struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	if room <= 0 {
		c.truncated = c.truncated || len(p) > 0
		return len(p), nil
	}
	if len(p) > room {
		c.buf.Write(p[:room])
		c.truncated = true
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}
