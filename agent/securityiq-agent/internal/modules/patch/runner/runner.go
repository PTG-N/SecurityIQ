// Package runner is the single exec path for the patch and software modules.
//
// Every process these modules start goes through Exec.Run, which enforces:
//
//   - an allow-list of binaries, each resolved to an absolute path from a
//     fixed candidate list (never $PATH, never a name from the server);
//   - no shell: arguments reach the binary as separate argv entries and may
//     not contain NUL, CR or LF;
//   - a minimal, fixed environment plus a short list of permitted variables;
//   - a timeout, after which the process is killed;
//   - a cap on captured stdout and stderr.
//
// Modules depend on the Runner interface so unit tests inject a fake and no
// test ever installs, upgrades or reboots anything.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Binary is a logical program name from the allow-list.
type Binary string

const (
	AptGet         Binary = "apt-get"
	Dnf            Binary = "dnf"
	DpkgQuery      Binary = "dpkg-query"
	Rpm            Binary = "rpm"
	SoftwareUpdate Binary = "softwareupdate"
	SystemProfiler Binary = "system_profiler"
	PowerShell     Binary = "powershell"
	// Msiexec installs and removes MSI packages for the software module
	// (INSTALL_SOFTWARE / UNINSTALL_SOFTWARE, decision 4) with fixed
	// argument lists only.
	Msiexec  Binary = "msiexec"
	Shutdown Binary = "shutdown"
	// CiTool deploys, removes and lists App Control policies for the
	// appcontrol module (decision 17, docs/agent/APP-CONTROL.md 4) with
	// fixed argument lists: --update-policy <own {GUID}.cip>,
	// --remove-policy <SecurityIQ GUID>, -lp; always -json.
	CiTool Binary = "citool"
)

// candidates lists, per GOOS, the only absolute paths each binary may be
// started from. The first existing regular file wins.
var candidates = map[string]map[Binary][]string{
	"linux": {
		AptGet:    {"/usr/bin/apt-get"},
		Dnf:       {"/usr/bin/dnf", "/usr/bin/dnf-3", "/usr/bin/dnf5"},
		DpkgQuery: {"/usr/bin/dpkg-query"},
		Rpm:       {"/usr/bin/rpm", "/bin/rpm"},
		Shutdown:  {"/usr/sbin/shutdown", "/sbin/shutdown"},
	},
	"darwin": {
		SoftwareUpdate: {"/usr/sbin/softwareupdate"},
		SystemProfiler: {"/usr/sbin/system_profiler"},
		Shutdown:       {"/sbin/shutdown"},
	},
	"windows": {
		PowerShell: {`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
		Msiexec:    {`C:\Windows\System32\msiexec.exe`},
		Shutdown:   {`C:\Windows\System32\shutdown.exe`},
		CiTool:     {`C:\Windows\System32\CiTool.exe`},
	},
}

// allowedEnv are the only extra variables a Request may set.
var allowedEnv = map[string]bool{
	"DEBIAN_FRONTEND":          true,
	"APT_LISTCHANGES_FRONTEND": true,
	"NEEDRESTART_MODE":         true,
}

// Defaults for a Request that leaves them zero.
const (
	DefaultTimeout   = 2 * time.Minute
	DefaultMaxOutput = 4 << 20 // 4 MiB per stream
	MaxTimeout       = 8 * time.Hour
)

// Request is one process to run.
type Request struct {
	Bin     Binary
	Args    []string
	Env     []string // KEY=VALUE, keys from allowedEnv only
	Timeout time.Duration
	// MaxOutput caps stdout and stderr separately. Excess is discarded and
	// Result.Truncated is set; the process is not killed for it.
	MaxOutput int
}

// Result is what a finished process produced.
type Result struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int // -1 when the process did not exit normally
	Truncated bool
	Duration  time.Duration
}

// Runner starts allow-listed processes.
type Runner interface {
	Run(ctx context.Context, req Request) (Result, error)
	// Available reports whether bin can be resolved on this host.
	Available(bin Binary) bool
}

// Errors callers can test for.
var (
	ErrNotAllowed  = errors.New("binary is not on the allow-list for this platform")
	ErrNotFound    = errors.New("binary not found at any approved path")
	ErrBadArgument = errors.New("argument contains a control character")
	ErrTimeout     = errors.New("process timed out")
)

// ExitError reports a non-zero exit. Result is still returned alongside it.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("exit status %d", e.Code) }

// Exec is the production Runner.
type Exec struct {
	// Paths overrides the platform candidate table (tests only).
	Paths map[Binary][]string
}

var _ Runner = Exec{}

func (x Exec) table() map[Binary][]string {
	if x.Paths != nil {
		return x.Paths
	}
	return candidates[runtime.GOOS]
}

// Resolve returns the absolute path bin will be started from.
func (x Exec) Resolve(bin Binary) (string, error) {
	paths, ok := x.table()[bin]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrNotAllowed, bin)
	}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o002 != 0 {
			continue // world-writable: someone else could replace it
		}
		return p, nil
	}
	return "", fmt.Errorf("%w: %s", ErrNotFound, bin)
}

// Available implements Runner.
func (x Exec) Available(bin Binary) bool {
	_, err := x.Resolve(bin)
	return err == nil
}

// CheckArgs rejects arguments that could smuggle a second line or terminate a
// C string early. It is exported so fakes apply the same rule.
func CheckArgs(args []string) error {
	for _, a := range args {
		if strings.ContainsAny(a, "\x00\r\n") {
			return fmt.Errorf("%w: %q", ErrBadArgument, a)
		}
	}
	return nil
}

func checkEnv(env []string) error {
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !allowedEnv[k] || strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("environment variable %q is not permitted", k)
		}
	}
	return nil
}

// Run implements Runner.
func (x Exec) Run(ctx context.Context, req Request) (Result, error) {
	path, err := x.Resolve(req.Bin)
	if err != nil {
		return Result{ExitCode: -1}, err
	}
	if err := CheckArgs(req.Args); err != nil {
		return Result{ExitCode: -1}, err
	}
	if err := checkEnv(req.Env); err != nil {
		return Result{ExitCode: -1}, err
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaxTimeout {
		timeout = MaxTimeout
	}
	max := req.MaxOutput
	if max <= 0 {
		max = DefaultMaxOutput
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, path, req.Args...)
	cmd.Env = append(baseEnv(), req.Env...)
	cmd.Dir = workDir()
	stdout := &capped{max: max}
	stderr := &capped{max: max}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 10 * time.Second // do not hang on grandchildren holding the pipes

	start := time.Now()
	runErr := cmd.Run()
	res := Result{
		Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes(),
		Truncated: stdout.truncated || stderr.truncated,
		Duration:  time.Since(start), ExitCode: -1,
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		return res, fmt.Errorf("%w after %s: %s", ErrTimeout, timeout, req.Bin)
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) && res.ExitCode >= 0 {
			return res, &ExitError{Code: res.ExitCode}
		}
		return res, runErr
	}
	return res, nil
}

// baseEnv is a minimal, predictable environment. Locale is forced to C so the
// parsers see untranslated output.
func baseEnv() []string {
	if runtime.GOOS == "windows" {
		// PowerShell and WUA need the system variables; nothing user-specific.
		var env []string
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles", "ALLUSERSPROFILE", "TEMP", "TMP", "ComSpec", "PATHEXT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"} {
			if v, ok := os.LookupEnv(k); ok {
				env = append(env, k+"="+v)
			}
		}
		return append(env, `PATH=C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0`)
	}
	return []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C", "LC_ALL=C", "HOME=/root",
	}
}

func workDir() string {
	if runtime.GOOS == "windows" {
		return `C:\Windows\System32`
	}
	return "/"
}

// capped keeps the first max bytes and silently discards the rest, so a
// chatty process can neither exhaust memory nor block on a full pipe.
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

// Tail returns at most n bytes from the end of b as a single-line string,
// for error details.
func Tail(b []byte, n int) string {
	s := strings.TrimSpace(string(b))
	if len(s) > n {
		s = "…" + s[len(s)-n:]
	}
	return strings.Join(strings.Fields(s), " ")
}
