package runner

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestUnknownBinaryRefused(t *testing.T) {
	_, err := Exec{Paths: map[Binary][]string{}}.Run(context.Background(), Request{Bin: AptGet})
	if !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("err = %v, want ErrNotAllowed", err)
	}
	if _, err := (Exec{}).Run(context.Background(), Request{Bin: "bash"}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bash: err = %v, want ErrNotAllowed", err)
	}
}

func TestPlatformTableHasNoShell(t *testing.T) {
	for goos, table := range candidates {
		for bin, paths := range table {
			for _, p := range paths {
				for _, banned := range []string{"/sh", "/bash", "/zsh", "cmd.exe", "pwsh", "python", "perl"} {
					if len(p) >= len(banned) && p[len(p)-len(banned):] == banned {
						t.Errorf("%s/%s resolves to a shell or interpreter: %s", goos, bin, p)
					}
				}
			}
		}
	}
}

func TestMissingBinaryNotFound(t *testing.T) {
	x := Exec{Paths: map[Binary][]string{AptGet: {"/nonexistent/apt-get"}}}
	if x.Available(AptGet) {
		t.Fatal("missing binary reported available")
	}
	if _, err := x.Run(context.Background(), Request{Bin: AptGet}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

// realTool finds a harmless system binary for exec-path tests.
func realTool(t *testing.T, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("exec tests use POSIX tools")
	}
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not available", name)
	}
	return p
}

func TestArgumentsAreNotInterpreted(t *testing.T) {
	echo := realTool(t, "echo")
	x := Exec{Paths: map[Binary][]string{AptGet: {echo}}}
	res, err := x.Run(context.Background(), Request{Bin: AptGet, Args: []string{"$(id)", "; rm -rf /", "`x`"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(res.Stdout); got != "$(id) ; rm -rf / `x`\n" {
		t.Fatalf("stdout = %q", got)
	}
}

func TestControlCharactersRefused(t *testing.T) {
	echo := realTool(t, "echo")
	x := Exec{Paths: map[Binary][]string{AptGet: {echo}}}
	for _, a := range []string{"a\nb", "a\x00b", "a\rb"} {
		if _, err := x.Run(context.Background(), Request{Bin: AptGet, Args: []string{a}}); !errors.Is(err, ErrBadArgument) {
			t.Errorf("%q: err = %v", a, err)
		}
	}
}

func TestEnvAllowList(t *testing.T) {
	echo := realTool(t, "echo")
	x := Exec{Paths: map[Binary][]string{AptGet: {echo}}}
	if _, err := x.Run(context.Background(), Request{Bin: AptGet, Env: []string{"LD_PRELOAD=/tmp/x.so"}}); err == nil {
		t.Fatal("LD_PRELOAD accepted")
	}
	if _, err := x.Run(context.Background(), Request{Bin: AptGet, Env: []string{"DEBIAN_FRONTEND=noninteractive"}}); err != nil {
		t.Fatal(err)
	}
}

func TestOutputCapped(t *testing.T) {
	yes := realTool(t, "head")
	x := Exec{Paths: map[Binary][]string{Rpm: {yes}}}
	res, err := x.Run(context.Background(), Request{Bin: Rpm, Args: []string{"-c", "100000", "/dev/zero"}, MaxOutput: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stdout) != 1000 || !res.Truncated {
		t.Fatalf("len=%d truncated=%v", len(res.Stdout), res.Truncated)
	}
}

func TestTimeoutKills(t *testing.T) {
	sleep := realTool(t, "sleep")
	x := Exec{Paths: map[Binary][]string{Dnf: {sleep}}}
	start := time.Now()
	_, err := x.Run(context.Background(), Request{Bin: Dnf, Args: []string{"30"}, Timeout: 200 * time.Millisecond})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout did not kill the process promptly")
	}
}

func TestExitCodeReported(t *testing.T) {
	f := realTool(t, "false")
	x := Exec{Paths: map[Binary][]string{Dnf: {f}}}
	res, err := x.Run(context.Background(), Request{Bin: Dnf})
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 1 || res.ExitCode != 1 {
		t.Fatalf("err=%v code=%d", err, res.ExitCode)
	}
}

func TestTail(t *testing.T) {
	if got := Tail([]byte("a\nb\n  c  \n"), 100); got != "a b c" {
		t.Fatalf("%q", got)
	}
	if got := Tail([]byte("0123456789"), 3); got != "…789" {
		t.Fatalf("%q", got)
	}
}
