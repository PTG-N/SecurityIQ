package patch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// fakeRunner answers requests from a table and records every call. It
// applies the real runner's argument rule, so a provider that would be
// refused in production is refused here.
type fakeRunner struct {
	mu    sync.Mutex
	calls []runner.Request
	// respond maps "bin arg0 arg1 ..." prefixes to responses; the longest
	// matching prefix wins.
	respond map[string]fakeResp
	missing map[runner.Binary]bool
}

type fakeResp struct {
	stdout string
	stderr string
	code   int
}

func (f *fakeRunner) Available(b runner.Binary) bool { return !f.missing[b] }

func (f *fakeRunner) Run(_ context.Context, req runner.Request) (runner.Result, error) {
	if err := runner.CheckArgs(req.Args); err != nil {
		return runner.Result{ExitCode: -1}, err
	}
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	key := string(req.Bin) + " " + strings.Join(req.Args, " ")
	best, found := "", false
	var r fakeResp
	for k, v := range f.respond {
		if strings.HasPrefix(key, k) && len(k) >= len(best) {
			best, r, found = k, v, true
		}
	}
	if !found {
		return runner.Result{ExitCode: 0}, nil
	}
	res := runner.Result{Stdout: []byte(r.stdout), Stderr: []byte(r.stderr), ExitCode: r.code}
	if r.code != 0 {
		return res, &runner.ExitError{Code: r.code}
	}
	return res, nil
}

func (f *fakeRunner) Calls() []runner.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runner.Request(nil), f.calls...)
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
