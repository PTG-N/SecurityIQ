package software

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/modules/patch/lockedfile"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

const testProductCode = "{23170F69-40C1-2702-2301-000001000000}"

type stubProvider struct{}

func (stubProvider) Name() string                         { return "stub" }
func (stubProvider) Available() error                     { return nil }
func (stubProvider) List(context.Context) ([]Item, error) { return nil, nil }

// fakeFetcher serves one verified package per id from a temp dir.
type fakeFetcher struct {
	pkgs  map[string]SignedPackage
	err   error
	calls int
	mu    sync.Mutex
}

func (f *fakeFetcher) FetchSoftwarePackage(_ context.Context, id string) (SignedPackage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return SignedPackage{}, f.err
	}
	p, ok := f.pkgs[id]
	if !ok {
		return SignedPackage{}, errors.New("not in catalogue")
	}
	return p, nil
}

func newPackage(t *testing.T, id string) SignedPackage {
	t.Helper()
	body := []byte("MSI package bytes for " + id)
	path := filepath.Join(t.TempDir(), id+".msi")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	var man PackageManifest
	man.ID, man.Platform, man.Format = id, "windows", "msi"
	man.SHA256, man.Size = hex.EncodeToString(sum[:]), int64(len(body))
	man.Product.Name, man.Product.Version = "7-Zip 23.01 (x64 edition)", "23.01"
	man.Uninstall.MsiProductCode = testProductCode
	return SignedPackage{Manifest: man, Path: path}
}

// msiRunner records msiexec calls and answers with an exit code; when
// block is set it waits for the context.
type msiRunner struct {
	mu    sync.Mutex
	calls []runner.Request
	code  int
	block bool
}

func (r *msiRunner) Available(runner.Binary) bool { return true }
func (r *msiRunner) Run(ctx context.Context, req runner.Request) (runner.Result, error) {
	if err := runner.CheckArgs(req.Args); err != nil {
		return runner.Result{ExitCode: -1}, err
	}
	r.mu.Lock()
	r.calls = append(r.calls, req)
	code, block := r.code, r.block
	r.mu.Unlock()
	if block {
		<-ctx.Done()
		return runner.Result{ExitCode: -1}, ctx.Err()
	}
	if code != 0 {
		return runner.Result{ExitCode: code}, &runner.ExitError{Code: code}
	}
	return runner.Result{}, nil
}

func (r *msiRunner) Calls() []runner.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]runner.Request(nil), r.calls...)
}

// fakeChecker stands in for WinVerifyTrust and the MSI Property table.
type fakeChecker struct {
	mu       sync.Mutex
	sig      PackageSignature
	sigErr   error
	props    MSIProperties
	propsErr error
	// during runs inside Signature, while the package is locked.
	during func(path string)
	seen   []string
}

func validChecker() *fakeChecker {
	return &fakeChecker{sig: PackageSignature{Status: SigValid, Signer: "Igor Pavlov", SignerCNCount: 1,
		Chain: []ChainCert{{SHA256: [32]byte{1}}, {SHA256: [32]byte{2}}}},
		props: MSIProperties{ProductCode: testProductCode, ProductName: "7-Zip 23.01 (x64 edition)", Manufacturer: "Igor Pavlov"}}
}

func (c *fakeChecker) Signature(f *lockedfile.File) (PackageSignature, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, f.Path())
	if c.during != nil {
		c.during(f.Path())
	}
	return c.sig, c.sigErr
}

func (c *fakeChecker) MSIProperties(*lockedfile.File) (MSIProperties, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.props, c.propsErr
}

func startSoftware(t *testing.T, f PackageFetcher, r runner.Runner, goos string, deny bool) (*Module, *moduletest.Runtime) {
	t.Helper()
	return startSoftwareWith(t, f, r, goos, deny, validChecker())
}

func startSoftwareWith(t *testing.T, f PackageFetcher, r runner.Runner, goos string, deny bool, ck PackageChecker) (*Module, *moduletest.Runtime) {
	t.Helper()
	m := &Module{Providers: []Provider{stubProvider{}}, Runner: r, Packages: f, GOOS: goos, Checker: ck,
		FirstDelay: time.Hour, BudgetPoll: 5 * time.Millisecond}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: "software", Deny: deny}
	if err := m.ApplyPolicy(withPublishers("")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.Stop(context.Background())
		cancel()
	})
	return m, rt
}

// withPublishers adds allowed_publishers ["Igor Pavlov"] (the fake
// checker's signer) to a policy that does not set it: since SR2-07 an empty
// list refuses every install.
func withPublishers(pol string) json.RawMessage {
	m := map[string]interface{}{}
	if pol != "" {
		if err := json.Unmarshal([]byte(pol), &m); err != nil {
			panic(err)
		}
	}
	if _, ok := m["allowed_publishers"]; !ok {
		m["allowed_publishers"] = []string{"Igor Pavlov"}
	}
	b, _ := json.Marshal(m)
	return b
}

func swCmd(id string, typ command.Type, softwareID string) command.Command {
	return command.Command{ID: id, Type: typ, ApprovalRef: "gate-1", Params: map[string]string{"softwareId": softwareID}}
}

// runSW executes c and waits for its final result when accepted.
func runSW(t *testing.T, m *Module, rt *moduletest.Runtime, c command.Command) command.Result {
	t.Helper()
	before := len(rt.Completed())
	res := m.Execute(context.Background(), c)
	if res.Status != command.Accepted {
		return res
	}
	if res.CommandID != c.ID || res.Output["state"] != "running" {
		t.Fatalf("accepted %+v", res)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if done := rt.Completed(); len(done) > before {
			r := done[len(done)-1]
			if r.CommandID != c.ID || r.Type != c.Type || r.Module != "software" {
				t.Fatalf("completion %+v", r)
			}
			return r
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no final result")
	return command.Result{}
}

func TestInstallAndUninstallMsi(t *testing.T) {
	pkg := newPackage(t, "pkg-7zip-23.01-win-x64")
	f := &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-7zip-23.01-win-x64": pkg}}
	r := &msiRunner{}
	m, rt := startSoftware(t, f, r, "windows", false)

	res := runSW(t, m, rt, swCmd("cmd-i", command.InstallSoftware, "pkg-7zip-23.01-win-x64"))
	if res.Status != command.Succeeded || res.Output["reboot_required"] != false {
		t.Fatalf("%+v", res)
	}
	calls := r.Calls()
	if len(calls) != 1 || calls[0].Bin != runner.Msiexec || len(calls[0].Args) != 4 ||
		!reflect.DeepEqual([]string{calls[0].Args[0], calls[0].Args[2], calls[0].Args[3]}, []string{"/i", "/qn", "/norestart"}) ||
		!sameFile(calls[0].Args[1], pkg.Path) {
		t.Fatalf("install call %+v", calls)
	}
	recs, err := loadRecords(rt.Dir)
	rec := recs.Installs["pkg-7zip-23.01-win-x64"]
	if err != nil || rec.ProductCode != testProductCode || !rec.ProductCodeFromPackage ||
		rec.Signer != "Igor Pavlov" || rec.CommandID != "cmd-i" {
		t.Fatalf("record %+v %v", recs, err)
	}
	if res.Output["signer"] != "Igor Pavlov" || res.Output["signature"] != "valid" || res.Output["msi_product_code"] != testProductCode {
		t.Fatalf("output %+v", res.Output)
	}

	res = runSW(t, m, rt, swCmd("cmd-u", command.UninstallSoftware, "pkg-7zip-23.01-win-x64"))
	if res.Status != command.Succeeded {
		t.Fatalf("%+v", res)
	}
	calls = r.Calls()
	if len(calls) != 2 || calls[1].Bin != runner.Msiexec ||
		!reflect.DeepEqual(calls[1].Args, []string{"/x", testProductCode, "/qn", "/norestart"}) {
		t.Fatalf("uninstall call %+v", calls)
	}
	if recs, _ := loadRecords(rt.Dir); len(recs.Installs) != 0 {
		t.Fatal("record kept after uninstall")
	}
	// Nothing recorded any more: refused at once, nothing runs.
	res = m.Execute(context.Background(), swCmd("cmd-u2", command.UninstallSoftware, "pkg-7zip-23.01-win-x64"))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "only removes software the agent installed") || len(r.Calls()) != 2 {
		t.Fatalf("%+v", res)
	}
}

func TestUninstallRefusesUnrecordedOrTamperedRecord(t *testing.T) {
	r := &msiRunner{}
	m, rt := startSoftware(t, &fakeFetcher{}, r, "windows", false)
	if res := m.Execute(context.Background(), swCmd("c1", command.UninstallSoftware, "pkg-unknown")); res.Status != command.Failed {
		t.Fatalf("%+v", res)
	}
	// A record whose product code was edited into a command line is refused.
	recs := &installRecords{Version: 1, Installs: map[string]installRecord{
		"pkg-x": {SoftwareID: "pkg-x", Format: "msi", ProductCode: `{X} & calc.exe`},
	}}
	if err := saveRecords(rt.Dir, recs); err != nil {
		t.Fatal(err)
	}
	if res := m.Execute(context.Background(), swCmd("c2", command.UninstallSoftware, "pkg-x")); res.Status != command.Failed || !strings.Contains(res.Detail, "not valid") {
		t.Fatalf("%+v", res)
	}
	if len(r.Calls()) != 0 {
		t.Fatal("ran something")
	}
}

func TestPackageRefusedBeforeAnythingRuns(t *testing.T) {
	cases := map[string]func(p *SignedPackage){
		"wrong id":       func(p *SignedPackage) { p.Manifest.ID = "pkg-other" },
		"wrong platform": func(p *SignedPackage) { p.Manifest.Platform = "linux" },
		"bad hash":       func(p *SignedPackage) { p.Manifest.SHA256 = strings.Repeat("0", 64) },
		"no product":     func(p *SignedPackage) { p.Manifest.Uninstall.MsiProductCode = "" },
		"bad format":     func(p *SignedPackage) { p.Manifest.Format = "exe" },
		"relative path":  func(p *SignedPackage) { p.Path = "pkg.msi" },
		"size":           func(p *SignedPackage) { p.Manifest.Size++ },
		"tampered file": func(p *SignedPackage) {
			_ = os.WriteFile(p.Path, []byte("evil"), 0o600)
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			pkg := newPackage(t, "pkg-a")
			mut(&pkg)
			r := &msiRunner{}
			m, rt := startSoftware(t, &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}, r, "windows", false)
			res := runSW(t, m, rt, swCmd("c", command.InstallSoftware, "pkg-a"))
			if res.Status != command.Failed || !strings.Contains(res.Detail, "refused") {
				t.Fatalf("%+v", res)
			}
			if len(r.Calls()) != 0 {
				t.Fatal("installer ran")
			}
		})
	}
}

func TestDeniedProductRefused(t *testing.T) {
	pkg := newPackage(t, "pkg-a")
	r := &msiRunner{}
	m, rt := startSoftware(t, &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}, r, "windows", false)
	if err := m.ApplyPolicy(withPublishers(`{"deny":["7-zip*"]}`)); err != nil {
		t.Fatal(err)
	}
	res := runSW(t, m, rt, swCmd("c", command.InstallSoftware, "pkg-a"))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "denied") || len(r.Calls()) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestMsiExitCodes(t *testing.T) {
	for code, want := range map[int]command.Status{3010: command.Succeeded, 1641: command.Succeeded, 1603: command.Failed, 1618: command.Failed} {
		pkg := newPackage(t, "pkg-a")
		r := &msiRunner{code: code}
		m, rt := startSoftware(t, &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}, r, "windows", false)
		res := runSW(t, m, rt, swCmd("c", command.InstallSoftware, "pkg-a"))
		if res.Status != want {
			t.Fatalf("exit %d: %+v", code, res)
		}
		if want == command.Succeeded && (res.Output["reboot_required"] != true || !strings.Contains(res.Detail, "reboot required")) {
			t.Fatalf("exit %d: %+v", code, res)
		}
		recs, _ := loadRecords(rt.Dir)
		if (want == command.Succeeded) != (len(recs.Installs) == 1) {
			t.Fatalf("exit %d: records %+v", code, recs)
		}
	}
}

func TestInstallFailsFastWithoutFetcherOrOnUnsupportedOS(t *testing.T) {
	m, _ := startSoftware(t, nil, &msiRunner{}, "windows", false)
	res := m.Execute(context.Background(), swCmd("c", command.InstallSoftware, "pkg-a"))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "modules-r3-software-artifact-fetch") {
		t.Fatalf("%+v", res)
	}
	for _, goos := range []string{"linux", "darwin"} {
		m, _ := startSoftware(t, &fakeFetcher{}, &msiRunner{}, goos, false)
		res := m.Execute(context.Background(), swCmd("c", command.InstallSoftware, "pkg-a"))
		if res.Status != command.Failed || !strings.Contains(res.Detail, "not supported on "+goos+" yet") {
			t.Fatalf("%s: %+v", goos, res)
		}
	}
	if res := m.Execute(context.Background(), swCmd("c", command.InstallSoftware, "Bad Id;rm")); res.Status != command.Failed {
		t.Fatalf("%+v", res)
	}
	if res := m.Execute(context.Background(), command.Command{ID: "x", Type: command.ScanPath}); res.Status != command.Unsupported {
		t.Fatalf("%+v", res)
	}
}

func TestOneAtATimeAndStopCancels(t *testing.T) {
	pkg := newPackage(t, "pkg-a")
	r := &msiRunner{block: true}
	m, rt := startSoftware(t, &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}, r, "windows", false)
	if res := m.Execute(context.Background(), swCmd("c1", command.InstallSoftware, "pkg-a")); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(r.Calls()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	res := m.Execute(context.Background(), swCmd("c2", command.InstallSoftware, "pkg-a"))
	if res.Status != command.Failed || res.Output["reason"] != "busy" || !strings.Contains(res.Detail, "c1") {
		t.Fatalf("%+v", res)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = m.Stop(ctx)
	done := rt.Completed()
	if len(done) != 1 || done[0].CommandID != "c1" || done[0].Status != command.Failed || done[0].Detail != "agent stopping" {
		t.Fatalf("%+v", done)
	}
	if recs, _ := loadRecords(rt.Dir); len(recs.Installs) != 0 {
		t.Fatal("cancelled install recorded")
	}
}

func TestWaitsForBudget(t *testing.T) {
	pkg := newPackage(t, "pkg-a")
	f := &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}
	r := &msiRunner{}
	m, rt := startSoftware(t, f, r, "windows", true)
	if res := m.Execute(context.Background(), swCmd("c1", command.InstallSoftware, "pkg-a")); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	time.Sleep(40 * time.Millisecond)
	f.mu.Lock()
	fetched := f.calls
	f.mu.Unlock()
	if len(r.Calls()) != 0 || fetched != 0 {
		t.Fatal("ran while over budget")
	}
	_ = m.Stop(context.Background())
	if done := rt.Completed(); len(done) != 1 || done[0].Detail != "agent stopping" {
		t.Fatalf("%+v", done)
	}
}

// SR-08: what the package itself says decides, not the manifest.
func TestInstallRefusedOnSignerOrProductCode(t *testing.T) {
	other := "{11111111-2222-3333-4444-555555555555}"
	cases := map[string]struct {
		policy string
		mutPkg func(*SignedPackage)
		mutCk  func(*fakeChecker)
		want   string
	}{
		"unsigned by default": {mutCk: func(c *fakeChecker) {
			c.sig = PackageSignature{Status: SigUnsigned, Code: trustENoSignature, Reason: "TRUST_E_NOSIGNATURE"}
		}, want: "not signed"},
		"unsigned with signatures optional": {policy: `{"require_signed_packages":false}`, mutCk: func(c *fakeChecker) {
			c.sig = PackageSignature{Status: SigUnsigned, Code: trustENoSignature}
		}, want: "not signed"},
		"other signer, same CA pin": {policy: `{"allowed_publishers":["ca-sha256:` + strings.Repeat("22", 32) + `"]}`,
			mutCk: func(c *fakeChecker) { c.sig.Chain = []ChainCert{{SHA256: [32]byte{1}}, {SHA256: [32]byte{3}}} }, want: "not in software.allowed_publishers"},
		"lookalike signer": {policy: `{"allowed_publishers":["Microsoft Corporation"]}`,
			mutCk: func(c *fakeChecker) { c.sig.Signer = "\u041Cicrosoft Corporation" }, want: "mixes scripts"},
		"tampered signature": {policy: `{"require_signed_packages":false}`, mutCk: func(c *fakeChecker) {
			c.sig = PackageSignature{Status: SigInvalid, Code: trustEBadDigest, Reason: "TRUST_E_BAD_DIGEST (0x80096010)"}
		}, want: "TRUST_E_BAD_DIGEST"},
		"verification error": {mutCk: func(c *fakeChecker) { c.sigErr = errors.New("wintrust.dll missing") }, want: "cannot verify"},
		"manifest publisher mismatch": {mutPkg: func(p *SignedPackage) { p.Manifest.Product.Publisher = "Microsoft Corporation" },
			want: "not by \"Microsoft Corporation\""},
		"not in allowed publishers":       {policy: `{"allowed_publishers":["Mozilla Corporation"]}`, want: "not in software.allowed_publishers"},
		"product code of another product": {mutCk: func(c *fakeChecker) { c.props.ProductCode = other }, want: "does not match the manifest"},
		"property table unreadable":       {mutCk: func(c *fakeChecker) { c.propsErr = errors.New("bad MSI") }, want: "Property table"},
		"MSI product name denied": {policy: `{"deny":["*CrowdStrike*"]}`,
			mutCk: func(c *fakeChecker) { c.props.ProductName = "CrowdStrike Windows Sensor" }, want: "own product name"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			pkg := newPackage(t, "pkg-a")
			if tc.mutPkg != nil {
				tc.mutPkg(&pkg)
			}
			ck := validChecker()
			if tc.mutCk != nil {
				tc.mutCk(ck)
			}
			r := &msiRunner{}
			m, rt := startSoftwareWith(t, &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}, r, "windows", false, ck)
			if tc.policy != "" {
				if err := m.ApplyPolicy(withPublishers(tc.policy)); err != nil {
					t.Fatal(err)
				}
			}
			res := runSW(t, m, rt, swCmd("c", command.InstallSoftware, "pkg-a"))
			if res.Status != command.Failed || !strings.Contains(res.Detail, "refused") || !strings.Contains(res.Detail, tc.want) {
				t.Fatalf("%+v", res)
			}
			if len(r.Calls()) != 0 {
				t.Fatal("installer ran")
			}
			if recs, _ := loadRecords(rt.Dir); len(recs.Installs) != 0 {
				t.Fatal("recorded")
			}
		})
	}
}

func TestInstallAllowedCases(t *testing.T) {
	cases := map[string]struct {
		policy string
		mutPkg func(*SignedPackage)
		mutCk  func(*fakeChecker)
	}{
		"matching manifest publisher and allow-list": {policy: `{"allowed_publishers":["Igor Pavlov"]}`,
			mutPkg: func(p *SignedPackage) { p.Manifest.Product.Publisher = "Igor Pavlov" }},
		"issuing CA pin": {policy: `{"allowed_publishers":["ca-sha256:` + strings.Repeat("02", 32) + `"]}`,
			mutCk: func(c *fakeChecker) {
				var ca [32]byte
				for i := range ca {
					ca[i] = 2
				}
				c.sig.Chain = []ChainCert{{SHA256: [32]byte{1}}, {SHA256: ca}}
			}},
		"product code differs only in case": {mutCk: func(c *fakeChecker) { c.props.ProductCode = strings.ToLower(testProductCode) }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			pkg := newPackage(t, "pkg-a")
			if tc.mutPkg != nil {
				tc.mutPkg(&pkg)
			}
			ck := validChecker()
			if tc.mutCk != nil {
				tc.mutCk(ck)
			}
			r := &msiRunner{}
			m, rt := startSoftwareWith(t, &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}, r, "windows", false, ck)
			if tc.policy != "" {
				if err := m.ApplyPolicy(withPublishers(tc.policy)); err != nil {
					t.Fatal(err)
				}
			}
			res := runSW(t, m, rt, swCmd("c", command.InstallSoftware, "pkg-a"))
			if res.Status != command.Succeeded || len(r.Calls()) != 1 {
				t.Fatalf("%+v", res)
			}
			recs, _ := loadRecords(rt.Dir)
			if rec := recs.Installs["pkg-a"]; rec.ProductCode != ck.props.ProductCode || !rec.ProductCodeFromPackage {
				t.Fatalf("%+v", rec)
			}
		})
	}
}

// A package changed after its hash was checked is refused: on Windows the
// lock makes the write fail; elsewhere the re-hash after verification
// catches it.
func TestPackageChangedDuringVerificationRefused(t *testing.T) {
	pkg := newPackage(t, "pkg-a")
	ck := validChecker()
	writeFailed := false
	ck.during = func(string) {
		if err := os.WriteFile(pkg.Path, []byte("MSI package bytes for pkg-b"), 0o600); err != nil {
			writeFailed = true
		}
	}
	r := &msiRunner{}
	m, rt := startSoftwareWith(t, &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}, r, "windows", false, ck)
	res := runSW(t, m, rt, swCmd("c", command.InstallSoftware, "pkg-a"))
	if writeFailed {
		if res.Status != command.Succeeded {
			t.Fatalf("locked file: %+v", res)
		}
		return
	}
	if res.Status != command.Failed || !strings.Contains(res.Detail, "changed during verification") || len(r.Calls()) != 0 {
		t.Fatalf("%+v", res)
	}
}

// msiexec is given the path of the handle that was verified.
func TestMsiexecGetsVerifiedPath(t *testing.T) {
	pkg := newPackage(t, "pkg-a")
	ck := validChecker()
	r := &msiRunner{}
	m, rt := startSoftwareWith(t, &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}, r, "windows", false, ck)
	if res := runSW(t, m, rt, swCmd("c", command.InstallSoftware, "pkg-a")); res.Status != command.Succeeded {
		t.Fatalf("%+v", res)
	}
	calls := r.Calls()
	if len(ck.seen) != 1 || len(calls) != 1 || calls[0].Args[1] != ck.seen[0] {
		t.Fatalf("verified %v, ran %+v", ck.seen, calls)
	}
}

// Records written before SR-08 hold the manifest's product code: refused.
func TestUninstallRefusesUnverifiedProductCode(t *testing.T) {
	r := &msiRunner{}
	m, rt := startSoftware(t, &fakeFetcher{}, r, "windows", false)
	recs := &installRecords{Version: 1, Installs: map[string]installRecord{
		"pkg-x": {SoftwareID: "pkg-x", Format: "msi", ProductCode: testProductCode},
	}}
	if err := saveRecords(rt.Dir, recs); err != nil {
		t.Fatal(err)
	}
	res := m.Execute(context.Background(), swCmd("c", command.UninstallSoftware, "pkg-x"))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "not read from the package") || len(r.Calls()) != 0 {
		t.Fatalf("%+v", res)
	}
}

// Without a fake, a non-Windows build refuses rather than skipping checks.
func TestPlatformCheckerRefusesOffWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("real checker on windows")
	}
	pkg := newPackage(t, "pkg-a")
	r := &msiRunner{}
	m, rt := startSoftwareWith(t, &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}, r, "windows", false, nil)
	res := runSW(t, m, rt, swCmd("c", command.InstallSoftware, "pkg-a"))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "only be verified on windows") || len(r.Calls()) != 0 {
		t.Fatalf("%+v", res)
	}
}

// sameFile: on Windows msiexec gets the final path of the locked handle,
// which may spell the temp directory differently from pkg.Path.
func sameFile(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

// Concurrent installs and uninstalls each update installs.json as one
// step: no record is lost to a stale load-modify-save.
func TestInstallRecordsConcurrentUpdates(t *testing.T) {
	m, dir := &Module{}, t.TempDir()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("pkg-%02d", i)
			if err := m.updateRecords(dir, func(r *installRecords) { r.Installs[id] = installRecord{SoftwareID: id} }); err != nil {
				t.Error(err)
			}
			if _, err := m.readRecords(dir); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if recs, err := loadRecords(dir); err != nil || len(recs.Installs) != 20 {
		t.Fatalf("%d records, err %v", len(recs.Installs), err)
	}
}

// SR2-07: with no allowed_publishers, INSTALL_SOFTWARE is refused at once,
// before any package is fetched.
func TestInstallRefusedWithoutAllowedPublishers(t *testing.T) {
	pkg := newPackage(t, "pkg-a")
	r := &msiRunner{}
	f := &fakeFetcher{pkgs: map[string]SignedPackage{"pkg-a": pkg}}
	m, rt := startSoftwareWith(t, f, r, "windows", false, validChecker())
	for _, pol := range []string{`{}`, `{"require_signed_packages":false}`, `{"allow_publishers":["Igor*"]}`} {
		if err := m.ApplyPolicy(json.RawMessage(pol)); err != nil {
			t.Fatal(err)
		}
		res := m.Execute(context.Background(), swCmd("c", command.InstallSoftware, "pkg-a"))
		if res.Status != command.Failed || !strings.Contains(res.Detail, "allowed_publishers is empty") ||
			!strings.Contains(res.Detail, "ca-sha256:") {
			t.Fatalf("%s: %+v", pol, res)
		}
	}
	if len(r.Calls()) != 0 || len(rt.Completed()) != 0 || f.calls != 0 {
		t.Fatal("installer ran, job started or package fetched")
	}
}
