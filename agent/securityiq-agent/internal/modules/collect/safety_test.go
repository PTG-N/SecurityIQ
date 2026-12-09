package collect

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
)

func TestRunnerRefusesUnapprovedInvocations(t *testing.T) {
	r := execRunner{}
	for _, inv := range []invocation{
		{Bin: "sh", Args: []string{"-c", "id"}},
		{Bin: binPowerShell, Args: []string{"-Command", "Remove-Item C:\\ -Recurse"}},
		{Bin: binSystemctl, Args: []string{"stop", "sshd"}},
		{Bin: binWevtutil, Args: []string{"cl", "Security"}},
	} {
		if _, err := r.Run(context.Background(), inv); !errors.Is(err, errNotApproved) {
			t.Errorf("%v: err %v, want errNotApproved", inv, err)
		}
	}
	// An approved invocation with one argument changed or appended is no
	// longer approved.
	for _, inv := range approvedInvocations() {
		mod := inv
		mod.Args = append(append([]string(nil), inv.Args...), "--extra")
		if isApproved(mod) {
			t.Errorf("appending an argument kept %v approved", inv.Bin)
		}
		if len(inv.Args) > 0 {
			mod.Args = append([]string(nil), inv.Args...)
			mod.Args[len(mod.Args)-1] += "x"
			if isApproved(mod) {
				t.Errorf("changing an argument kept %v approved", inv.Bin)
			}
		}
	}
}

func TestApproveIsSealedAfterFirstUse(t *testing.T) {
	isApproved(invocation{})
	defer func() {
		if recover() == nil {
			t.Fatal("approve after sealing did not panic")
		}
	}()
	approve(binPs, 0, 0, "late")
}

// TestNoParameterPassthrough runs every query and artefact id through
// Execute with a recording runner. Every process the module would start must
// be one of the invocations registered at init, so no command parameter can
// reach an argument vector.
func TestNoParameterPassthrough(t *testing.T) {
	rec := &fakeRunner{out: []byte{}}
	m, rt := newTestModule(t, nil)
	m.Collectors = nil // the real platform collectors
	m.Runner = rec
	for _, q := range querySpecs {
		m.Execute(context.Background(), query(q.ID))
	}
	n := 0
	for _, a := range artefactSpecs {
		if r := m.Execute(context.Background(), artefact(a.ID)); r.Status == command.Accepted {
			n++
			waitCompleted(t, rt, n)
		}
	}
	for _, inv := range rec.calls {
		if !isApproved(inv) {
			t.Errorf("unapproved invocation reached the runner: %v %q", inv.Bin, inv.Args)
		}
		for _, a := range inv.Args {
			for _, id := range append(SupportedQueries(), SupportedArtefacts()...) {
				if a == id {
					t.Errorf("catalogue id %q appears as an argument of %s", id, inv.Bin)
				}
			}
		}
	}
	t.Logf("%d invocations, all approved", len(rec.calls))
}

// TestExecIsConfinedToRunner scans the package source: only runner.go may
// start processes, approve() may only be called from package-level variable
// initialisers (or the fixed ps() helper they use), and no file imports a
// shell-like package.
func TestExecIsConfinedToRunner(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if f != "runner.go" && (strings.Contains(string(src), "os/exec") || strings.Contains(string(src), "syscall.Exec") ||
			strings.Contains(string(src), "StartProcess")) {
			t.Errorf("%s starts processes outside runner.go", f)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "approve" && fn.Name.Name != "ps" {
					t.Errorf("%s: approve called inside func %s; invocations must be fixed at init", f, fn.Name.Name)
				}
				return true
			})
		}
	}
}

// The command catalogue still has no generic execution type, and the two
// commands this module handles take exactly one catalogue id each.
func TestCommandSpecsTakeOnlyCatalogueIDs(t *testing.T) {
	for _, typ := range []command.Type{command.RunApprovedQuery, command.CollectArtefact} {
		spec, ok := command.Lookup(typ)
		if !ok || len(spec.Params) != 1 || spec.Params[0].Kind != command.KindCatalogID {
			t.Errorf("%s spec changed: %+v", typ, spec)
		}
	}
	for _, typ := range command.Types() {
		n := strings.ToUpper(string(typ))
		for _, banned := range []string{"RUN_COMMAND", "EXECUTE", "SHELL", "SCRIPT"} {
			if strings.Contains(n, banned) {
				t.Errorf("generic execution command %s", typ)
			}
		}
	}
}

func TestIDsAreValidCatalogueIDsAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, q := range querySpecs {
		if seen["q"+q.ID] {
			t.Errorf("duplicate query %s", q.ID)
		}
		seen["q"+q.ID] = true
		if len(q.Key) == 0 || q.DefaultMaxRows <= 0 || q.DefaultMaxRows > ceilMaxRows {
			t.Errorf("query %s spec incomplete", q.ID)
		}
	}
	cs := map[string]bool{}
	for _, q := range querySpecs {
		cs[q.ID] = true
	}
	for _, s := range sectionOnly {
		cs[s] = true
	}
	for _, a := range artefactSpecs {
		if seen["a"+a.ID] {
			t.Errorf("duplicate artefact %s", a.ID)
		}
		seen["a"+a.ID] = true
		for _, s := range a.Sections {
			if !cs[s] {
				t.Errorf("artefact %s section %s has no collector anywhere", a.ID, s)
			}
		}
	}
	for id := range collectors() {
		if !cs[id] {
			t.Errorf("platform collector %s is not a declared id", id)
		}
	}
}
