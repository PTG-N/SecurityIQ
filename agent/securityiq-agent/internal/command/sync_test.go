package command

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"
)

// repoRoot walks up from this package to the repository root.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "proto")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	t.Skip("repository root not found; run from a full checkout")
	return ""
}

// The proto CommandType enum and the Go catalogue must list the same names.
func TestCatalogueMatchesProto(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "proto/securityiq/agent/v1/agent.proto"))
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)enum CommandType \{(.*?)\}`).FindSubmatch(raw)
	if block == nil {
		t.Fatal("CommandType enum not found in agent.proto")
	}
	var inProto []string
	for _, m := range regexp.MustCompile(`(?m)^\s*([A-Z_]+)\s*=\s*\d+;`).FindAllSubmatch(block[1], -1) {
		if name := string(m[1]); name != "COMMAND_TYPE_UNSPECIFIED" {
			inProto = append(inProto, name)
		}
	}
	var inGo []string
	for _, typ := range Types() {
		inGo = append(inGo, string(typ))
	}
	sort.Strings(inProto)
	sort.Strings(inGo)
	if len(inProto) != len(inGo) {
		t.Fatalf("proto has %v\ngo has    %v", inProto, inGo)
	}
	for i := range inGo {
		if inGo[i] != inProto[i] {
			t.Fatalf("proto has %v\ngo has    %v", inProto, inGo)
		}
	}
}

// Every edr_delegate action in the server catalogue must be executable by the
// agent, or the server will dispatch actions nothing can perform.
func TestServerEDRActionsAreInAgentCatalogue(t *testing.T) {
	path := filepath.Join(repoRoot(t), "services/security-api/src/modules/response/action-catalogue.ts")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("server catalogue not present: %v", err)
	}
	entry := regexp.MustCompile(`(?s)\n  ([A-Z_]+): \{.*?mode: '([a-z_]+)'`)
	found := 0
	for _, m := range entry.FindAllSubmatch(raw, -1) {
		if string(m[2]) != "edr_delegate" {
			continue
		}
		found++
		if _, ok := Lookup(Type(m[1])); !ok {
			t.Errorf("server edr_delegate action %s is missing from the agent catalogue", m[1])
		}
	}
	if found == 0 {
		t.Fatal("no edr_delegate actions parsed; has the server catalogue format changed?")
	}
}
