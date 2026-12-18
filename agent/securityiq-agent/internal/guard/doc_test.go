package guard

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func policyKeys(t reflect.Type, prefix string, out *[]string) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			continue
		}
		ft := f.Type
		if ft.Kind() == reflect.Struct && ft != reflect.TypeOf(Duration{}) {
			policyKeys(ft, prefix+name+".", out)
			continue
		}
		*out = append(*out, prefix+name)
	}
}

// Every key of the agentctl section is documented in CONTRACTS.md.
func TestAgentctlKeysDocumented(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "agent", "CONTRACTS.md"))
	if err != nil {
		t.Skip("CONTRACTS.md not found:", err)
	}
	doc := string(raw)
	start := strings.Index(doc, "### `agentctl`")
	if start < 0 {
		t.Fatal("CONTRACTS.md has no agentctl section")
	}
	sec := doc[start:]
	if end := strings.Index(sec[5:], "\n### "); end > 0 {
		sec = sec[:end+5]
	}
	var keys []string
	policyKeys(reflect.TypeOf(Policy{}), "", &keys)
	for _, k := range keys {
		if !strings.Contains(sec, "| `"+k+"` |") {
			t.Errorf("CONTRACTS.md agentctl section does not document %s", k)
		}
	}
	for _, f := range Features {
		if !strings.Contains(sec, "`"+string(f)+"`") {
			t.Errorf("feature %s not documented", f)
		}
	}
}
