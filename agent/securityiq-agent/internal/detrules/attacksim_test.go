package detrules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

var attackSimDir = filepath.Join("..", "..", "..", "..", "tools", "attack-sim")

type simScenario struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Technique     string   `json:"technique"`
	Step          string   `json:"step"`
	ExpectedRules []string `json:"expected_rules"`
	Required      bool     `json:"required"`
	Emulates      []struct {
		ProcessName string   `json:"process_name"`
		ParentName  string   `json:"parent_name"`
		ProcessPath string   `json:"process_path"`
		CommandLine string   `json:"command_line"`
		Argv        []string `json:"argv"`
	} `json:"emulates"`
}

// TestAttackSimScenarios: every simulation scenario names library rules of
// its platform, and the process starts it emulates fire every rule it
// expects in this evaluator (the runner on the real machine must then see
// the same). The harness folder names no external attack framework or
// open-source tool.
func TestAttackSimScenarios(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(attackSimDir, "scenarios.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Format  string        `json:"format"`
		Windows []simScenario `json:"windows"`
		Linux   []simScenario `json:"linux"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	_, lib := loadLibrary(t)
	stepRe := regexp.MustCompile(`^[a-z][a-z0-9_]{1,40}$`)
	for platform, list := range map[string][]simScenario{"windows": doc.Windows, "linux": doc.Linux} {
		var rules []*Compiled
		for _, l := range lib {
			if contains(l.c.Rule.Platforms, platform) {
				rules = append(rules, l.c)
			}
		}
		ids := map[string]bool{}
		required := 0
		for _, s := range list {
			if ids[s.ID] || !stepRe.MatchString(s.Step) || !techniqueRe.MatchString(s.Technique) || len(s.ExpectedRules) == 0 {
				t.Errorf("%s: duplicate id, bad step, technique or no expected rules", s.ID)
			}
			ids[s.ID] = true
			if s.Required {
				required++
			}
			for _, r := range s.ExpectedRules {
				l, ok := lib[r]
				if !ok || !contains(l.c.Rule.Platforms, platform) {
					t.Errorf("%s expects %s, which is not a %s library rule", s.ID, r, platform)
				}
			}
			if len(s.Emulates) == 0 {
				continue
			}
			eng := NewEngine(platform, rules)
			fired := map[string]bool{}
			for i, em := range s.Emulates {
				user := "QG\\simuser"
				if platform == "linux" {
					user = "root"
				}
				ev := &events.Event{ID: "sim", Type: events.ProcessStart, OccurredAt: TestBase.Add(time.Duration(i*2) * time.Second), User: user,
					Process: &events.Process{PID: int64(100 + i), Name: em.ProcessName, ParentName: em.ParentName, Path: em.ProcessPath, CmdLine: em.CommandLine}}
				for _, h := range eng.Evaluate(ev) {
					fired[h.Rule.Rule.ID] = true
				}
				if platform == "linux" && strings.Join(em.Argv, " ") != em.CommandLine {
					t.Errorf("%s: argv and command_line disagree", s.ID)
				}
			}
			for _, r := range s.ExpectedRules {
				if !fired[r] {
					t.Errorf("%s (%s): the emulated process starts do not fire %s", s.ID, s.Name, r)
				}
			}
		}
		if required < 5 {
			t.Errorf("%s: only %d required scenarios", platform, required)
		}
	}
	forbidden := regexp.MustCompile(`(?i)atomic[ -]?red|redcanary|invoke-atomic|mimikatz|impacket|bloodhound|sharphound|rubeus|cobalt ?strike|metasploit|wazuh|osquery|velociraptor|clamav`)
	_ = filepath.Walk(attackSimDir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, _ := os.ReadFile(p)
		if m := forbidden.Find(data); m != nil {
			t.Errorf("%s names an external tool or framework (%q)", p, m)
		}
		return nil
	})
}
