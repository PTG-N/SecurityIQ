package patch

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

func mustPolicy(t *testing.T, js string) *policy {
	t.Helper()
	p, err := parsePolicy(json.RawMessage(js))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyDefaults(t *testing.T) {
	p := mustPolicy(t, ``)
	if p.interval != 4*time.Hour || p.timeout != 2*time.Hour || p.cfg.Reboot != RebootNever || p.cfg.DryRun || len(p.windows) != 0 {
		t.Fatalf("%+v", p.cfg)
	}
	if open, _ := p.inWindow(time.Now()); open {
		t.Fatal("default policy has an open window")
	}
	if ok, _ := p.approve(Update{ID: "kb1", Classification: ClassSecurity, Severity: events.SevLow}); !ok {
		t.Fatal("security update not approved by default")
	}
	if ok, _ := p.approve(Update{ID: "kb2", Classification: ClassDriver, Severity: events.SevLow}); ok {
		t.Fatal("driver approved by default")
	}
}

func TestPolicyClamps(t *testing.T) {
	p := mustPolicy(t, `{"assess_interval_minutes": 1, "install_timeout_minutes": 100000}`)
	if p.interval != 30*time.Minute || p.timeout != 8*time.Hour {
		t.Fatal(p.interval, p.timeout)
	}
}

func TestPolicyRejectsInvalid(t *testing.T) {
	for _, js := range []string{
		`{"reboot": "always"}`,
		`{"timezone": "Mars/Olympus"}`,
		`{"maintenance_windows": [{"days": ["mon"], "start": "25:00", "end": "02:00"}]}`,
		`{"maintenance_windows": [{"days": ["mon"], "start": "02:00", "end": "02:00"}]}`,
		`{"maintenance_windows": [{"days": ["funday"], "start": "01:00", "end": "02:00"}]}`,
		`{"maintenance_windows": [{"days": [], "start": "01:00", "end": "02:00"}]}`,
		`{"maintenance_windows": [{"days": ["mon"], "start": "24:00", "end": "02:00"}]}`,
		`{"auto_approve": {"classifications": ["everything"]}}`,
		`{"auto_approve": {"min_severity": "urgent"}}`,
		`{"excluded_ids": ["KB123"]}`,
		`{"approved_ids": ["*"]}`,
		`{"dry_run": "yes"}`,
	} {
		if _, err := parsePolicy(json.RawMessage(js)); err == nil {
			t.Errorf("accepted %s", js)
		}
	}
}

func TestWindows(t *testing.T) {
	p := mustPolicy(t, `{"timezone": "Asia/Kolkata", "maintenance_windows": [
		{"days": ["sat"], "start": "22:00", "end": "04:00"},
		{"days": ["Wednesday"], "start": "13:00", "end": "14:30"}]}`)
	ist, _ := time.LoadLocation("Asia/Kolkata")
	at := func(y, mo, d, h, mi int) time.Time { return time.Date(y, time.Month(mo), d, h, mi, 0, 0, ist) }
	// 2026-12-05 is a Saturday.
	cases := []struct {
		t    time.Time
		open bool
	}{
		{at(2026, 12, 5, 21, 59), false},
		{at(2026, 12, 5, 22, 0), true},
		{at(2026, 12, 5, 23, 59), true},
		{at(2026, 12, 6, 3, 59), true}, // Sunday morning, carried over from Saturday
		{at(2026, 12, 6, 4, 0), false},
		{at(2026, 12, 6, 22, 30), false}, // Sunday night: not listed
		{at(2026, 12, 9, 13, 30), true},  // Wednesday
		{at(2026, 12, 9, 14, 30), false},
	}
	for _, c := range cases {
		if open, _ := p.inWindow(c.t); open != c.open {
			t.Errorf("%s: open=%v want %v", c.t, open, c.open)
		}
	}
	// The same instant expressed in UTC gives the same answer.
	if open, _ := p.inWindow(at(2026, 12, 5, 23, 0).UTC()); !open {
		t.Error("timezone not applied")
	}
	_, closes := p.inWindow(at(2026, 12, 5, 23, 0))
	if !closes.Equal(at(2026, 12, 6, 4, 0)) {
		t.Errorf("closes %s", closes)
	}
	next := p.nextWindow(at(2026, 12, 7, 9, 0)) // Monday
	if !next.Equal(at(2026, 12, 9, 13, 0)) {
		t.Errorf("next window %s", next)
	}
}

func TestWholeDayWindow(t *testing.T) {
	p := mustPolicy(t, `{"timezone": "UTC", "maintenance_windows": [{"days": ["*"], "start": "00:00", "end": "24:00"}]}`)
	for h := 0; h < 24; h++ {
		if open, _ := p.inWindow(time.Date(2026, 12, 8, h, 30, 0, 0, time.UTC)); !open {
			t.Fatalf("hour %d closed", h)
		}
	}
}

func TestApproval(t *testing.T) {
	p := mustPolicy(t, `{"auto_approve": {"classifications": ["security"], "min_severity": "critical"},
		"approved_ids": ["kb890830", "apt-tzdata-*"], "excluded_ids": ["apt-linux-*", "kb5032190"]}`)
	cases := []struct {
		u  Update
		ok bool
	}{
		{Update{ID: "kb1", Classification: ClassSecurity, Severity: events.SevCritical}, true},
		{Update{ID: "kb2", Classification: ClassSecurity, Severity: events.SevHigh}, false},
		{Update{ID: "kb5032190", Classification: ClassSecurity, Severity: events.SevCritical}, false}, // excluded wins
		{Update{ID: "kb890830", Classification: ClassUpdate, Severity: events.SevLow}, true},
		{Update{ID: "apt-tzdata-2024a", Classification: ClassUpdate, Severity: events.SevLow}, true},
		{Update{ID: "apt-linux-image-6.8", Classification: ClassSecurity, Severity: events.SevCritical}, false},
		{Update{ID: "kb3", Classification: ClassSecurity, Severity: events.SevCritical, Ambiguous: true}, false},
	}
	for _, c := range cases {
		if ok, why := p.approve(c.u); ok != c.ok {
			t.Errorf("%s: ok=%v (%s), want %v", c.u.ID, ok, why, c.ok)
		}
	}
}
