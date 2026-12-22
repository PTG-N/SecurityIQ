package prevent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// AutoQuarantinePolicy is prevent.auto_quarantine (decision 10,
// docs/agent/decisions/2026-12-11-decisions-10-12.md). Off by default.
type AutoQuarantinePolicy struct {
	// Enabled turns automatic quarantine on for this device group.
	Enabled bool `json:"enabled,omitempty"`
	// MinSeverity is the lowest detection severity that quarantines:
	// "high" (default) or "critical".
	MinSeverity string `json:"min_severity,omitempty"`
	// MaxPerHour caps automatic quarantines in any rolling hour (default
	// 20, at most 1000). Beyond it detections are reported, not
	// quarantined, and health is degraded.
	MaxPerHour int `json:"max_per_hour,omitempty"`
	// IncludeArchives: when the only qualifying findings are archive
	// members, quarantine the archive file itself (default false: such
	// detections are only reported).
	IncludeArchives bool `json:"include_archives,omitempty"`
}

const (
	defaultAutoQPerHour = 20
	ceilAutoQPerHour    = 1000
	autoQWindow         = time.Hour
)

func (a AutoQuarantinePolicy) validate() error {
	switch a.MinSeverity {
	case "", string(events.SevHigh), string(events.SevCritical):
	default:
		return fmt.Errorf("min_severity must be \"high\" or \"critical\", not %q", a.MinSeverity)
	}
	if a.MaxPerHour < 0 || a.MaxPerHour > ceilAutoQPerHour {
		return fmt.Errorf("max_per_hour must be 0..%d (0 = default %d)", ceilAutoQPerHour, defaultAutoQPerHour)
	}
	return nil
}

func (a AutoQuarantinePolicy) minSeverity() events.Severity {
	if a.MinSeverity == "" {
		return events.SevHigh
	}
	return events.Severity(a.MinSeverity)
}

func (a AutoQuarantinePolicy) perHour() int {
	if a.MaxPerHour == 0 {
		return defaultAutoQPerHour
	}
	return a.MaxPerHour
}

// Outcomes reported in the detection's raw_event.auto_quarantine.status.
const (
	aqQuarantined = "quarantined"  // respond moved the file; quarantine_id is set
	aqFailed      = "failed"       // respond refused or failed (reason)
	aqChanged     = "changed"      // file no longer has the detected hash
	aqSkipped     = "skipped"      // not eligible (reason)
	aqRateLimited = "rate_limited" // max_per_hour reached
)

// autoQLimiter is the rolling-hour cap.
type autoQLimiter struct {
	mu      sync.Mutex
	times   []time.Time
	limited time.Time // last refusal by the cap; zero when none
}

// take reserves one quarantine at now, or reports the cap reached.
func (l *autoQLimiter) take(now time.Time, max int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	if len(l.times) >= max {
		l.limited = now
		return false
	}
	l.times = append(l.times, now)
	return true
}

func (l *autoQLimiter) pruneLocked(now time.Time) {
	i := 0
	for i < len(l.times) && now.Sub(l.times[i]) >= autoQWindow {
		i++
	}
	l.times = l.times[i:]
}

// degraded reports whether the cap refused a quarantine within the last
// hour and the window is still full.
func (l *autoQLimiter) degraded(now time.Time, max int) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	if l.limited.IsZero() || now.Sub(l.limited) >= autoQWindow || len(l.times) < max {
		l.limited = time.Time{}
		return false, len(l.times)
	}
	return true, len(l.times)
}

// autoQuarantine decides and, if allowed, performs the automatic
// quarantine of a malicious FileResult. It returns the raw_event
// auto_quarantine report, or nil when automatic quarantine is off.
// detectionKey is the event_key the detection will carry.
//
// Never for: a verdict other than malicious; findings below min_severity;
// heuristic findings (incomplete or unscannable content, archive bombs);
// allow-listed paths or hashes; canaries; archive members unless
// include_archives. The file is hashed again just before the call, and
// respond checks the hash of the moved file once more.
func (m *Module) autoQuarantine(r FileResult, top Finding, detectionKey string) map[string]interface{} {
	p := m.policy()
	aq := p.AutoQuarantine
	// Indicator-set hash findings in block mode use this path whether or
	// not auto_quarantine is enabled (THREAT-INTEL.md 3.2); with it off,
	// only those findings count.
	tiOnly := !aq.Enabled
	if tiOnly && !hasIndicatorBlock(r) {
		return nil
	}
	skip := func(status, reason string) map[string]interface{} {
		return map[string]interface{}{"status": status, "reason": reason}
	}
	if r.Verdict != VerdictMalicious {
		return skip(aqSkipped, "verdict is "+string(r.Verdict))
	}
	if !sha256Hex(r.SHA256) {
		return skip(aqSkipped, "no SHA-256 for the file")
	}
	min := sevRank(aq.minSeverity())
	direct, member := false, false
	var best Finding
	for _, f := range r.Findings {
		if (f.Source != "hash" && f.Source != "yara") || f.Rule == RuleScanIncomplete || sevRank(f.Severity) < min {
			continue
		}
		if tiOnly && !indicatorsBlock(f) {
			continue
		}
		if f.Member == "" {
			direct = true
		} else {
			member = true
		}
		if best.Rule == "" || sevRank(f.Severity) > sevRank(best.Severity) {
			best = f
		}
	}
	switch {
	case !direct && !member:
		return skip(aqSkipped, "no signature finding at or above "+string(aq.minSeverity()))
	case !direct && !aq.IncludeArchives:
		return skip(aqSkipped, "detection is inside an archive and include_archives is false")
	}
	if eng := m.engine.Load(); eng != nil {
		if len(eng.AllowPaths) > 0 && excluded(r.Path, eng.AllowPaths) {
			return skip(aqSkipped, "path is allow-listed")
		}
		var sum [32]byte
		if b, err := hex.DecodeString(r.SHA256); err == nil && len(b) == 32 {
			copy(sum[:], b)
			if allowed, _ := eng.Hashes.Lookup(sum); allowed {
				return skip(aqSkipped, "hash is allow-listed")
			}
		}
	}
	if m.isCanaryPath(r.Path) {
		return skip(aqSkipped, "file is a ransomware canary")
	}
	m.mu.Lock()
	rt, ctx := m.rt, m.ctx
	m.mu.Unlock()
	lq, ok := rt.(module.LocalQuarantine)
	if !ok {
		return skip(aqFailed, module.ErrNoQuarantine.Error())
	}
	if !m.autoQ.take(m.now(), aq.perHour()) {
		rt.Logger().Printf("prevent: automatic quarantine cap (%d per hour) reached; %s reported only", aq.perHour(), r.Path)
		return skip(aqRateLimited, fmt.Sprintf("max_per_hour (%d) reached; detection reported only", aq.perHour()))
	}
	if now, err := rehashFile(r.Path); err != nil {
		return skip(aqFailed, "re-hash before quarantine: "+err.Error())
	} else if now != r.SHA256 {
		return skip(aqChanged, "file changed since it was scanned (hash now "+now+")")
	}
	if best.Rule == "" {
		best = top
	}
	d := module.Detection{Name: detectionName(best.Rule), Severity: best.Severity, EventKey: detectionKey}
	id, err := lq.QuarantineDetected(ctx, r.Path, r.SHA256, d)
	switch {
	case errors.Is(err, module.ErrQuarantineChanged):
		return skip(aqChanged, err.Error())
	case err != nil:
		return skip(aqFailed, err.Error())
	}
	out := map[string]interface{}{"status": aqQuarantined, "quarantine_id": id}
	if !direct {
		out["archive"] = true
	}
	return out
}

func (m *Module) isCanaryPath(p string) bool {
	m.mu.Lock()
	c := m.canaries
	dirs := append([]string(nil), m.canaryDirs...)
	m.mu.Unlock()
	if c != nil && c.IsCanary(p) {
		return true
	}
	return len(dirs) > 0 && excluded(p, dirs)
}

func sha256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// rehashFile returns the SHA-256 of a regular file at a local path.
func rehashFile(path string) (string, error) {
	if err := localAbs(path); err != nil {
		return "", err
	}
	f, err := openRegular(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// detectionName maps a rule or hash-set name onto module.Detection's
// character set ([A-Za-z0-9_.:-], 1-128).
func detectionName(s string) string {
	var b strings.Builder
	for _, c := range s {
		if b.Len() >= 128 {
			break
		}
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == ':', c == '-':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "prevent.detection"
	}
	return b.String()
}

// hasIndicatorBlock reports whether a result has an indicator-set finding in
// block mode.
func hasIndicatorBlock(r FileResult) bool {
	for _, f := range r.Findings {
		if indicatorsBlock(f) {
			return true
		}
	}
	return false
}
