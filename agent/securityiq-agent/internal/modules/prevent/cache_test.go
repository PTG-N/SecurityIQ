package prevent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

func TestScanCacheUnit(t *testing.T) {
	fp := [32]byte{1}
	c := NewScanCache(fp, CacheConfig{MaxEntries: 4, MaxAge: time.Hour})
	id := fileID{dev: 1, ino: 2, size: 3, mtime: 4, ctime: 5}
	if c.Hit("/a", id) {
		t.Fatal("hit on empty cache")
	}
	c.Put("/a", id)
	if !c.Hit("/a", id) {
		t.Fatal("miss after put")
	}
	for _, changed := range []fileID{
		{dev: 9, ino: 2, size: 3, mtime: 4, ctime: 5},
		{dev: 1, ino: 9, size: 3, mtime: 4, ctime: 5},
		{dev: 1, ino: 2, size: 9, mtime: 4, ctime: 5},
		{dev: 1, ino: 2, size: 3, mtime: 9, ctime: 5},
		{dev: 1, ino: 2, size: 3, mtime: 4, ctime: 9}, // content rewritten, mtime restored
	} {
		if c.Hit("/a", changed) {
			t.Errorf("hit for changed identity %+v", changed)
		}
	}
	if c.Hit("/b", id) {
		t.Fatal("hit for another path")
	}
	// Persistence round trip; a different engine fingerprint starts empty.
	p := filepath.Join(t.TempDir(), "cache.bin")
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	if c2 := LoadScanCache(p, fp, CacheConfig{}); !c2.Hit("/a", id) {
		t.Fatal("entry lost across save/load")
	}
	if c3 := LoadScanCache(p, [32]byte{2}, CacheConfig{}); c3.Len() != 0 {
		t.Fatal("cache kept across an engine change")
	}
	writeFile(t, p, []byte("garbage"))
	if c4 := LoadScanCache(p, fp, CacheConfig{}); c4.Len() != 0 {
		t.Fatal("corrupt cache loaded")
	}
	// Expiry.
	now := time.Now()
	c.now = func() time.Time { return now.Add(2 * time.Hour) }
	if c.Hit("/a", id) {
		t.Fatal("expired entry hit")
	}
	// Bounded size.
	for i := 0; i < 20; i++ {
		c.Put("/f"+string(rune('a'+i)), id)
	}
	if c.Len() > 4 {
		t.Fatalf("cache grew to %d", c.Len())
	}
}

func TestScanTreeUsesCache(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5; i++ {
		writeFile(t, filepath.Join(dir, "clean"+string(rune('0'+i))+".txt"), []byte("clean content"))
	}
	bad := filepath.Join(dir, "zz-sample.bin")
	writeFile(t, bad, sample())
	e := markerEngine(t)
	cache := NewScanCache([32]byte{7}, CacheConfig{})
	opts := ScanOptions{Cache: cache}
	s1 := e.ScanTreeOpts(context.Background(), dir, Limits{}, budgetOK(), nil, opts)
	if s1.FilesScanned != 6 || s1.Cached != 0 || s1.Malicious != 1 {
		t.Fatalf("first = %+v", s1)
	}
	s2 := e.ScanTreeOpts(context.Background(), dir, Limits{}, budgetOK(), nil, opts)
	// Clean files come from the cache; the flagged one is always rescanned.
	if s2.Cached != 5 || s2.FilesScanned != 1 || s2.Malicious != 1 {
		t.Fatalf("second = %+v", s2)
	}
	// A changed file is rescanned and caught.
	p := filepath.Join(dir, "clean2.txt")
	writeFile(t, p, sample())
	s3 := e.ScanTreeOpts(context.Background(), dir, Limits{}, budgetOK(), nil, opts)
	if s3.Cached != 4 || s3.Malicious != 2 {
		t.Fatalf("third = %+v", s3)
	}
}

func TestScanTreeResume(t *testing.T) {
	dir := t.TempDir()
	var all []string
	for _, rel := range []string{"a/1.txt", "a/2.txt", "b/c/3.txt", "b/c/4.txt", "b/5.txt", "d.txt", "e/6.txt"} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		writeFile(t, p, []byte(rel))
		all = append(all, p)
	}
	e := markerEngine(t)
	// Stop after 3 files, then resume from the checkpoint until done.
	seen := map[string]int{}
	after := ""
	for round := 0; round < 10; round++ {
		var last string
		s := e.ScanTreeOpts(context.Background(), dir, Limits{MaxFiles: 3}, budgetOK(), nil,
			ScanOptions{ResumeAfter: after, Progress: func(s *Summary) { seen[s.LastPath]++; last = s.LastPath }})
		if s.StopReason == "" {
			break
		}
		if s.StopReason != "max_files reached" {
			t.Fatalf("stop = %q", s.StopReason)
		}
		after = last
	}
	for _, p := range all {
		if seen[p] != 1 {
			t.Errorf("%s handled %d times", p, seen[p])
		}
	}
	if len(seen) != len(all) {
		t.Fatalf("seen %d of %d: %v", len(seen), len(all), seen)
	}
	// A checkpoint that no longer exists resumes at the next name
	// ("3a.txt" sorts between "3.txt" and "4.txt").
	var got []string
	e.ScanTreeOpts(context.Background(), dir, Limits{}, budgetOK(), nil,
		ScanOptions{ResumeAfter: filepath.Join(dir, "b", "c", "3a.txt"), Progress: func(s *Summary) { got = append(got, s.LastPath) }})
	if len(got) == 0 || got[0] != filepath.Join(dir, "b", "c", "4.txt") {
		t.Fatalf("resume after a vanished file: %v", got)
	}
}

func TestScheduledScanResumesAfterStop(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	for i := 0; i < 25; i++ {
		writeFile(t, filepath.Join(dir, "f"+string(rune('a'+i))+".txt"), []byte("clean"))
	}
	writeFile(t, filepath.Join(dir, "zz", "sample.bin"), sample())
	f.apply(map[string]interface{}{
		"schedule": map[string]interface{}{"interval": "24h", "paths": []string{dir}},
		"limits":   map[string]interface{}{"max_files": 10},
	})
	waitFor(t, "first stop", func() bool { return f.m.resumed.Load() >= 1 })
	if _, err := os.Stat(f.m.progressFile(kindFull)); err != nil {
		t.Fatal("no checkpoint written")
	}
	// The retry is scheduled later, not immediately.
	if next := f.m.nextScheduled(f.m.policy(), kindFull); time.Until(next) < 10*time.Minute {
		t.Fatalf("retry at %v", next)
	}
	done := false
	for i := 0; i < 10 && !done; i++ {
		done = f.m.runScheduled(f.ctx, kindFull)
	}
	if !done {
		t.Fatal("scan never finished")
	}
	if _, err := os.Stat(f.m.progressFile(kindFull)); !os.IsNotExist(err) {
		t.Fatal("checkpoint left after completion")
	}
	var scanned float64
	for _, e := range eventsOf(f.rt, events.ScanResult) {
		if e.Raw["summary"] == true {
			scanned += float64(e.Raw["files_scanned"].(int))
		}
	}
	if scanned != 26 {
		t.Fatalf("files scanned across resumed runs = %v, want 26", scanned)
	}
	if n := len(eventsOf(f.rt, events.Detection)); n != 1 {
		t.Fatalf("detections = %d", n)
	}
	// The next full run reads nothing unchanged: the cache answers.
	// (Cached files count toward max_files, so lift the test limit; the
	// limit is not part of the cache fingerprint, so the cache survives.)
	f.apply(map[string]interface{}{"schedule": map[string]interface{}{"interval": "24h", "paths": []string{dir}}})
	f.m.runScheduled(f.ctx, kindFull)
	res := eventsOf(f.rt, events.ScanResult)
	last := res[len(res)-1]
	if last.Raw["cached"] != 25 || last.Raw["files_scanned"] != 1 {
		t.Fatalf("cached run summary = %v", last.Raw)
	}
}

func TestQuickScheduledScan(t *testing.T) {
	f := newFixture(t)
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "u1", "Downloads", "x.bin"), sample())
	writeFile(t, filepath.Join(home, "u2", "Downloads", "a", "b", "deep.bin"), sample()) // beyond max_depth 1
	writeFile(t, filepath.Join(home, "u2", "Documents", "doc.bin"), sample())            // not a quick path
	f.apply(map[string]interface{}{"quick_schedule": map[string]interface{}{
		"interval": "1h", "paths": []string{filepath.Join(home, "*", "Downloads")}, "max_depth": 1}})
	waitFor(t, "quick scan", func() bool { return f.m.scheduled.Load() >= 1 })
	dets := eventsOf(f.rt, events.Detection)
	if len(dets) != 1 || dets[0].Raw["trigger"] != "scheduled_quick" || !strings.HasSuffix(dets[0].File.Path, "x.bin") {
		t.Fatalf("detections = %+v", dets)
	}
	if st := f.m.loadSchedule(); st.LastQuick.IsZero() || !st.LastRun.IsZero() {
		t.Fatalf("schedule state = %+v", st)
	}
	if len(quickScanDefaults()) == 0 {
		t.Fatal("no quick scan defaults")
	}
}

func TestPolicyAllowListThroughModule(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	allowed := filepath.Join(dir, "vendor", "tools", "sample.bin")
	writeFile(t, allowed, sample())
	byHash := filepath.Join(dir, "other", "hash.bin")
	other := append([]byte("hash allow "), sample()[:0]...)
	other = append(other, []byte(" SIQ-TEST-MALWARE-MARKER-7F3A2C")...)
	writeFile(t, byHash, other)
	blocked := filepath.Join(dir, "vendor", "tools", "blocked.bin")
	writeFile(t, blocked, f.bad)
	f.apply(map[string]interface{}{"allow_list": map[string]interface{}{
		"paths":  []string{filepath.Join(dir, "vendor", "tools") + string(filepath.Separator)},
		"hashes": []string{sha(other)},
	}})
	res := f.m.Execute(f.ctx, scanCmd(dir))
	out := res.Output
	if out["malicious"] != 1 || out["allowlisted"] != 2 {
		t.Fatalf("output = %v", out)
	}
	// The one detection is the block-listed hash under the allow-listed path.
	dets := eventsOf(f.rt, events.Detection)
	if len(dets) != 1 || dets[0].File.Path != blocked {
		t.Fatalf("detections = %+v", dets)
	}
}

func TestNewPolicyKeysValidation(t *testing.T) {
	key := `"signing_public_keys":["11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="]`
	good := []string{
		`"archives":{"enabled":false}`,
		`"archives":{"max_depth":5,"max_members":5000,"max_total_mb":512,"max_member_mb":128,"max_ratio":200,"max_time":"1m"}`,
		`"allow_list":{"hashes":["` + strings.Repeat("a", 64) + `","` + strings.Repeat("b", 40) + `","` + strings.Repeat("c", 32) + `"],"paths":["/opt/vendor/bin/*","C:\\Tools\\Sysinternals\\"],"ignore_rules":["SIQ_PowerShell_Encoded_Hidden"]}`,
		`"quick_schedule":{"interval":"4h","jitter":"30m"}`,
		`"quick_schedule":{"interval":"1h","paths":["/home/*/Downloads"],"max_depth":2}`,
		`"cache":{"enabled":false}`,
		`"cache":{"max_entries":500000,"max_age":"72h"}`,
	}
	for _, g := range good {
		if _, err := ParsePolicy([]byte(`{` + key + `,` + g + `}`)); err != nil {
			t.Errorf("%s: %v", g, err)
		}
	}
	bad := map[string]string{
		`"archives":{"max_depth":9}`:                               "max_depth",
		`"archives":{"max_ratio":5}`:                               "max_ratio",
		`"archives":{"max_total_mb":4096}`:                         "max_total_mb",
		`"archives":{"max_time":"1h"}`:                             "max_time",
		`"allow_list":{"hashes":["xyz"]}`:                          "SHA-256, SHA-1 or MD5",
		`"allow_list":{"paths":["/*"]}`:                            "too broad",
		`"allow_list":{"paths":["/opt/*"]}`:                        "too broad",
		`"allow_list":{"paths":["C:\\Users\\*\\AppData"]}`:         "too broad",
		`"allow_list":{"paths":["*.exe"]}`:                         "must be absolute",
		`"allow_list":{"paths":["\\\\srv\\share\\tools\\x"]}`:      "UNC",
		`"allow_list":{"ignore_rules":["bad rule"]}`:               "not a rule name",
		`"quick_schedule":{"interval":"10m"}`:                      "at least",
		`"quick_schedule":{"interval":"1h","paths":["//srv/x/y"]}`: "UNC",
		`"cache":{"max_age":"1m"}`:                                 "max_age",
		`"cache":{"max_entries":2000000}`:                          "max_entries",
		`"archives":{"bogus":1}`:                                   "unknown field",
	}
	for b, want := range bad {
		_, err := ParsePolicy([]byte(`{` + key + `,` + b + `}`))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", b, err, want)
		}
	}
}

// Detections stay detection-only but carry the gated quarantine request
// the console can raise for approval; for an archive member it names the
// archive on disk.
func TestDetectionRecommendsGatedQuarantine(t *testing.T) {
	f := newFixture(t)
	f.apply(nil)
	dir := t.TempDir()
	zp := filepath.Join(dir, "bundle.zip")
	writeFile(t, zp, mkZip(t, member{name: "inner/x.bin", data: f.bad}))
	f.m.Execute(f.ctx, scanCmd(dir))
	dets := eventsOf(f.rt, events.Detection)
	if len(dets) != 1 {
		t.Fatalf("detections = %d", len(dets))
	}
	ra, _ := dets[0].Raw["recommended_action"].(map[string]interface{})
	params, _ := ra["params"].(map[string]interface{})
	if ra["type"] != "QUARANTINE_FILE" || params["path"] != zp || dets[0].ResponseStatus != events.RespDetected {
		t.Fatalf("raw = %v", dets[0].Raw)
	}
	if _, err := os.Stat(zp); err != nil {
		t.Fatal("prevent moved or deleted the file")
	}
}
