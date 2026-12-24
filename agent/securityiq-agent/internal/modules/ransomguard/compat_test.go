package ransomguard

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// The compatibility suite (SME EPP-04.2, BITLOCKER-RANSOMWARE.md 3.6):
// recorded-shape event streams of backup, compression, copy, build, editor
// and sync tools, replayed with real file contents, run by processes that
// are NOT on the built-in allow-list, so the classifier itself is tested.
// None may trigger, in protect mode with the tightest thresholds.

func mixedContent(i int) (string, []byte) {
	switch i % 6 {
	case 0:
		return "txt", []byte(strings.Repeat(fmt.Sprintf("line %d of a plain text document\n", i), 120))
	case 1:
		return "jpg", append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, randomBytes(4092)...)
	case 2:
		return "docx", append([]byte{'P', 'K', 3, 4}, randomBytes(4092)...)
	case 3:
		return "bin", randomBytes(4096) // unknown type: never judged by entropy
	case 4:
		return "pdf", append([]byte("%PDF-1.7\n"), randomBytes(4087)...)
	default:
		return "png", append([]byte{0x89, 'P', 'N', 'G'}, randomBytes(4092)...)
	}
}

func compatRig(t *testing.T, tool proc) *rig {
	return newRig(t, `{"enabled":true,"mode":"protect","min_files":3,"window":"120s","max_samples_per_tree":256}`, tool)
}

func (r *rig) write(t *testing.T, p proc, path string, data []byte) {
	writeFile(t, path, data)
	ep := &events.Process{PID: p.PID, Name: p.Name, Path: p.Path}
	r.feed(events.Event{Type: events.FileCreate, File: &events.File{Path: path}, Process: ep})
	r.feed(events.Event{Type: events.FileModify, File: &events.File{Path: path}, Process: ep})
	r.m.handle(t.Context(), activity{kind: actCloseWrite, pid: p.PID, path: path, sample: data, at: r.clk})
	r.clk = r.clk.Add(time.Millisecond)
}

func (r *rig) op(p proc, typ events.Type, path, old string) {
	r.feed(events.Event{Type: typ, File: &events.File{Path: path, OldPath: old}, Process: &events.Process{PID: p.PID, Name: p.Name, Path: p.Path}})
	r.clk = r.clk.Add(time.Millisecond)
}

func TestCompatibilitySuiteNoFalseTrigger(t *testing.T) {
	cases := map[string]func(t *testing.T, r *rig, p proc){
		"bulk copy of 2,000 mixed files": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 2000; i++ {
				e, data := mixedContent(i)
				r.write(t, p, filepath.Join(r.dir, "copy", fmt.Sprintf("f%04d.%s", i, e)), data)
			}
		},
		"bulk move (rename, same extension) of 2,000 files": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 2000; i++ {
				e, _ := mixedContent(i)
				r.op(p, events.FileRename, filepath.Join(r.dir, "dst", fmt.Sprintf("f%04d.%s", i, e)), filepath.Join(r.dir, "src", fmt.Sprintf("f%04d.%s", i, e)))
			}
		},
		"7-Zip archive of a 2,000-file tree": func(t *testing.T, r *rig, p proc) {
			arc := filepath.Join(r.dir, "backup.7z")
			for i := 0; i < 200; i++ {
				r.write(t, p, arc, append([]byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}, randomBytes(4090)...))
			}
		},
		"encrypted zip archive (password)": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 50; i++ {
				r.write(t, p, filepath.Join(r.dir, fmt.Sprintf("secure%02d.zip", i)), append([]byte{'P', 'K', 3, 4}, randomBytes(4092)...))
			}
		},
		"gzip -r (compressed copy, original deleted)": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 2000; i++ {
				orig := filepath.Join(r.dir, "logs", fmt.Sprintf("app%04d.log", i))
				r.write(t, p, orig+".gz", append([]byte{0x1F, 0x8B, 8, 0}, randomBytes(4092)...))
				r.op(p, events.FileDelete, orig, "")
			}
		},
		"tar czf": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 300; i++ {
				r.write(t, p, filepath.Join(r.dir, "out.tar.gz"), append([]byte{0x1F, 0x8B, 8, 0}, randomBytes(4092)...))
			}
		},
		"git clone": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 1500; i++ {
				r.write(t, p, filepath.Join(r.dir, "repo", ".git", "objects", fmt.Sprintf("%02x", i%256), fmt.Sprintf("%038x", i)), append([]byte{0x78, 0x01}, randomBytes(4094)...))
			}
			r.write(t, p, filepath.Join(r.dir, "repo", ".git", "objects", "pack", "pack-1.pack"), append([]byte("PACK"), randomBytes(4092)...))
			for i := 0; i < 800; i++ {
				r.write(t, p, filepath.Join(r.dir, "repo", fmt.Sprintf("src/file%03d.go", i)), []byte(strings.Repeat("package main\nfunc f() {}\n", 100)))
			}
		},
		"go build / msbuild (objects, temp files renamed)": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 600; i++ {
				tmp := filepath.Join(r.dir, "cache", fmt.Sprintf("%064x-d.%d.tmp", i, i))
				r.write(t, p, tmp, append([]byte("!<arch>\n"), randomBytes(4088)...))
				r.op(p, events.FileRename, strings.TrimSuffix(tmp, fmt.Sprintf(".%d.tmp", i)), tmp)
				r.write(t, p, filepath.Join(r.dir, "bin", fmt.Sprintf("m%03d.dll", i)), append([]byte("MZ"), randomBytes(4094)...))
				r.write(t, p, filepath.Join(r.dir, "obj", fmt.Sprintf("m%03d.obj", i)), randomBytes(4096))
			}
		},
		"editor saving many documents (temp then rename)": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 300; i++ {
				tmp := filepath.Join(r.dir, "docs", fmt.Sprintf("~WRD%04d.tmp", i))
				r.write(t, p, tmp, append([]byte{'P', 'K', 3, 4}, randomBytes(4092)...))
				r.op(p, events.FileRename, filepath.Join(r.dir, "docs", fmt.Sprintf("report%03d.docx", i)), tmp)
			}
		},
		"file-sync client finishing downloads": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 500; i++ {
				e, data := mixedContent(i)
				part := filepath.Join(r.dir, "sync", fmt.Sprintf("f%03d.%s.partial", i, e))
				r.write(t, p, part, data)
				r.op(p, events.FileRename, strings.TrimSuffix(part, ".partial"), part)
			}
		},
		"backup with encrypted per-file copies (originals kept)": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 500; i++ {
				r.write(t, p, filepath.Join(r.dir, "vault", fmt.Sprintf("doc%03d.docx.enc", i)), encrypted(4096))
			}
		},
		"photo organiser renaming (same extension)": func(t *testing.T, r *rig, p proc) {
			for i := 0; i < 1000; i++ {
				r.op(p, events.FileRename, filepath.Join(r.dir, fmt.Sprintf("2026-12-24_%04d.jpg", i)), filepath.Join(r.dir, fmt.Sprintf("IMG_%04d.JPG", i)))
			}
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			tool := proc{PID: 600, PPID: 100, Name: "tool", Path: "/opt/test/tool"}
			r := compatRig(t, tool)
			run(t, r, tool)
			if d := r.detections(); len(d) != 0 {
				t.Fatalf("false trigger: %s %v", d[0].Rule.ID, d[0].Raw)
			}
			if len(r.resp.roots) != 0 {
				t.Fatal("a tree was stopped")
			}
		})
	}
}

func TestBuiltinAllowListNeedsTheFolder(t *testing.T) {
	if !builtinAllowed("/usr/bin/tar", "linux") || builtinAllowed("/tmp/tar", "linux") || builtinAllowed("/home/u/rsync", "linux") {
		t.Fatal("linux allow-list")
	}
	t.Setenv("ProgramFiles", `C:\Program Files`)
	t.Setenv("SystemRoot", `C:\Windows`)
	if !builtinAllowed(`C:\Program Files\7-Zip\7z.exe`, "windows") || !builtinAllowed(`c:\windows\system32\robocopy.exe`, "windows") ||
		builtinAllowed(`C:\Users\a\Downloads\7z.exe`, "windows") || builtinAllowed(`C:\Windows\Temp\robocopy.exe`, "windows") {
		t.Fatal("windows allow-list")
	}
}
