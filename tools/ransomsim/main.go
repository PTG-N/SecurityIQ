//go:build ransomsim

// Command ransomsim is the SAFE ransomware simulator for the ransomware
// guard tests (decision 17, SME EPP-04; docs/agent/BITLOCKER-RANSOMWARE.md
// 3.7). It is never shipped: it builds only with -tags ransomsim, the
// release scripts build ./cmd/... only, and it refuses to run unless
// SIQ_RANSOMSIM_DISPOSABLE=yes is set (CI runners and disposable VMs).
//
// What it does, and nothing else:
//   - creates a NEW folder with os.MkdirTemp under -dir and writes its own
//     corpus of test files there;
//   - "encrypts" each of those files in place with AES-256-CTR under a
//     FIXED, published key (so it is reversible: -decrypt <folder>), the
//     IV in the file's first 16 bytes, then renames it to <name>.siqsim,
//     at -rate files per second;
//   - optionally runs the shadow-copy deletion pattern harmlessly: on
//     Windows `vssadmin.exe delete shadows /shadow={00000000-0000-0000-
//     0000-000000000000} /quiet` (a shadow id that cannot exist: nothing is
//     deleted), elsewhere a copy of itself named `vssadmin` in its own
//     folder, which prints one line, waits 3 s and exits;
//   - deletes nothing outside its folder (it removes the folder at the
//     end unless -keep).
//
// It prints "folder <path>" first, so a watcher outside its process tree
// can count the files it changed even after it is stopped.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Key is published on purpose: this is a reversible test transform, not
// encryption anyone relies on.
var key = sha256.Sum256([]byte("securityiq-ransomsim: test transform, not a secret"))

const (
	suffix = ".siqsim"
	prefix = "siq-ransomsim-"
	nullID = "{00000000-0000-0000-0000-000000000000}"
)

func main() {
	if runtime.GOOS != "windows" && strings.HasPrefix(filepath.Base(os.Args[0]), "vssadmin") {
		// The stub: a copy of this binary named vssadmin in the simulator's
		// own folder. It deletes nothing.
		fmt.Println("ransomsim stub: no shadow copies here; nothing deleted")
		time.Sleep(3 * time.Second)
		return
	}
	dir := flag.String("dir", os.TempDir(), "parent folder for the new test folder")
	files := flag.Int("files", 400, "number of test files to create and transform (1-5000)")
	rate := flag.Int("rate", 200, "files per second (0 = as fast as possible)")
	shadow := flag.String("shadow", "off", "shadow-copy pattern: off, first, last")
	keep := flag.Bool("keep", false, "keep the folder at the end")
	decrypt := flag.String("decrypt", "", "restore every .siqsim file in this simulator folder and exit")
	flag.Parse()
	if os.Getenv("SIQ_RANSOMSIM_DISPOSABLE") != "yes" {
		fmt.Fprintln(os.Stderr, "ransomsim: refusing to run: set SIQ_RANSOMSIM_DISPOSABLE=yes on a disposable machine")
		os.Exit(2)
	}
	if *decrypt != "" {
		if err := restore(*decrypt); err != nil {
			fmt.Fprintln(os.Stderr, "ransomsim:", err)
			os.Exit(1)
		}
		return
	}
	if *files < 1 || *files > 5000 || *rate < 0 {
		fmt.Fprintln(os.Stderr, "ransomsim: -files must be 1-5000 and -rate >= 0")
		os.Exit(2)
	}
	folder, err := os.MkdirTemp(*dir, prefix)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ransomsim:", err)
		os.Exit(1)
	}
	fmt.Printf("folder %s\n", folder)
	names, err := corpus(folder, *files)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ransomsim:", err)
		os.Exit(1)
	}
	fmt.Printf("corpus %d\n", len(names))
	time.Sleep(1500 * time.Millisecond) // let the corpus writes drain from telemetry first
	if *shadow == "first" {
		shadowPattern(folder)
	}
	start := time.Now()
	var gap time.Duration
	if *rate > 0 {
		gap = time.Second / time.Duration(*rate)
	}
	fmt.Printf("start %s\n", start.UTC().Format(time.RFC3339Nano))
	for i, n := range names {
		if err := transform(filepath.Join(folder, n)); err != nil {
			fmt.Fprintln(os.Stderr, "ransomsim:", err)
			os.Exit(1)
		}
		if gap > 0 {
			if d := time.Until(start.Add(time.Duration(i+1) * gap)); d > 0 {
				time.Sleep(d)
			}
		}
	}
	fmt.Printf("done %d files in %s\n", len(names), time.Since(start))
	if *shadow == "last" {
		shadowPattern(folder)
	}
	if !*keep {
		_ = os.RemoveAll(folder)
	}
}

func corpus(folder string, n int) ([]string, error) {
	exts := []string{"txt", "csv", "md", "docx"}
	var names []string
	for i := 0; i < n; i++ {
		e := exts[i%len(exts)]
		name := fmt.Sprintf("doc%04d.%s", i, e)
		var body []byte
		text := strings.Repeat(fmt.Sprintf("SecurityIQ ransomware simulator test file %d. Quarterly figures, harmless content.\n", i), 90)
		if e == "docx" {
			body = append([]byte{'P', 'K', 3, 4}, text...)
		} else {
			body = []byte(text)
		}
		if err := os.WriteFile(filepath.Join(folder, name), body, 0o600); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}

func stream(iv []byte) cipher.Stream {
	blk, _ := aes.NewCipher(key[:])
	return cipher.NewCTR(blk, iv)
}

// transform encrypts one corpus file in place, then renames it.
func transform(p string) error {
	plain, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return err
	}
	out := make([]byte, len(iv)+len(plain))
	copy(out, iv)
	stream(iv).XORKeyStream(out[len(iv):], plain)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(p, p+suffix)
}

// restore reverses transform for every .siqsim file of a simulator folder.
func restore(folder string) error {
	if !strings.HasPrefix(filepath.Base(filepath.Clean(folder)), prefix) {
		return fmt.Errorf("%s is not a simulator folder (%s*)", folder, prefix)
	}
	ents, err := os.ReadDir(folder)
	if err != nil {
		return err
	}
	n := 0
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), suffix) {
			continue
		}
		p := filepath.Join(folder, e.Name())
		b, err := os.ReadFile(p)
		if err != nil || len(b) < aes.BlockSize {
			return fmt.Errorf("%s: %v", p, err)
		}
		plain := make([]byte, len(b)-aes.BlockSize)
		stream(b[:aes.BlockSize]).XORKeyStream(plain, b[aes.BlockSize:])
		orig := strings.TrimSuffix(p, suffix)
		if err := os.WriteFile(orig, plain, 0o600); err != nil {
			return err
		}
		if err := os.Remove(p); err != nil {
			return err
		}
		n++
	}
	fmt.Printf("restored %d files\n", n)
	return nil
}

// shadowPattern starts the shadow-copy deletion pattern in a form that
// deletes nothing.
func shadowPattern(folder string) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		sys := os.Getenv("SystemRoot")
		if sys == "" {
			sys = `C:\Windows`
		}
		// A shadow id that cannot exist: vssadmin answers "no items found".
		cmd = exec.Command(filepath.Join(sys, "System32", "vssadmin.exe"), "delete", "shadows", "/shadow="+nullID, "/quiet")
	} else {
		stub := filepath.Join(folder, "vssadmin")
		self, err := os.Executable()
		var b []byte
		if err == nil {
			b, err = os.ReadFile(self)
		}
		if err == nil {
			err = os.WriteFile(stub, b, 0o700)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "ransomsim: stub:", err)
			return
		}
		cmd = exec.Command(stub, "delete", "shadows", "/shadow="+nullID, "/quiet")
	}
	out, err := cmd.CombinedOutput()
	fmt.Printf("shadow pattern: %v %s\n", err, strings.TrimSpace(string(out)))
}
