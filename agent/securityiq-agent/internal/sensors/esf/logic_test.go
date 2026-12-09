package esf

import (
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func procargs(argc int32, exe string, pad int, args []string, env []string) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(argc))
	b = append(b, exe...)
	b = append(b, make([]byte, 1+pad)...)
	for _, a := range args {
		b = append(append(b, a...), 0)
	}
	for _, e := range env {
		b = append(append(b, e...), 0)
	}
	return b
}

func TestParseProcArgs2(t *testing.T) {
	b := procargs(3, "/usr/bin/curl", 6, []string{"curl", "-s", "https://example.test"}, []string{"AWS_SECRET_ACCESS_KEY=hunter2"})
	exe, argv, err := ParseProcArgs2(b)
	if err != nil {
		t.Fatal(err)
	}
	if exe != "/usr/bin/curl" || !reflect.DeepEqual(argv, []string{"curl", "-s", "https://example.test"}) {
		t.Fatalf("exe %q argv %q", exe, argv)
	}
	for _, a := range argv {
		if strings.Contains(a, "SECRET") {
			t.Fatal("environment leaked into argv")
		}
	}
}

func TestParseProcArgs2Malformed(t *testing.T) {
	for name, b := range map[string][]byte{
		"short":        {1, 0},
		"unterminated": append([]byte{1, 0, 0, 0}, "/bin/ls"...),
		"negative":     {0xff, 0xff, 0xff, 0xff, '/', 0},
	} {
		if _, _, err := ParseProcArgs2(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// argc larger than the strings present: keep what is there.
	exe, argv, err := ParseProcArgs2(procargs(5, "/bin/sleep", 0, []string{"sleep", "10"}, nil))
	if err != nil || exe != "/bin/sleep" || len(argv) != 2 {
		t.Fatalf("truncated: %q %q %v", exe, argv, err)
	}
}

func TestNameMatches(t *testing.T) {
	p := ProcInfo{Exe: "/Applications/Some Long Application Name.app/Contents/MacOS/Some Long Application Name", Comm: "Some Long Applic"}
	for _, n := range []string{"Some Long Application Name", "some long application name"} {
		if !p.NameMatches(n) {
			t.Errorf("%q should match", n)
		}
	}
	q := ProcInfo{Comm: "Some Long Applic"} // exe unreadable
	if !q.NameMatches("Some Long Application Name") {
		t.Error("truncated comm should match long name")
	}
	if q.NameMatches("Some") || q.NameMatches("") || p.NameMatches("launchd") {
		t.Error("false match")
	}
}

type fakeTable struct {
	procs []Kinfo
	args  map[int64][]string
}

func (f *fakeTable) list() ([]Kinfo, error) { return append([]Kinfo(nil), f.procs...), nil }
func (f *fakeTable) argsOf(pid int64) (string, []string, error) {
	a, ok := f.args[pid]
	if !ok {
		return "", nil, errors.New("EINVAL")
	}
	return a[0], a[1:], nil
}

func TestPollerDiff(t *testing.T) {
	t0 := time.Unix(1765000000, 0).UTC()
	ft := &fakeTable{
		procs: []Kinfo{
			{PID: 0, Flag: pSystem, Comm: "kernel_task"},
			{PID: 1, Comm: "launchd", Start: t0},
			{PID: 100, PPID: 1, Comm: "zsh", Start: t0},
		},
		args: map[int64][]string{1: {"/sbin/launchd", "launchd"}, 100: {"/bin/zsh", "-zsh"}},
	}
	p := &Poller{List: ft.list, Args: ft.argsOf}
	st, ex, err := p.Poll()
	if err != nil || len(st) != 0 || len(ex) != 0 {
		t.Fatalf("baseline reported %v %v %v", st, ex, err)
	}
	if _, ok := p.Lookup(0); ok {
		t.Fatal("kernel task tracked")
	}
	// zsh starts curl; pid 100 stays; a zombie appears and is ignored.
	ft.procs = append(ft.procs, Kinfo{PID: 200, PPID: 100, Comm: "curl", Start: t0.Add(time.Second)},
		Kinfo{PID: 201, PPID: 100, Comm: "dead", Stat: sZomb})
	ft.args[200] = []string{"/usr/bin/curl", "curl", "-s", "x"}
	st, ex, _ = p.Poll()
	if len(st) != 1 || st[0].PID != 200 || st[0].Name != "curl" || st[0].CmdLine() != "curl -s x" || len(ex) != 0 {
		t.Fatalf("start: %+v exit: %+v", st, ex)
	}
	// curl exits; pid 100 is reused by a new process (different start time).
	ft.procs = []Kinfo{{PID: 1, Comm: "launchd", Start: t0}, {PID: 100, PPID: 1, Comm: "python3", Start: t0.Add(time.Hour)}}
	ft.args[100] = []string{"/usr/bin/python3", "python3"}
	st, ex, _ = p.Poll()
	if len(st) != 1 || st[0].PID != 100 || st[0].Name != "python3" {
		t.Fatalf("reuse start: %+v", st)
	}
	if len(ex) != 2 || ex[0].Name != "zsh" || ex[1].Name != "curl" {
		t.Fatalf("exits: %+v", ex)
	}
	// Unreadable args (another user's process, agent not root): comm name.
	ft.procs = append(ft.procs, Kinfo{PID: 300, Comm: "secretd", Start: t0})
	st, _, _ = p.Poll()
	if len(st) != 1 || st[0].Name != "secretd" || st[0].Exe != "" {
		t.Fatalf("no-args start: %+v", st)
	}
}

func TestPollInterval(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		0: 2 * time.Second, time.Millisecond: 500 * time.Millisecond,
		3 * time.Second: 3 * time.Second, time.Hour: time.Minute,
	} {
		if got := PollInterval(in); got != want {
			t.Errorf("PollInterval(%v) = %v", in, got)
		}
	}
}

func TestDiffDir(t *testing.T) {
	m := time.Unix(1765000000, 0)
	old := map[string]Entry{
		"a.txt":   {Ino: 1, Size: 10, Mtime: m},
		"b.txt":   {Ino: 2, Size: 10, Mtime: m},
		"c.txt":   {Ino: 3, Size: 10, Mtime: m},
		"d.txt":   {Ino: 4, Size: 10, Mtime: m},
		"sub":     {Ino: 5, Dir: true, Mtime: m},
		"swap.db": {Ino: 6, Size: 1, Mtime: m},
	}
	cur := map[string]Entry{
		"a.txt":   {Ino: 1, Size: 10, Mtime: m},                  // unchanged
		"b.txt":   {Ino: 2, Size: 12, Mtime: m.Add(time.Second)}, // modified
		"e.txt":   {Ino: 3, Size: 10, Mtime: m},                  // c renamed to e
		"new.txt": {Ino: 9, Size: 1, Mtime: m},                   // created
		"sub":     {Ino: 5, Dir: true, Mtime: m.Add(time.Hour)},  // dir mtime: ignored
		"swap.db": {Ino: 7, Size: 1, Mtime: m},                   // replaced
		// d.txt deleted
	}
	got := DiffDir("/w", old, cur)
	var s []string
	for _, c := range got {
		x := string(c.Kind) + " " + c.Path
		if c.OldPath != "" {
			x += " <- " + c.OldPath
		}
		s = append(s, x)
	}
	want := []string{
		"modified /w/b.txt",
		"renamed /w/e.txt <- /w/c.txt",
		"created /w/new.txt",
		"deleted /w/swap.db",
		"created /w/swap.db",
		"deleted /w/d.txt",
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(s, "\n"), strings.Join(want, "\n"))
	}
}
