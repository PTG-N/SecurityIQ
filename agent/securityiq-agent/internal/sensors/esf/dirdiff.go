package esf

import (
	"path/filepath"
	"sort"
	"time"
)

// Entry is what a directory listing records about one name.
type Entry struct {
	Ino   uint64
	Size  int64
	Mtime time.Time
	Dir   bool
}

// ChangeKind is one file event classification.
type ChangeKind string

const (
	Created  ChangeKind = "created"
	Modified ChangeKind = "modified"
	Deleted  ChangeKind = "deleted"
	Renamed  ChangeKind = "renamed"
)

// Change is one file-level difference between two listings.
type Change struct {
	Kind    ChangeKind
	Path    string
	OldPath string // Renamed only
	Entry   Entry
}

// DiffDir compares two listings of directory dir (name → entry). A name
// that vanished while a new name appeared with the same inode is a rename.
// A name whose inode changed was replaced (deleted, then created); a name
// whose size or mtime changed was modified.
//
// kqueue tells us *that* a directory changed, not what changed, so this
// diff is how the watcher names the change.
func DiffDir(dir string, old, cur map[string]Entry) []Change {
	var out []Change
	gone := map[uint64]string{}
	for name, e := range old {
		if _, ok := cur[name]; !ok {
			gone[e.Ino] = name
		}
	}
	names := make([]string, 0, len(cur))
	for n := range cur {
		names = append(names, n)
	}
	sort.Strings(names)
	renamedFrom := map[string]bool{}
	for _, name := range names {
		e := cur[name]
		p := filepath.Join(dir, name)
		o, existed := old[name]
		switch {
		case !existed:
			if from, ok := gone[e.Ino]; ok && e.Ino != 0 {
				out = append(out, Change{Kind: Renamed, Path: p, OldPath: filepath.Join(dir, from), Entry: e})
				renamedFrom[from] = true
				delete(gone, e.Ino)
			} else {
				out = append(out, Change{Kind: Created, Path: p, Entry: e})
			}
		case o.Ino != e.Ino:
			out = append(out, Change{Kind: Deleted, Path: p, Entry: o}, Change{Kind: Created, Path: p, Entry: e})
		case !e.Dir && (o.Size != e.Size || !o.Mtime.Equal(e.Mtime)):
			out = append(out, Change{Kind: Modified, Path: p, Entry: e})
		}
	}
	var del []string
	for name := range old {
		if _, ok := cur[name]; !ok && !renamedFrom[name] {
			del = append(del, name)
		}
	}
	sort.Strings(del)
	for _, name := range del {
		out = append(out, Change{Kind: Deleted, Path: filepath.Join(dir, name), Entry: old[name]})
	}
	return out
}
