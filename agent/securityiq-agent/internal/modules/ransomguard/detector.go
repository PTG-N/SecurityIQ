package ransomguard

import (
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Kinds of suspicious change (BITLOCKER-RANSOMWARE.md 3.1).
const (
	kRename       = "rename"          // extension changed to an unknown one
	kEncrypted    = "encrypted_write" // content no longer matches its type
	kCreateDelete = "create_delete"   // encrypted-looking copy + original deleted
)

type hit struct {
	at   time.Time
	key  string // file identity (original path)
	path string // current path
	kind string
	ext  string
}

// treeState is one process tree's sliding window.
type treeState struct {
	root     proc
	hits     []hit
	distinct map[string]int
	samples  []time.Time // sample times in the window
	// created: encrypted-looking new files, dir|stem -> time.
	created map[string]time.Time
	// fired: alerted (and maybe stopped) at; quiet for the cooldown.
	fired time.Time
}

const (
	maxTrees      = 1024
	maxHitsFactor = 4
	cooldown      = 5 * time.Minute
)

type detector struct {
	trees map[int64]*treeState
}

func newDetector() *detector { return &detector{trees: map[int64]*treeState{}} }

func (d *detector) tree(root proc, now time.Time) *treeState {
	t := d.trees[root.PID]
	if t != nil && !samePath(t.root.Path, root.Path) && t.root.Path != "" && root.Path != "" {
		t = nil // pid reused by another image
	}
	if t == nil {
		if len(d.trees) >= maxTrees {
			d.gc(now)
		}
		t = &treeState{root: root, distinct: map[string]int{}, created: map[string]time.Time{}}
		d.trees[root.PID] = t
	}
	return t
}

func (d *detector) gc(now time.Time) {
	type kv struct {
		k int64
		t time.Time
	}
	var all []kv
	for k, t := range d.trees {
		last := t.fired
		if n := len(t.hits); n > 0 && t.hits[n-1].at.After(last) {
			last = t.hits[n-1].at
		}
		if now.Sub(last) > cooldown {
			delete(d.trees, k)
			continue
		}
		all = append(all, kv{k, last})
	}
	if len(d.trees) < maxTrees {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, x := range all[:len(all)/8+1] {
		delete(d.trees, x.k)
	}
}

func (t *treeState) evict(now time.Time, window time.Duration) {
	cut := now.Add(-window)
	i := 0
	for i < len(t.hits) && t.hits[i].at.Before(cut) {
		h := t.hits[i]
		if t.distinct[h.key]--; t.distinct[h.key] <= 0 {
			delete(t.distinct, h.key)
		}
		i++
	}
	t.hits = t.hits[i:]
	j := 0
	for j < len(t.samples) && t.samples[j].Before(cut) {
		j++
	}
	t.samples = t.samples[j:]
	for k, at := range t.created {
		if at.Before(cut) {
			delete(t.created, k)
		}
	}
}

// canSample reserves one content sample for the tree.
func (t *treeState) canSample(now time.Time, max int) bool {
	if len(t.samples) >= max {
		return false
	}
	t.samples = append(t.samples, now)
	return true
}

func (t *treeState) add(h hit, minFiles int) {
	t.hits = append(t.hits, h)
	t.distinct[h.key]++
	for len(t.hits) > maxHitsFactor*minFiles+64 {
		old := t.hits[0]
		t.hits = t.hits[1:]
		if t.distinct[old.key]--; t.distinct[old.key] <= 0 {
			delete(t.distinct, old.key)
		}
	}
}

// summary of a tree window for the detection event.
type summary struct {
	files, renames, encrypted, pairs int
	first                            time.Time
	exts                             []string
	sample                           []string
}

func (t *treeState) summarise() summary {
	var s summary
	s.files = len(t.distinct)
	extSeen := map[string]bool{}
	seen := map[string]bool{}
	for _, h := range t.hits {
		if s.first.IsZero() || h.at.Before(s.first) {
			s.first = h.at
		}
		switch h.kind {
		case kRename:
			s.renames++
			if h.ext != "" && !extSeen[h.ext] && len(s.exts) < 5 {
				extSeen[h.ext] = true
				s.exts = append(s.exts, h.ext)
			}
		case kEncrypted:
			s.encrypted++
		case kCreateDelete:
			s.pairs++
		}
		if !seen[h.path] && len(s.sample) < 10 {
			seen[h.path] = true
			s.sample = append(s.sample, h.path)
		}
	}
	return s
}

func dirStem(p string) string {
	return strings.ToLower(filepath.Dir(p)) + "|" + strings.ToLower(stem(p))
}

func dirName(p string) string {
	return strings.ToLower(filepath.Dir(p)) + "|" + strings.ToLower(filepath.Base(p))
}
