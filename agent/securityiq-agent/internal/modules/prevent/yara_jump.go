package prevent

import "sort"

// Amortised verification of strings with jumps (security review SR-11).
//
// The old verifier tried every gap of every jump for every atom hit, so a
// file padded with repeated atom bytes spent the per-buffer budget before
// the real match and was reported clean. Now each (string variant,
// fragment) pair keeps an index of the positions where that fragment
// matches, built lazily and only ever extended forward: a position is
// tested at most once per buffer, and a jump window is answered by binary
// search over the index. Atom hits arrive in increasing order, so windows
// slide forward and the index stays small (positions far behind the
// current window are dropped). Strings of three or more fragments also
// memoise per-position chain results.
//
// Work is still charged against the per-buffer budget; if it runs out the
// caller reports the scan as incomplete rather than clean.

// indexSlack is how far behind the newest window the index keeps hits. A
// window that starts further back is tested directly (it is at most one
// jump wide).
const indexSlack = 2*maxJump + maxStringBytes

// maxMemo caps the memo entries kept per buffer; past it the memo is
// cleared (results stay correct, only slower).
const maxMemo = 1 << 16

type fragIdx struct {
	base, scanned int   // positions in [base, scanned) are indexed
	hits          []int // ascending positions in [base, scanned) where the fragment matches
}

type jumpState struct {
	buf       []byte
	steps     int
	exhausted bool
	idx       map[[2]int]*fragIdx
	memo      map[[4]int]bool // (variant, fragment, position, direction)
	tmp       []int
}

func newJumpState(buf []byte) *jumpState {
	return &jumpState{buf: buf, steps: verifyBase + verifyPerByte*len(buf), idx: map[[2]int]*fragIdx{}}
}

func (js *jumpState) charge(n int) bool {
	js.steps -= n
	if js.steps < 0 {
		js.exhausted = true
	}
	return !js.exhausted
}

// hitsIn returns the positions q in [lo, hi] where fragment k of v
// matches. The slice is valid until the next call for the same (vi, k).
func (js *jumpState) hitsIn(vi int, v *variant, k, lo, hi int) []int {
	f := &v.frags[k]
	if lo < 0 {
		lo = 0
	}
	if m := len(js.buf) - len(f.b); hi > m {
		hi = m
	}
	if lo > hi || js.exhausted {
		return nil
	}
	key := [2]int{vi, k}
	fi := js.idx[key]
	if fi == nil {
		fi = &fragIdx{base: lo, scanned: lo}
		js.idx[key] = fi
	} else if lo > fi.scanned {
		fi.base, fi.scanned, fi.hits = lo, lo, fi.hits[:0] // jump ahead, reuse storage
	}
	var direct []int
	if lo < fi.base {
		// Behind the index: test the part of the window before base.
		end := hi
		if end >= fi.base {
			end = fi.base - 1
		}
		if !js.charge(end - lo + 1) {
			return nil
		}
		direct = js.tmp[:0]
		for q := lo; q <= end; q++ {
			if matchFrag(js.buf, q, f, v.nocase) {
				direct = append(direct, q)
			}
		}
		js.tmp = direct
		if hi < fi.base {
			return direct
		}
	}
	if hi >= fi.scanned {
		if !js.charge(hi - fi.scanned + 1) {
			return nil
		}
		for q := fi.scanned; q <= hi; q++ {
			if matchFrag(js.buf, q, f, v.nocase) {
				fi.hits = append(fi.hits, q)
			}
		}
		fi.scanned = hi + 1
	}
	// Forget hits far behind this window, keeping memory bounded.
	if cut := lo - indexSlack; cut > fi.base {
		if i := sort.SearchInts(fi.hits, cut); i > 0 {
			fi.hits = fi.hits[:copy(fi.hits, fi.hits[i:])] // compact in place
		}
		fi.base = cut
	}
	i := sort.SearchInts(fi.hits, lo)
	j := sort.SearchInts(fi.hits, hi+1)
	if direct != nil {
		return append(direct, fi.hits[i:j]...)
	}
	return fi.hits[i:j]
}

// verify checks the whole variant given its atom fragment matches at p.
func (js *jumpState) verify(vi int, v *variant, p int) bool {
	k := v.atomFrag
	return js.fwd(vi, v, k+1, p+len(v.frags[k].b)) && js.bwd(vi, v, k-1, p)
}

func (js *jumpState) memoize(key [4]int, f func() bool) bool {
	if r, ok := js.memo[key]; ok {
		return r
	}
	r := f()
	if js.exhausted {
		return r // a result cut short by the budget is not cached
	}
	if js.memo == nil || len(js.memo) >= maxMemo {
		js.memo = map[[4]int]bool{}
	}
	js.memo[key] = r
	return r
}

// fwd: fragments k.. follow a fragment that ended at end.
func (js *jumpState) fwd(vi int, v *variant, k, end int) bool {
	if k >= len(v.frags) {
		return true
	}
	j := v.jumps[k-1]
	hs := js.hitsIn(vi, v, k, end+j.min, end+j.max)
	if k == len(v.frags)-1 || len(hs) == 0 {
		return len(hs) > 0
	}
	hs = append([]int(nil), hs...) // nested calls may reuse the index slice
	n := len(v.frags[k].b)
	for _, q := range hs {
		if !js.charge(1) {
			return false
		}
		if js.memoize([4]int{vi, k, q, 1}, func() bool { return js.fwd(vi, v, k+1, q+n) }) {
			return true
		}
	}
	return false
}

// bwd: fragments ..k precede a fragment that starts at start.
func (js *jumpState) bwd(vi int, v *variant, k, start int) bool {
	if k < 0 {
		return true
	}
	j := v.jumps[k]
	n := len(v.frags[k].b)
	hs := js.hitsIn(vi, v, k, start-j.max-n, start-j.min-n)
	if k == 0 || len(hs) == 0 {
		return len(hs) > 0
	}
	hs = append([]int(nil), hs...)
	for _, q := range hs {
		if !js.charge(1) {
			return false
		}
		if js.memoize([4]int{vi, k, q, 0}, func() bool { return js.bwd(vi, v, k-1, q) }) {
			return true
		}
	}
	return false
}
