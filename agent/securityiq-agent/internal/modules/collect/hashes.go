package collect

import (
	"context"
)

// addHashes adds sha256 and size to process rows, hashing each distinct
// executable once. hashPath returns the file to read for a row (on Linux
// /proc/<pid>/exe, which still works for deleted binaries); rows with no
// path are left without a hash. Work stops at the budget or the context.
func addHashes(ctx context.Context, e *env, rows []Row, hashPath func(Row) string) ([]Row, error) {
	type result struct {
		sum  string
		size int64
		err  string
	}
	done := map[string]result{}
	for _, r := range rows {
		path, _ := r["path"].(string)
		src := hashPath(r)
		if path == "" || src == "" {
			continue
		}
		res, ok := done[path]
		if !ok {
			if ctx.Err() != nil {
				return rows, ctx.Err()
			}
			if !e.allow() {
				return rows, errBudget
			}
			sum, size, err := hashFile(src)
			res = result{sum: sum, size: size}
			if err != nil {
				res.err = err.Error()
				// Fall back to the path itself (e.g. /proc/<pid>/exe of a
				// process that has just exited).
				if src != path {
					if sum2, size2, err2 := hashFile(path); err2 == nil {
						res = result{sum: sum2, size: size2}
					}
				}
			}
			done[path] = res
		}
		if res.sum != "" {
			r["sha256"] = res.sum
			r["size"] = res.size
		} else if res.err != "" {
			r["hash_error"] = res.err
		}
	}
	return rows, nil
}
