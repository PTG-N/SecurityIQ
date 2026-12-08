package respond

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// QuarantineItem is the record kept next to every quarantined file.
type QuarantineItem struct {
	ID            string    `json:"id"`
	OriginalPath  string    `json:"original_path"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	Mode          uint32    `json:"mode"`
	QuarantinedAt time.Time `json:"quarantined_at"`
	CommandID     string    `json:"command_id"`
}

// quarantineStore keeps quarantined files under <StateDir>/quarantine as
// <id>.bin (content, owner read/write only, no execute bit and a
// non-executable extension) plus <id>.json (metadata). The file is moved,
// not copied, so the original path no longer holds it.
//
// TODO(windows): the store directory inherits the state directory's ACL
// (the installer restricts it to SYSTEM and Administrators); os.Chmod on
// Windows only toggles the read-only attribute. A restored file gets the
// default ACL of its parent directory, not its original ACL.
type quarantineStore struct {
	dir      string
	maxBytes int64
	mu       sync.Mutex
}

var quarantineIDRe = regexp.MustCompile(`^q[0-9a-f]{24}$`)

func newQuarantineStore(stateDir string, maxBytes int64) (*quarantineStore, error) {
	if stateDir == "" {
		return nil, errors.New("no state directory")
	}
	dir := filepath.Join(stateDir, "quarantine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	return &quarantineStore{dir: dir, maxBytes: maxBytes}, nil
}

func newQuarantineID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "q" + hex.EncodeToString(b[:]), nil
}

func (q *quarantineStore) binPath(id string) string  { return filepath.Join(q.dir, id+".bin") }
func (q *quarantineStore) metaPath(id string) string { return filepath.Join(q.dir, id+".json") }

// Quarantine moves path into the store. If wantSHA is set, the moved file
// must hash to it, otherwise it is put back and the call fails. The hash is
// taken after the move, so the recorded hash is of exactly what is stored.
func (q *quarantineStore) Quarantine(path, wantSHA, commandID string, protected func(string) error) (QuarantineItem, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return QuarantineItem{}, fmt.Errorf("refused: %q is not an absolute path on this system", path)
	}
	if protected != nil {
		if err := protected(path); err != nil {
			return QuarantineItem{}, err
		}
	}
	if within(q.dir, path) {
		return QuarantineItem{}, errors.New("refused: path is inside the quarantine store")
	}
	st, err := os.Lstat(path)
	if err != nil {
		return QuarantineItem{}, err
	}
	if !st.Mode().IsRegular() {
		return QuarantineItem{}, fmt.Errorf("refused: %s is not a regular file", path)
	}
	if q.maxBytes > 0 && st.Size() > q.maxBytes {
		return QuarantineItem{}, fmt.Errorf("refused: file is %d bytes, quarantine limit is %d", st.Size(), q.maxBytes)
	}
	id, err := newQuarantineID()
	if err != nil {
		return QuarantineItem{}, err
	}
	bin := q.binPath(id)
	if err := moveFile(path, bin); err != nil {
		return QuarantineItem{}, fmt.Errorf("move into quarantine: %w", err)
	}
	_ = os.Chmod(bin, 0o600)
	sum, err := sha256File(bin, 0)
	if err == nil && wantSHA != "" && sum != wantSHA {
		err = fmt.Errorf("refused: file hash %s does not match expected %s", sum, wantSHA)
	}
	if err != nil {
		if rbErr := moveFileExclusive(bin, path); rbErr != nil {
			return QuarantineItem{}, fmt.Errorf("%v; and putting the file back failed: %v (it is held as %s)", err, rbErr, bin)
		}
		_ = os.Chmod(path, st.Mode().Perm())
		return QuarantineItem{}, err
	}
	item := QuarantineItem{
		ID: id, OriginalPath: path, SHA256: sum, Size: st.Size(),
		Mode: uint32(st.Mode().Perm()), QuarantinedAt: time.Now().UTC(), CommandID: commandID,
	}
	if err := writeJSONAtomic(q.metaPath(id), item); err != nil {
		// Without metadata the file could never be restored: put it back.
		if rbErr := moveFileExclusive(bin, path); rbErr != nil {
			return QuarantineItem{}, fmt.Errorf("write metadata: %v; and putting the file back failed: %v", err, rbErr)
		}
		return QuarantineItem{}, fmt.Errorf("write metadata: %w", err)
	}
	return item, nil
}

// Restore puts a quarantined file back at its original path. It refuses to
// overwrite anything there and refuses a stored file whose hash no longer
// matches the record.
func (q *quarantineStore) Restore(id string) (QuarantineItem, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !quarantineIDRe.MatchString(id) {
		return QuarantineItem{}, fmt.Errorf("unknown quarantine id %q", id)
	}
	item, err := q.get(id)
	if err != nil {
		return QuarantineItem{}, err
	}
	bin := q.binPath(id)
	sum, err := sha256File(bin, 0)
	if err != nil {
		return QuarantineItem{}, fmt.Errorf("read quarantined file: %w", err)
	}
	if sum != item.SHA256 {
		return QuarantineItem{}, fmt.Errorf("refused: quarantined file was modified (hash %s, recorded %s)", sum, item.SHA256)
	}
	if _, err := os.Lstat(item.OriginalPath); err == nil {
		return QuarantineItem{}, fmt.Errorf("refused: %s already exists; not overwriting", item.OriginalPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return QuarantineItem{}, err
	}
	if err := os.MkdirAll(filepath.Dir(item.OriginalPath), 0o755); err != nil {
		return QuarantineItem{}, err
	}
	if err := moveFileExclusive(bin, item.OriginalPath); err != nil {
		return QuarantineItem{}, fmt.Errorf("restore: %w", err)
	}
	_ = os.Chmod(item.OriginalPath, os.FileMode(item.Mode)&os.ModePerm)
	_ = os.Remove(q.metaPath(id))
	return item, nil
}

func (q *quarantineStore) get(id string) (QuarantineItem, error) {
	b, err := os.ReadFile(q.metaPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return QuarantineItem{}, fmt.Errorf("unknown quarantine id %q", id)
		}
		return QuarantineItem{}, err
	}
	var item QuarantineItem
	if err := json.Unmarshal(b, &item); err != nil || item.ID != id {
		return QuarantineItem{}, fmt.Errorf("quarantine record %s is corrupt", id)
	}
	return item, nil
}

// List returns every quarantined item, oldest first.
func (q *quarantineStore) List() ([]QuarantineItem, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	ents, err := os.ReadDir(q.dir)
	if err != nil {
		return nil, err
	}
	var out []QuarantineItem
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !quarantineIDRe.MatchString(id) {
			continue
		}
		if it, err := q.get(id); err == nil {
			out = append(out, it)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].QuarantinedAt.Before(out[j].QuarantinedAt) })
	return out, nil
}

// within reports whether p is dir or below it.
func within(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// moveFile moves src to dst (dst must not exist), copying across volumes.
func moveFile(src, dst string) error {
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%s exists", dst)
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	return copyThenRemove(src, dst)
}

// moveFileExclusive moves src to dst and never replaces an existing dst,
// even if one appears concurrently: a hard link fails on an existing name,
// and the copy fallback opens dst with O_EXCL.
func moveFileExclusive(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return os.Remove(src)
	} else if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists", dst)
	}
	return copyThenRemove(src, dst)
}

func copyThenRemove(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		in.Close()
		return err
	}
	_, cpErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	in.Close()
	if err := errors.Join(cpErr, syncErr, closeErr); err != nil {
		_ = os.Remove(dst)
		return err
	}
	if err := os.Remove(src); err != nil {
		_ = os.Remove(dst) // the original is still in place: undo the copy
		return fmt.Errorf("remove original: %w", err)
	}
	return nil
}

// writeJSONAtomic writes v to path with mode 0600 via a temporary file.
func writeJSONAtomic(path string, v interface{}) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(b)
	sErr := f.Sync()
	cErr := f.Close()
	if err := errors.Join(wErr, sErr, cErr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
