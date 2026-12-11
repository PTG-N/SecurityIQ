package respond

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/sensors/etw"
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
	// Origin of the file, recorded at quarantine and enforced at restore
	// (security review SR-03). Absent in records of older agents.
	OwnerUID *int   `json:"owner_uid,omitempty"` // Unix
	OwnerGID *int   `json:"owner_gid,omitempty"` // Unix
	SDDL     string `json:"sddl,omitempty"`      // Windows owner + DACL
	ParentID string `json:"parent_id,omitempty"` // identity of the original folder

	// Warning is set by Restore when the file was restored but something
	// after it was not done (the stored copy could not be removed). Never
	// stored.
	Warning string `json:"-"`
}

// storedCopyLeftError is returned by putBackFile when the file WAS
// restored and only the removal of the stored copy failed. Restore turns
// it into a warning on a successful result: reporting "failed" for a file
// that is back in place would be false, and a retry would be refused
// because the destination now exists.
type storedCopyLeftError struct{ Err error }

func (e *storedCopyLeftError) Error() string {
	return "restored, but removing the stored copy failed: " + e.Err.Error()
}

func (e *storedCopyLeftError) Unwrap() error { return e.Err }

// fileOrigin is what the platform file operations record about a file
// they took out of its folder, and need to put it back the same way.
type fileOrigin struct {
	Size     int64
	Mode     uint32
	UID, GID *int
	SDDL     string
	ParentID string
}

func (it QuarantineItem) origin() fileOrigin {
	return fileOrigin{Size: it.Size, Mode: it.Mode, UID: it.OwnerUID, GID: it.OwnerGID, SDDL: it.SDDL, ParentID: it.ParentID}
}

// Platform file operations (security review SR-03). Neither may follow a
// symbolic link, junction or other reparse point in ANY component of the
// user-side path; both act on the file only through a folder handle (Unix:
// openat with O_NOFOLLOW per component; Windows: handles opened with
// FILE_FLAG_OPEN_REPARSE_POINT whose final path is verified).
//
//   - takeOutFile moves the regular file at path to dst (inside the store,
//     trusted) and returns its origin. It refuses non-regular files and
//     files over maxBytes (0: no limit), and calls protected on the path
//     the file really has (after links are excluded) when not nil.
//   - putBackFile creates path exclusively (never replacing anything,
//     never creating missing folders), refuses if the folder's identity
//     differs from o.ParentID, writes src's content, restores the
//     recorded owner and permissions (Unix mode without set-id bits;
//     Windows owner and DACL), then removes src.
var (
	takeOutFile func(path, dst string, maxBytes int64, protected func(string) error) (fileOrigin, error)
	putBackFile func(src, path string, o fileOrigin) error
)

// checkLocalPath applies SR-04: only plain local absolute paths, and on
// Windows only local fixed or removable drives. TEMPORARY local rules
// until the core lane's shared validator (pathsafe.LocalAbs) lands.
func checkLocalPath(p string) error {
	if err := etw.CheckLocalAbs(p); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	if err := etw.CheckLocalVolume(p); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	return nil
}

// quarantineStore keeps quarantined files under <StateDir>/quarantine as
// <id>.bin (content, owner read/write only, no execute bit and a
// non-executable extension) plus <id>.json (metadata). The file is moved,
// not copied, so the original path no longer holds it.
//
// On Windows mode bits mean nothing: acl_windows.go sets a protected DACL
// (SYSTEM + Administrators, plus the agent's own account if not SYSTEM) on
// the directory and on every stored file, through platformProtectStore. If
// that fails the store refuses to quarantine (fail closed: malware must not
// sit in a folder ordinary users can read). A restored file's DACL is reset
// to inherit from its destination folder; its original ACL is not kept.
type quarantineStore struct {
	dir        string
	maxBytes   int64
	protectErr error
	// protected, when set, is re-checked at restore (SR-03).
	protected func(string) error
	mu        sync.Mutex
}

// platformProtectStore, if set by an OS file, restricts access to a store
// path (directory or file) beyond what Unix mode bits express.
var platformProtectStore func(path string) error

// platformResetACL, if set, makes a restored file inherit its folder's ACL.
var platformResetACL func(path string) error

var (
	quarantineIDRe = regexp.MustCompile(`^q[0-9a-f]{24}$`)
	sha256Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func newQuarantineStore(stateDir string, maxBytes int64) (*quarantineStore, error) {
	if stateDir == "" {
		return nil, errors.New("no state directory")
	}
	dir := filepath.Join(stateDir, "quarantine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	q := &quarantineStore{dir: dir, maxBytes: maxBytes}
	if platformProtectStore != nil {
		if err := platformProtectStore(dir); err != nil {
			q.protectErr = fmt.Errorf("cannot restrict access to the quarantine store: %w", err)
		}
	}
	return q, nil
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

// hashMismatchError: the moved file did not hash to the expected value; it
// was put back.
type hashMismatchError struct{ got, want string }

func (e *hashMismatchError) Error() string {
	return fmt.Sprintf("refused: file hash %s does not match expected %s", e.got, e.want)
}

// autoCommandID, passed as commandID, records an automatic quarantine as
// "auto-<quarantine id>" (events.AutoCommandPrefix; decision 10).
const autoCommandID = events.AutoCommandPrefix

// Quarantine moves path into the store. If wantSHA is set, the moved file
// must hash to it, otherwise it is put back and the call fails. The hash is
// taken after the move, so the recorded hash is of exactly what is stored.
func (q *quarantineStore) Quarantine(path, wantSHA, commandID string, protected func(string) error) (QuarantineItem, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.protectErr != nil {
		return QuarantineItem{}, fmt.Errorf("refused: %w", q.protectErr)
	}
	if takeOutFile == nil || putBackFile == nil {
		return QuarantineItem{}, errors.New("quarantine is not supported on this platform")
	}
	if err := checkLocalPath(path); err != nil {
		return QuarantineItem{}, err
	}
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
	id, err := newQuarantineID()
	if err != nil {
		return QuarantineItem{}, err
	}
	bin := q.binPath(id)
	o, err := takeOutFile(path, bin, q.maxBytes, protected)
	if err != nil {
		return QuarantineItem{}, err
	}
	_ = os.Chmod(bin, 0o600)
	var sum string
	if platformProtectStore != nil {
		// A same-volume move keeps the file's own ACL: replace it.
		if perr := platformProtectStore(bin); perr != nil {
			err = fmt.Errorf("restrict access to the quarantined file: %w", perr)
		}
	}
	if err == nil {
		sum, err = sha256File(bin, 0)
	}
	if err == nil && wantSHA != "" && sum != wantSHA {
		err = &hashMismatchError{got: sum, want: wantSHA}
	}
	if err != nil {
		if rbErr := putBackFile(bin, path, o); rbErr != nil {
			return QuarantineItem{}, fmt.Errorf("%v; and putting the file back failed: %v (it is held as %s)", err, rbErr, bin)
		}
		return QuarantineItem{}, err
	}
	if commandID == autoCommandID {
		commandID = autoCommandID + id
	}
	item := QuarantineItem{
		ID: id, OriginalPath: path, SHA256: sum, Size: o.Size,
		Mode: o.Mode, QuarantinedAt: time.Now().UTC(), CommandID: commandID,
		OwnerUID: o.UID, OwnerGID: o.GID, SDDL: o.SDDL, ParentID: o.ParentID,
	}
	if err := writeJSONAtomic(q.metaPath(id), item); err != nil {
		// Without metadata the file could never be restored: put it back.
		if rbErr := putBackFile(bin, path, o); rbErr != nil {
			return QuarantineItem{}, fmt.Errorf("write metadata: %v; and putting the file back failed: %v", err, rbErr)
		}
		return QuarantineItem{}, fmt.Errorf("write metadata: %w", err)
	}
	return item, nil
}

// Restore puts a quarantined file back at its original path. It refuses to
// overwrite anything there, refuses a stored file whose hash no longer
// matches the record, never follows a link in the original path, never
// creates missing folders, refuses if the original folder was replaced,
// and re-applies the path checks of QUARANTINE_FILE (SR-03, SR-04).
func (q *quarantineStore) Restore(id string) (QuarantineItem, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !quarantineIDRe.MatchString(id) {
		return QuarantineItem{}, fmt.Errorf("unknown quarantine id %q", id)
	}
	if putBackFile == nil {
		return QuarantineItem{}, errors.New("restore is not supported on this platform")
	}
	item, err := q.get(id)
	if err != nil {
		return QuarantineItem{}, err
	}
	if err := checkLocalPath(item.OriginalPath); err != nil {
		return QuarantineItem{}, err
	}
	if filepath.Clean(item.OriginalPath) != item.OriginalPath || !filepath.IsAbs(item.OriginalPath) {
		return QuarantineItem{}, fmt.Errorf("refused: recorded path %q is not clean and absolute", item.OriginalPath)
	}
	if q.protected != nil {
		if err := q.protected(item.OriginalPath); err != nil {
			return QuarantineItem{}, err
		}
	}
	if within(q.dir, item.OriginalPath) {
		return QuarantineItem{}, errors.New("refused: path is inside the quarantine store")
	}
	bin := q.binPath(id)
	sum, err := sha256File(bin, 0)
	if err != nil {
		return QuarantineItem{}, fmt.Errorf("read quarantined file: %w", err)
	}
	if sum != item.SHA256 {
		return QuarantineItem{}, fmt.Errorf("refused: quarantined file was modified (hash %s, recorded %s)", sum, item.SHA256)
	}
	if err := putBackFile(bin, item.OriginalPath, item.origin()); err != nil {
		var left *storedCopyLeftError
		if !errors.As(err, &left) {
			return QuarantineItem{}, fmt.Errorf("restore: %w", err)
		}
		// Restored. One more try now that every handle of ours is
		// closed (a scanner may have let go meanwhile).
		if rmErr := os.Remove(bin); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			item.Warning = left.Error() + " (the copy stays in the protected quarantine store as " + bin + ")"
		}
	}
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

// within reports whether p is dir or below it, comparing whole
// components, case-insensitively on Windows.
func within(dir, p string) bool {
	return etw.PathWithin(dir, p, runtime.GOOS == "windows")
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
