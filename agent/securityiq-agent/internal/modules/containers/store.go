package containers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Store states reported in the summary.
const (
	StateRead         = "read"
	StateAbsent       = "absent"
	StateUnreadable   = "unreadable"
	StateNotSupported = "not_supported"
)

// Limits on what is read (CONTRACTS.md "Container image inventory").
const (
	MaxImages      = 200
	maxDpkgBytes   = 32 << 20
	maxSmallBytes  = 4 << 20
	maxLayers      = 256
	maxIndexBytes  = 16 << 20
	maxImageConfig = 4 << 20
)

// StoreReport is one image store's state.
type StoreReport struct {
	Store  string `json:"store"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Image is one discovered image and what its package database says.
type Image struct {
	ID                string
	Store             string
	RepoTags          []string
	Created           string
	OS                OSRelease
	PackageDB         string // dpkg | apk | rpm | none
	PackagesAvailable bool
	Reason            string
	Packages          []Package
	// layers, top-most first: the diff directories to search.
	layers []string
}

var (
	hex64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	cacheIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	errNoFile = errors.New("not present")
	errHidden = errors.New("removed by a whiteout")
)

// Reader reads image stores below Root ("/" on a real host; a fixture
// directory in containersfixture builds and in tests).
type Reader struct {
	Root string
}

func (r Reader) path(parts ...string) string {
	return filepath.Join(append([]string{r.Root}, parts...)...)
}

// readCapped reads a regular file (never through a symlink) up to max bytes.
func readCapped(p string, max int64) ([]byte, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(p))
	}
	if st.Size() > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(p), max)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max+1))
}

// Discover lists the images of every supported store, newest first, at
// most MaxImages. It never fails as a whole: each store reports its state.
func (r Reader) Discover() ([]*Image, []StoreReport, bool) {
	var images []*Image
	var reports []StoreReport
	truncated := false
	d, rep := r.dockerImages()
	images = append(images, d...)
	reports = append(reports, rep)
	c, rep := r.containersStorageImages()
	images = append(images, c...)
	reports = append(reports, rep)
	reports = append(reports, r.containerdReport())
	sort.SliceStable(images, func(i, j int) bool { return images[i].Created > images[j].Created })
	if len(images) > MaxImages {
		images, truncated = images[:MaxImages], true
	}
	return images, reports, truncated
}

// ── docker overlay2 ──────────────────────────────────────────────────────

func (r Reader) dockerImages() ([]*Image, StoreReport) {
	rep := StoreReport{Store: "docker"}
	base := r.path("var/lib/docker/image/overlay2")
	if _, err := os.Lstat(base); err != nil {
		rep.State, rep.Detail = StateAbsent, "no overlay2 image store"
		return nil, rep
	}
	tags := map[string][]string{}
	if raw, err := readCapped(filepath.Join(base, "repositories.json"), maxIndexBytes); err == nil {
		var doc struct {
			Repositories map[string]map[string]string `json:"Repositories"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			for _, refs := range doc.Repositories {
				for ref, id := range refs {
					id = strings.TrimPrefix(id, "sha256:")
					if hex64Re.MatchString(id) && !strings.Contains(ref, "@") && len(tags[id]) < 16 {
						tags[id] = append(tags[id], clipField(ref))
					}
				}
			}
		}
	}
	dir := filepath.Join(base, "imagedb/content/sha256")
	entries, err := os.ReadDir(dir)
	if err != nil {
		rep.State, rep.Detail = StateUnreadable, "image database: "+err.Error()
		return nil, rep
	}
	var out []*Image
	var problems []string
	for _, e := range entries {
		id := e.Name()
		if !hex64Re.MatchString(id) {
			continue
		}
		img, err := r.dockerImage(base, id)
		if err != nil {
			if len(problems) < 5 {
				problems = append(problems, id[:12]+": "+err.Error())
			}
			continue
		}
		sort.Strings(tags[id])
		img.RepoTags = tags[id]
		out = append(out, img)
	}
	rep.State = StateRead
	if len(problems) > 0 {
		rep.Detail = "skipped: " + strings.Join(problems, "; ")
	}
	return out, rep
}

func (r Reader) dockerImage(base, id string) (*Image, error) {
	raw, err := readCapped(filepath.Join(base, "imagedb/content/sha256", id), maxImageConfig)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Created string `json:"created"`
		RootFS  struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, errors.New("image config is not JSON")
	}
	if len(cfg.RootFS.DiffIDs) == 0 || len(cfg.RootFS.DiffIDs) > maxLayers {
		return nil, errors.New("image has no usable layer list")
	}
	img := &Image{ID: id, Store: "docker", Created: normTime(cfg.Created)}
	chain := ""
	for i, d := range cfg.RootFS.DiffIDs {
		if !strings.HasPrefix(d, "sha256:") || !hex64Re.MatchString(d[7:]) {
			return nil, errors.New("bad diff id")
		}
		if i == 0 {
			chain = d
		} else {
			sum := sha256.Sum256([]byte(chain + " " + d))
			chain = "sha256:" + hex.EncodeToString(sum[:])
		}
		cid, err := readCapped(filepath.Join(base, "layerdb/sha256", chain[7:], "cache-id"), 256)
		if err != nil {
			return nil, fmt.Errorf("layer %d: %v", i, err)
		}
		cacheID := strings.TrimSpace(string(cid))
		if !cacheIDRe.MatchString(cacheID) {
			return nil, fmt.Errorf("layer %d: bad cache id", i)
		}
		// Top-most first.
		img.layers = append([]string{r.path("var/lib/docker/overlay2", cacheID, "diff")}, img.layers...)
	}
	return img, nil
}

// ── containers-storage overlay ───────────────────────────────────────────

func (r Reader) containersStorageImages() ([]*Image, StoreReport) {
	rep := StoreReport{Store: "containers-storage"}
	base := r.path("var/lib/containers/storage")
	raw, err := readCapped(filepath.Join(base, "overlay-images/images.json"), maxIndexBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			rep.State, rep.Detail = StateAbsent, "no overlay image store"
		} else {
			rep.State, rep.Detail = StateUnreadable, err.Error()
		}
		return nil, rep
	}
	var imgs []struct {
		ID      string   `json:"id"`
		Names   []string `json:"names"`
		Layer   string   `json:"layer"`
		Created string   `json:"created"`
	}
	if err := json.Unmarshal(raw, &imgs); err != nil {
		rep.State, rep.Detail = StateUnreadable, "images.json is not JSON"
		return nil, rep
	}
	parents := map[string]string{}
	if lraw, err := readCapped(filepath.Join(base, "overlay-layers/layers.json"), maxIndexBytes); err == nil {
		var layers []struct {
			ID     string `json:"id"`
			Parent string `json:"parent"`
		}
		if json.Unmarshal(lraw, &layers) == nil {
			for _, l := range layers {
				parents[l.ID] = l.Parent
			}
		}
	}
	var out []*Image
	for _, im := range imgs {
		if !hex64Re.MatchString(im.ID) {
			continue
		}
		img := &Image{ID: im.ID, Store: "containers-storage", Created: normTime(im.Created)}
		for _, n := range im.Names {
			if !strings.Contains(n, "@") && len(img.RepoTags) < 16 {
				img.RepoTags = append(img.RepoTags, clipField(n))
			}
		}
		sort.Strings(img.RepoTags)
		for l, n := im.Layer, 0; l != "" && n < maxLayers; l, n = parents[l], n+1 {
			if !cacheIDRe.MatchString(l) {
				break
			}
			img.layers = append(img.layers, r.path("var/lib/containers/storage/overlay", l, "diff"))
		}
		out = append(out, img)
	}
	rep.State = StateRead
	return out, rep
}

// containerdReport: containerd keeps image metadata in a bolt database,
// which a standard-library agent does not parse.
func (r Reader) containerdReport() StoreReport {
	if _, err := os.Lstat(r.path("var/lib/containerd/io.containerd.metadata.v1.bolt")); err == nil {
		return StoreReport{Store: "containerd", State: StateNotSupported,
			Detail: "containerd image metadata is a bolt database the agent does not read; images only in containerd are not inventoried"}
	}
	return StoreReport{Store: "containerd", State: StateAbsent}
}

func normTime(s string) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return ""
}

// ── Files inside an image ────────────────────────────────────────────────

// lookup finds rel (slash-separated, relative) in the top-most layer that
// has it. A whiteout in a higher layer hides it. Every path component is
// checked with Lstat: a symlink inside an image is never followed, so an
// image cannot point the agent at a host file.
func (img *Image) lookup(rel string, max int64) ([]byte, error) {
	parts := strings.Split(rel, "/")
	for _, layer := range img.layers {
		p := layer
		hidden, missing := false, false
		for i, part := range parts {
			if wh, err := os.Lstat(filepath.Join(p, ".wh."+part)); err == nil && wh != nil {
				hidden = true
				break
			}
			p = filepath.Join(p, part)
			st, err := os.Lstat(p)
			if err != nil {
				missing = true
				break
			}
			if st.Mode()&os.ModeCharDevice != 0 {
				hidden = true // overlayfs whiteout
				break
			}
			if st.Mode()&os.ModeSymlink != 0 {
				missing = true // never followed; a lower layer may still have it
				break
			}
			if i < len(parts)-1 && !st.IsDir() {
				missing = true
				break
			}
		}
		if hidden {
			return nil, errHidden
		}
		if missing {
			continue
		}
		return readCapped(p, max)
	}
	return nil, errNoFile
}

// exists reports whether rel is present (as a file or directory) in any layer.
func (img *Image) exists(rel string) bool {
	for _, layer := range img.layers {
		if _, err := os.Lstat(filepath.Join(layer, filepath.FromSlash(rel))); err == nil {
			return true
		}
	}
	return false
}

// Inspect reads the OS release and the package database of the image.
func (img *Image) Inspect() {
	if raw, err := img.lookup("etc/os-release", 64<<10); err == nil {
		img.OS = ParseOSRelease(raw)
	} else if raw, err := img.lookup("usr/lib/os-release", 64<<10); err == nil {
		img.OS = ParseOSRelease(raw)
	}
	if raw, err := img.lookup("var/lib/dpkg/status", maxDpkgBytes); err == nil {
		img.PackageDB = "dpkg"
		img.Packages, _ = ParseDpkgStatus(raw)
		img.PackagesAvailable = true
		return
	} else if !errors.Is(err, errNoFile) && !errors.Is(err, errHidden) {
		img.PackageDB, img.Reason = "dpkg", "dpkg status not readable: "+err.Error()
		return
	}
	if raw, err := img.lookup("lib/apk/db/installed", maxSmallBytes*4); err == nil {
		img.PackageDB = "apk"
		img.Packages, _ = ParseApkInstalled(raw)
		img.PackagesAvailable = true
		return
	} else if !errors.Is(err, errNoFile) && !errors.Is(err, errHidden) {
		img.PackageDB, img.Reason = "apk", "apk database not readable: "+err.Error()
		return
	}
	if img.exists("var/lib/rpm") || img.exists("usr/lib/sysimage/rpm") {
		img.PackageDB = "rpm"
		img.Reason = "rpm database (sqlite or Berkeley DB) is not read by the agent: not available"
		return
	}
	img.PackageDB = "none"
	img.Reason = "no dpkg, apk or rpm package database in the image"
}
