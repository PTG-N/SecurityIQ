package inventory

// Full software inventory snapshots for server-side CVE matching (decision
// 14, batch V1). The diff events above say what changed; a vulnerability
// match needs the whole list, so each sweep also collects every installed
// package or application, the OS build and (Windows) the installed KBs, and
// sends them as `inventory_snapshot` events when the list changed or the
// last snapshot is older than `snapshot_interval`.
//
// A snapshot is split into parts that each fit the server's raw_event limit
// (64 KiB); every part carries snapshot_id, part, parts and the OS facts, so
// the server can assemble the parts in any order and ignore a snapshot whose
// parts never all arrived. `complete: false` means a collector failed: the
// rows are still useful for matching, but the server never treats a missing
// row in such a snapshot as evidence that something was removed.
//
// Collection is read-only: files under /var/lib/dpkg, /Applications and
// /System, and fixed invocations through the patch lane's runner (rpm -qa
// with a fixed format; the embedded software_windows.ps1). Nothing here
// takes input from the server.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// SoftwareRow is one installed item. Keys (all optional except source and
// name): source, name, version, epoch, arch, publisher, source_name,
// source_version, purl, product_code, bundle_id, build, scope, path,
// install_date. Values are strings; empty values are dropped.
type SoftwareRow map[string]string

// SoftwareInventory is one collection run.
type SoftwareInventory struct {
	// OS facts: platform, name, distro_id, distro_like, version_id,
	// codename, build, ubr, display_version, edition, installation_type,
	// arch, kernel.
	OS   map[string]string
	Rows []SoftwareRow
	// Errors lists collectors that failed; a non-empty list makes the
	// snapshot incomplete.
	Errors []string
}

// SoftwareFunc collects the software inventory (platformSoftware in
// production; tests inject their own).
type SoftwareFunc func(ctx context.Context, r runner.Runner) SoftwareInventory

const (
	// maxPartBytes keeps a part's raw_event well under the server's 64 KiB.
	maxPartBytes = 48 << 10
	// maxValueLen caps one field of one row.
	maxValueLen = 512
	// maxSoftwareRows guards against a runaway collector.
	maxSoftwareRows = 50000
	// SnapshotTable names the table in raw_event.
	SnapshotTable     = "software"
	snapshotStateFile = "software_snapshot.json"

	defaultSnapshotInterval = 24 * time.Hour
	floorSnapshotInterval   = time.Hour
)

var rowKeys = map[string]bool{
	"source": true, "name": true, "version": true, "epoch": true, "arch": true, "publisher": true,
	"source_name": true, "source_version": true, "purl": true, "product_code": true, "bundle_id": true,
	"build": true, "scope": true, "path": true, "install_date": true,
}

var osKeys = map[string]bool{
	"platform": true, "name": true, "distro_id": true, "distro_like": true, "version_id": true, "codename": true,
	"build": true, "ubr": true, "display_version": true, "edition": true, "installation_type": true,
	"arch": true, "kernel": true,
}

func clip(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s))
	if len(s) > maxValueLen {
		s = s[:maxValueLen]
		for len(s) > 0 && !utf8Valid(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "�") == s }

// cleanRow keeps known keys with non-empty values; nil without source and name.
func cleanRow(r SoftwareRow) SoftwareRow {
	out := SoftwareRow{}
	for k, v := range r {
		if !rowKeys[k] {
			continue
		}
		if v = clip(v); v != "" {
			out[k] = v
		}
	}
	if out["source"] == "" || out["name"] == "" {
		return nil
	}
	return out
}

func cleanOS(o map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range o {
		if osKeys[k] {
			if v = clip(v); v != "" {
				out[k] = v
			}
		}
	}
	return out
}

func rowSortKey(r SoftwareRow) string {
	return r["source"] + "\x00" + strings.ToLower(r["name"]) + "\x00" + r["arch"] + "\x00" + r["version"] + "\x00" + r["path"] + "\x00" + r["scope"]
}

// normaliseInventory cleans, de-duplicates and sorts the rows.
func normaliseInventory(inv SoftwareInventory) SoftwareInventory {
	seen := map[string]bool{}
	var rows []SoftwareRow
	for _, r := range inv.Rows {
		c := cleanRow(r)
		if c == nil {
			continue
		}
		k := canonical(Row(c))
		if seen[k] {
			continue
		}
		seen[k] = true
		rows = append(rows, c)
	}
	sort.Slice(rows, func(i, j int) bool { return rowSortKey(rows[i]) < rowSortKey(rows[j]) })
	if len(rows) > maxSoftwareRows {
		rows = rows[:maxSoftwareRows]
		inv.Errors = append(inv.Errors, fmt.Sprintf("more than %d items; the rest were dropped", maxSoftwareRows))
	}
	errs := append([]string(nil), inv.Errors...)
	sort.Strings(errs)
	return SoftwareInventory{OS: cleanOS(inv.OS), Rows: rows, Errors: errs}
}

// inventoryDigest is a SHA-256 over the OS facts and the sorted rows.
func inventoryDigest(inv SoftwareInventory) string {
	h := sha256.New()
	h.Write([]byte(canonical(Row(inv.OS))))
	for _, r := range inv.Rows {
		h.Write([]byte{'\n'})
		h.Write([]byte(canonical(Row(r))))
	}
	for _, e := range inv.Errors {
		h.Write([]byte("\nerror:" + e))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// splitParts groups rows so each part's JSON stays under maxPartBytes.
func splitParts(rows []SoftwareRow, budget int) [][]SoftwareRow {
	var parts [][]SoftwareRow
	var cur []SoftwareRow
	size := 0
	for _, r := range rows {
		b, _ := json.Marshal(r)
		n := len(b) + 1
		if len(cur) > 0 && size+n > budget {
			parts = append(parts, cur)
			cur, size = nil, 0
		}
		cur = append(cur, r)
		size += n
	}
	if len(cur) > 0 || len(parts) == 0 {
		parts = append(parts, cur)
	}
	return parts
}

type snapshotState struct {
	Digest string    `json:"digest"`
	SentAt time.Time `json:"sent_at"`
	ID     string    `json:"snapshot_id"`
}

func (m *Module) snapshotStatePath() string { return filepath.Join(m.rt.StateDir(), snapshotStateFile) }

func (m *Module) loadSnapshotState() snapshotState {
	var s snapshotState
	if raw, err := os.ReadFile(m.snapshotStatePath()); err == nil {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func (m *Module) saveSnapshotState(s snapshotState) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := m.snapshotStatePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.snapshotStatePath())
}

// snapshotSoftware collects the software inventory and sends it when it
// changed or the last one is older than the policy's snapshot_interval.
// It returns a short status for the module's health detail.
func (m *Module) snapshotSoftware(ctx context.Context, p *Policy) (string, error) {
	if m.software == nil || !p.snapshotEnabled() {
		return "", nil
	}
	inv := normaliseInventory(m.software(ctx, m.runner))
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if len(inv.Rows) == 0 && len(inv.Errors) > 0 {
		return "", fmt.Errorf("software inventory failed: %s", strings.Join(inv.Errors, "; "))
	}
	digest := inventoryDigest(inv)
	now := m.now().UTC()
	st := m.loadSnapshotState()
	if st.Digest == digest && now.Sub(st.SentAt) < time.Duration(p.SnapshotInterval) && now.After(st.SentAt) {
		return fmt.Sprintf("software snapshot unchanged (%d items)", len(inv.Rows)), nil
	}
	id := events.NewID(now)
	parts := splitParts(inv.Rows, maxPartBytes-4096)
	complete := len(inv.Errors) == 0
	for i, rows := range parts {
		list := make([]interface{}, len(rows))
		for j, r := range rows {
			obj := make(map[string]interface{}, len(r))
			for k, v := range r {
				obj[k] = v
			}
			list[j] = obj
		}
		osObj := make(map[string]interface{}, len(inv.OS))
		for k, v := range inv.OS {
			osObj[k] = v
		}
		raw := map[string]interface{}{
			"inventory_snapshot": true, "table": SnapshotTable, "snapshot_id": id,
			"part": i + 1, "parts": len(parts), "row_count": len(inv.Rows),
			"collected_at": now.Format(time.RFC3339), "digest": digest, "complete": complete,
			"os": osObj, "rows": list,
		}
		if len(inv.Errors) > 0 {
			errs := make([]interface{}, len(inv.Errors))
			for j, e := range inv.Errors {
				errs[j] = clip(e)
			}
			raw["errors"] = errs
		}
		e := events.Event{Type: events.InventorySnapshot, Severity: events.SevInfo, Raw: raw}
		e.ID = events.NewID(now)
		e.OccurredAt = now
		e.DeviceID = m.rt.DeviceID()
		e.Hostname = m.rt.Hostname()
		e.Module = Name
		if err := m.rt.Emit(e); err != nil {
			return "", fmt.Errorf("software snapshot part %d/%d not queued: %v", i+1, len(parts), err)
		}
	}
	if err := m.saveSnapshotState(snapshotState{Digest: digest, SentAt: now, ID: id}); err != nil {
		return "", err
	}
	detail := fmt.Sprintf("software snapshot sent (%d items, %d parts)", len(inv.Rows), len(parts))
	if !complete {
		detail += "; incomplete: " + strings.Join(inv.Errors, "; ")
	}
	return detail, nil
}

// ---- parsers (platform-neutral so every OS's tests run everywhere) ----------

// ParseOSRelease parses /etc/os-release.
func ParseOSRelease(data []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || k == "" || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out
}

// linuxOS maps os-release fields onto the snapshot's OS facts.
func linuxOS(rel map[string]string, kernel, arch string) map[string]string {
	return map[string]string{
		"platform": "linux", "name": rel["NAME"], "distro_id": strings.ToLower(rel["ID"]),
		"distro_like": strings.ToLower(rel["ID_LIKE"]), "version_id": rel["VERSION_ID"],
		"codename": rel["VERSION_CODENAME"], "kernel": strings.TrimSpace(kernel), "arch": arch,
	}
}

// ParseDpkgStatus parses /var/lib/dpkg/status: installed packages only, with
// the source package name and version (the names Debian and Ubuntu security
// data uses).
func ParseDpkgStatus(data []byte, distroID, versionID string) []SoftwareRow {
	var rows []SoftwareRow
	for _, para := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n\n") {
		f := map[string]string{}
		for _, line := range strings.Split(para, "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue
			}
			if k, v, ok := strings.Cut(line, ":"); ok {
				f[k] = strings.TrimSpace(v)
			}
		}
		st := strings.Fields(f["Status"])
		if f["Package"] == "" || f["Version"] == "" || len(st) != 3 || st[2] != "installed" {
			continue
		}
		srcName, srcVer := f["Package"], f["Version"]
		if s := f["Source"]; s != "" {
			name, rest, _ := strings.Cut(s, " ")
			srcName = name
			if rest = strings.TrimSpace(rest); strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
				srcVer = strings.TrimSpace(rest[1 : len(rest)-1])
			}
		}
		r := SoftwareRow{"source": "dpkg", "name": f["Package"], "version": f["Version"], "arch": f["Architecture"],
			"publisher": f["Maintainer"], "source_name": srcName, "source_version": srcVer}
		if distroID != "" {
			q := "?arch=" + f["Architecture"]
			if versionID != "" {
				q += "&distro=" + distroID + "-" + versionID
			}
			r["purl"] = "pkg:deb/" + distroID + "/" + f["Package"] + "@" + f["Version"] + q
		}
		rows = append(rows, r)
	}
	return rows
}

// RpmQueryFormat is the fixed --qf of the rpm invocation.
const RpmQueryFormat = `%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{SOURCERPM}\n`

// ParseRpm parses `rpm -qa --qf RpmQueryFormat`.
func ParseRpm(out []byte, distroID, versionID string) []SoftwareRow {
	var rows []SoftwareRow
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) < 7 || f[0] == "" || f[0] == "gpg-pubkey" {
			continue
		}
		none := func(s string) string {
			if s == "(none)" {
				return ""
			}
			return s
		}
		epoch := none(f[1])
		if epoch == "0" {
			epoch = ""
		}
		r := SoftwareRow{"source": "rpm", "name": f[0], "version": f[2] + "-" + f[3], "epoch": epoch, "arch": f[4],
			"publisher": none(f[5])}
		if srpm := none(f[6]); srpm != "" {
			if n := srpmName(srpm); n != "" {
				r["source_name"] = n
			}
		}
		if distroID != "" {
			ver := f[2] + "-" + f[3]
			q := "?arch=" + f[4]
			if epoch != "" {
				q += "&epoch=" + epoch
			}
			if versionID != "" {
				q += "&distro=" + distroID + "-" + versionID
			}
			r["purl"] = "pkg:rpm/" + distroID + "/" + f[0] + "@" + ver + q
		}
		rows = append(rows, r)
	}
	return rows
}

// srpmName returns the package name of "openssl-3.0.7-25.el9_3.src.rpm".
func srpmName(srpm string) string {
	s := strings.TrimSuffix(strings.TrimSuffix(srpm, ".rpm"), ".src")
	s = strings.TrimSuffix(s, ".nosrc")
	i := strings.LastIndex(s, "-")
	if i <= 0 {
		return ""
	}
	j := strings.LastIndex(s[:i], "-")
	if j <= 0 {
		return ""
	}
	return s[:j]
}

// windowsDoc is the JSON software_windows.ps1 prints.
type windowsDoc struct {
	OS struct {
		ProductName      string      `json:"product_name"`
		DisplayVersion   string      `json:"display_version"`
		ReleaseID        string      `json:"release_id"`
		Build            string      `json:"build"`
		UBR              json.Number `json:"ubr"`
		Edition          string      `json:"edition"`
		InstallationType string      `json:"installation_type"`
		Arch             string      `json:"arch"`
	} `json:"os"`
	Apps json.RawMessage `json:"apps"`
	KBs  json.RawMessage `json:"kbs"`
}

type windowsApp struct {
	Name        string      `json:"name"`
	Version     string      `json:"version"`
	Publisher   string      `json:"publisher"`
	Key         string      `json:"key"`
	MSI         json.Number `json:"msi"`
	InstallDate string      `json:"install_date"`
	Scope       string      `json:"scope"`
	Arch        string      `json:"arch"`
}

type windowsKB struct {
	ID          string `json:"id"`
	InstalledOn string `json:"installed_on"`
}

// PowerShell's ConvertTo-Json emits an object for one item and an array for many.
func jsonList(raw json.RawMessage, out interface{}) error {
	raw = bytes.TrimSpace(raw)
	switch {
	case len(raw) == 0 || string(raw) == "null":
		return nil
	case raw[0] == '{':
		raw = append(append([]byte{'['}, raw...), ']')
	}
	return json.Unmarshal(raw, out)
}

func isGUID(s string) bool {
	if len(s) != 38 || s[0] != '{' || s[37] != '}' {
		return false
	}
	for i, c := range s[1:37] {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return false
			}
		}
	}
	return true
}

// ParseWindowsInventory parses software_windows.ps1's output.
func ParseWindowsInventory(out []byte) (SoftwareInventory, error) {
	var doc windowsDoc
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf"))))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return SoftwareInventory{}, fmt.Errorf("windows inventory output: %w", err)
	}
	var apps []windowsApp
	if err := jsonList(doc.Apps, &apps); err != nil {
		return SoftwareInventory{}, fmt.Errorf("windows inventory apps: %w", err)
	}
	var kbs []windowsKB
	if err := jsonList(doc.KBs, &kbs); err != nil {
		return SoftwareInventory{}, fmt.Errorf("windows inventory kbs: %w", err)
	}
	inv := SoftwareInventory{OS: map[string]string{
		"platform": "windows", "name": doc.OS.ProductName, "display_version": firstNonEmpty(doc.OS.DisplayVersion, doc.OS.ReleaseID),
		"build": doc.OS.Build, "ubr": doc.OS.UBR.String(), "edition": doc.OS.Edition,
		"installation_type": doc.OS.InstallationType, "arch": strings.ToLower(doc.OS.Arch),
	}}
	if b, err := strconv.Atoi(doc.OS.Build); err == nil {
		inv.OS["version_id"] = fmt.Sprintf("10.0.%d", b)
	}
	for _, a := range apps {
		r := SoftwareRow{"source": "windows_registry", "name": a.Name, "version": a.Version, "publisher": a.Publisher,
			"install_date": a.InstallDate, "scope": a.Scope, "arch": a.Arch}
		if a.MSI.String() == "1" && isGUID(a.Key) {
			r["product_code"] = strings.ToUpper(a.Key)
		}
		inv.Rows = append(inv.Rows, r)
	}
	for _, k := range kbs {
		id := strings.ToUpper(strings.TrimSpace(k.ID))
		if !strings.HasPrefix(id, "KB") || len(id) < 3 {
			continue
		}
		if _, err := strconv.Atoi(id[2:]); err != nil {
			continue
		}
		inv.Rows = append(inv.Rows, SoftwareRow{"source": "windows_kb", "name": id, "install_date": k.InstalledOn})
	}
	return inv, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// ---- property lists (macOS Info.plist and SystemVersion.plist) -------------

// ParsePlist reads the string, integer and real values of the top-level dict
// of an XML or binary property list.
func ParsePlist(data []byte) (map[string]string, error) {
	if bytes.HasPrefix(data, []byte("bplist00")) {
		return parseBinaryPlist(data)
	}
	return parseXMLPlist(data)
}

func parseXMLPlist(data []byte) (map[string]string, error) {
	// A tiny scanner: <key>K</key> followed by <string>V</string>,
	// <integer>V</integer> or <real>V</real> at the top level of the first dict.
	s := string(data)
	start := strings.Index(s, "<dict>")
	if start < 0 {
		return nil, errors.New("no dict in property list")
	}
	s = s[start+len("<dict>"):]
	out := map[string]string{}
	depth := 0
	key := ""
	for len(s) > 0 {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			break
		}
		s = s[i:]
		j := strings.IndexByte(s, '>')
		if j < 0 {
			break
		}
		tag := s[1:j]
		s = s[j+1:]
		switch {
		case tag == "dict" || tag == "array":
			depth++
		case tag == "/dict" || tag == "/array":
			if depth == 0 {
				return out, nil
			}
			depth--
		case strings.HasSuffix(tag, "/"): // <true/>, <false/>, <dict/>
			if depth == 0 {
				key = ""
			}
		case tag == "key" || tag == "string" || tag == "integer" || tag == "real":
			end := strings.Index(s, "</"+tag+">")
			if end < 0 {
				return out, errors.New("unterminated element")
			}
			val := xmlUnescape(s[:end])
			s = s[end+len(tag)+3:]
			if depth != 0 {
				continue
			}
			if tag == "key" {
				key = val
			} else if key != "" {
				out[key] = strings.TrimSpace(val)
				key = ""
			}
		}
	}
	return out, nil
}

var xmlEntities = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&")

func xmlUnescape(s string) string { return xmlEntities.Replace(s) }

// parseBinaryPlist reads the top-level dict of a bplist00 document: ASCII and
// UTF-16 strings and integers only; other values are skipped.
func parseBinaryPlist(data []byte) (map[string]string, error) {
	if len(data) < 40 {
		return nil, errors.New("binary plist too short")
	}
	tr := data[len(data)-32:]
	offSize, refSize := int(tr[6]), int(tr[7])
	numObjs := be(tr[8:16])
	top := be(tr[16:24])
	tableOff := be(tr[24:32])
	if offSize < 1 || offSize > 8 || refSize < 1 || refSize > 8 || numObjs > 1<<20 || top >= numObjs ||
		tableOff+numObjs*uint64(offSize) > uint64(len(data)-32) {
		return nil, errors.New("binary plist trailer is invalid")
	}
	offset := func(ref uint64) (int, error) {
		if ref >= numObjs {
			return 0, errors.New("object reference out of range")
		}
		p := tableOff + ref*uint64(offSize)
		o := be(data[p : p+uint64(offSize)])
		if o >= uint64(len(data)-32) {
			return 0, errors.New("object offset out of range")
		}
		return int(o), nil
	}
	// length returns the element count of the object at o and where its body starts.
	length := func(o int) (int, int, error) {
		n := int(data[o] & 0x0f)
		p := o + 1
		if n != 0x0f {
			return n, p, nil
		}
		if p >= len(data) || data[p]&0xf0 != 0x10 {
			return 0, 0, errors.New("bad length")
		}
		w := 1 << (data[p] & 0x0f)
		if p+1+w > len(data) || w > 8 {
			return 0, 0, errors.New("bad length")
		}
		return int(be(data[p+1 : p+1+w])), p + 1 + w, nil
	}
	value := func(ref uint64) (string, bool) {
		o, err := offset(ref)
		if err != nil {
			return "", false
		}
		switch data[o] >> 4 {
		case 0x1:
			w := 1 << (data[o] & 0x0f)
			if w > 8 || o+1+w > len(data) {
				return "", false
			}
			return strconv.FormatUint(be(data[o+1:o+1+w]), 10), true
		case 0x5:
			n, p, err := length(o)
			if err != nil || p+n > len(data) {
				return "", false
			}
			return string(data[p : p+n]), true
		case 0x6:
			n, p, err := length(o)
			if err != nil || p+2*n > len(data) {
				return "", false
			}
			u := make([]uint16, n)
			for i := range u {
				u[i] = uint16(data[p+2*i])<<8 | uint16(data[p+2*i+1])
			}
			return string(utf16Decode(u)), true
		}
		return "", false
	}
	o, err := offset(top)
	if err != nil {
		return nil, err
	}
	if data[o]>>4 != 0xd {
		return nil, errors.New("top object is not a dict")
	}
	n, p, err := length(o)
	if err != nil || p+2*n*refSize > len(data) {
		return nil, errors.New("bad dict")
	}
	out := map[string]string{}
	for i := 0; i < n; i++ {
		kref := be(data[p+i*refSize : p+(i+1)*refSize])
		vref := be(data[p+(n+i)*refSize : p+(n+i+1)*refSize])
		k, ok := value(kref)
		if !ok {
			continue
		}
		if v, ok := value(vref); ok {
			out[k] = v
		}
	}
	return out, nil
}

func be(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

func utf16Decode(u []uint16) []rune {
	var out []rune
	for i := 0; i < len(u); i++ {
		c := rune(u[i])
		if c >= 0xd800 && c < 0xdc00 && i+1 < len(u) && u[i+1] >= 0xdc00 && u[i+1] < 0xe000 {
			c = (c-0xd800)<<10 + (rune(u[i+1]) - 0xdc00) + 0x10000
			i++
		}
		out = append(out, c)
	}
	return out
}

// macApp turns one bundle's Info.plist into a row.
func macApp(path string, info map[string]string) SoftwareRow {
	name := firstNonEmpty(info["CFBundleDisplayName"], info["CFBundleName"], strings.TrimSuffix(filepath.Base(path), ".app"))
	return SoftwareRow{"source": "macos_app", "name": name, "version": firstNonEmpty(info["CFBundleShortVersionString"], info["CFBundleVersion"]),
		"build": info["CFBundleVersion"], "bundle_id": info["CFBundleIdentifier"], "path": path}
}

// readCapped reads at most max bytes of a regular file.
func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return data, nil
}
