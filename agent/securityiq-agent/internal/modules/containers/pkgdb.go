package containers

import (
	"bufio"
	"bytes"
	"strings"
)

// Package is one installed OS package inside an image.
type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	SourceName    string `json:"source_name,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	Arch          string `json:"arch,omitempty"`
}

// MaxPackages caps the packages reported per image.
const MaxPackages = 20000

const maxField = 128

func clipField(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxField {
		s = s[:maxField]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// ParseDpkgStatus returns the installed packages of a dpkg status file.
// Only stanzas whose Status ends in "installed" count; the source package
// and version come from the Source field ("name" or "name (version)").
func ParseDpkgStatus(data []byte) (pkgs []Package, truncated bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	cur := map[string]string{}
	flush := func() {
		defer func() { cur = map[string]string{} }()
		name, ver := cur["Package"], cur["Version"]
		if name == "" || ver == "" || !strings.HasSuffix(strings.TrimSpace(cur["Status"]), " installed") {
			return
		}
		if len(pkgs) >= MaxPackages {
			truncated = true
			return
		}
		p := Package{Name: clipField(name), Version: clipField(ver), Arch: clipField(cur["Architecture"])}
		if src := strings.TrimSpace(cur["Source"]); src != "" {
			if i := strings.Index(src, " ("); i > 0 && strings.HasSuffix(src, ")") {
				p.SourceName = clipField(src[:i])
				p.SourceVersion = clipField(src[i+2 : len(src)-1])
			} else {
				p.SourceName = clipField(src)
			}
		}
		pkgs = append(pkgs, p)
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // continuation (Description, Conffiles)
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			switch k {
			case "Package", "Status", "Version", "Source", "Architecture":
				cur[k] = strings.TrimSpace(v)
			}
		}
	}
	flush()
	return pkgs, truncated
}

// ParseApkInstalled returns the packages of an apk installed database
// (P: name, V: version, A: arch, o: origin, i.e. the source package).
func ParseApkInstalled(data []byte) (pkgs []Package, truncated bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var cur Package
	flush := func() {
		defer func() { cur = Package{} }()
		if cur.Name == "" || cur.Version == "" {
			return
		}
		if len(pkgs) >= MaxPackages {
			truncated = true
			return
		}
		if cur.SourceName != "" {
			cur.SourceVersion = cur.Version
		}
		pkgs = append(pkgs, cur)
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		v := clipField(line[2:])
		switch line[0] {
		case 'P':
			cur.Name = v
		case 'V':
			cur.Version = v
		case 'A':
			cur.Arch = v
		case 'o':
			cur.SourceName = v
		}
	}
	flush()
	return pkgs, truncated
}

// OSRelease is what the server needs from /etc/os-release.
type OSRelease struct {
	ID         string `json:"id,omitempty"`
	VersionID  string `json:"version_id,omitempty"`
	PrettyName string `json:"pretty_name,omitempty"`
}

// ParseOSRelease reads ID, VERSION_ID and PRETTY_NAME.
func ParseOSRelease(data []byte) OSRelease {
	var o OSRelease
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			o.ID = clipField(strings.ToLower(v))
		case "VERSION_ID":
			o.VersionID = clipField(v)
		case "PRETTY_NAME":
			o.PrettyName = clipField(v)
		}
	}
	return o
}
