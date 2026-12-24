package ransomguard

import (
	"bytes"
	"math"
	"path/filepath"
	"strings"
)

// sampleBytes is how much of a written file the guard reads.
const sampleBytes = 4096

// minSample: shorter samples are not judged (entropy is meaningless).
const minSample = 512

// textExts are types whose content is text: encrypted-looking content in
// one of them is a strong signal.
var textExts = map[string]bool{
	"txt": true, "csv": true, "md": true, "log": true, "xml": true, "json": true, "html": true, "htm": true,
	"rtf": true, "sql": true, "ini": true, "yaml": true, "yml": true, "cfg": true, "conf": true, "ps1": true,
	"bat": true, "sh": true, "py": true, "go": true, "js": true, "ts": true, "css": true, "tex": true,
}

// signatureExts are types with a fixed leading signature.
var signatureExts = map[string][][]byte{
	"docx": {zipMagic}, "xlsx": {zipMagic}, "pptx": {zipMagic}, "zip": {zipMagic}, "jar": {zipMagic},
	"odt": {zipMagic}, "ods": {zipMagic}, "odp": {zipMagic},
	"pdf": {[]byte("%PDF")},
	"png": {{0x89, 'P', 'N', 'G'}},
	"jpg": {{0xFF, 0xD8, 0xFF}}, "jpeg": {{0xFF, 0xD8, 0xFF}},
	"gif": {[]byte("GIF8")},
	"doc": {oleMagic}, "xls": {oleMagic}, "ppt": {oleMagic}, "msg": {oleMagic},
	"bmp": {[]byte("BM")},
}

var (
	zipMagic = []byte{'P', 'K', 0x03, 0x04}
	oleMagic = []byte{0xD0, 0xCF, 0x11, 0xE0}
)

// knownMagics: content starting with one of these is a known structured
// or compressed format, never "encrypted-looking", whatever its name.
var knownMagics = [][]byte{
	zipMagic, {'P', 'K', 0x05, 0x06}, oleMagic, []byte("%PDF"), {0x89, 'P', 'N', 'G'}, {0xFF, 0xD8, 0xFF}, []byte("GIF8"),
	{0x1F, 0x8B},                                                                        // gzip
	{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C},                                                  // 7z
	[]byte("Rar!"), {0xFD, '7', 'z', 'X', 'Z'}, []byte("BZh"), {0x28, 0xB5, 0x2F, 0xFD}, // rar, xz, bzip2, zstd
	[]byte("MSCF"), []byte("MZ"), {0x7F, 'E', 'L', 'F'}, []byte("PACK"), []byte("SQLite format 3"),
	{0x78, 0x01}, {0x78, 0x9C}, {0x78, 0xDA}, // zlib (git objects)
	[]byte("ID3"), []byte("OggS"), []byte("RIFF"), []byte("fLaC"), {0x1A, 0x45, 0xDF, 0xA3}, // media
	[]byte("ustar"), []byte("-----BEGIN"), {0xCA, 0xFE, 0xBA, 0xBE}, {0xCE, 0xFA, 0xED, 0xFE}, {0xCF, 0xFA, 0xED, 0xFE},
}

// benignNewExts: a rename to one of these is never suspicious (downloads
// finishing, backups, temporary files, compressors).
var benignNewExts = map[string]bool{
	"tmp": true, "temp": true, "bak": true, "old": true, "orig": true, "part": true, "partial": true,
	"crdownload": true, "download": true, "gz": true, "zip": true, "7z": true, "bz2": true, "xz": true,
	"zst": true, "swp": true, "swo": true, "new": true, "backup": true, "lnk": true,
}

// tempOldExts: renaming FROM one of these finishes a download or a
// temporary file; never suspicious.
var tempOldExts = map[string]bool{
	"tmp": true, "temp": true, "part": true, "partial": true, "crdownload": true, "download": true, "!ut": true,
	"opdownload": true, "filepart": true,
}

func ext(p string) string {
	return strings.TrimPrefix(strings.ToLower(filepath.Ext(p)), ".")
}

// knownType reports whether the extension tells what the content should be.
func knownType(e string) bool {
	return textExts[e] || signatureExts[e] != nil
}

// entropy is Shannon entropy in bits per byte.
func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

func hasKnownMagic(b []byte) bool {
	for _, m := range knownMagics {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	// MP4/MOV: "ftyp" at offset 4.
	return len(b) >= 8 && bytes.Equal(b[4:8], []byte("ftyp"))
}

// verdict of one content sample.
type verdict int

const (
	vUnknown   verdict = iota // too short, unreadable or not judged
	vNormal                   // structured, text or matching its type
	vEncrypted                // high entropy, no known signature
)

// judge classifies a sample. name is the file's current name; byType asks
// for the stricter "content no longer matches its known type" check.
func judge(name string, sample []byte, threshold float64) (verdict, float64) {
	if len(sample) < minSample {
		return vUnknown, 0
	}
	e := entropy(sample)
	if hasKnownMagic(sample) {
		x := ext(name)
		if sigs := signatureExts[x]; sigs != nil {
			for _, s := range sigs {
				if bytes.HasPrefix(sample, s) {
					return vNormal, e
				}
			}
		}
		return vNormal, e
	}
	if e >= threshold {
		return vEncrypted, e
	}
	return vNormal, e
}

// suspiciousRename: an extension change to something that is not a known
// document type and not a benign temporary or compression extension.
func suspiciousRename(oldPath, newPath string) bool {
	oe, ne := ext(oldPath), ext(newPath)
	if strings.EqualFold(oe, ne) || ne == "" {
		return false
	}
	if knownType(ne) || benignNewExts[ne] || tempOldExts[oe] {
		return false
	}
	// "report.docx.tmp" -> "report.docx" style saves end in a known type
	// (handled above); temporary names starting with ~ or . are editors'.
	base := filepath.Base(oldPath)
	return !strings.HasPrefix(base, "~") && !strings.HasPrefix(base, ".~")
}

// stem is the name without its last extension.
func stem(p string) string {
	b := filepath.Base(p)
	return strings.TrimSuffix(b, filepath.Ext(b))
}
