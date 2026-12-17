package dlp

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Extractors.
const (
	ExtractText  = "text"
	ExtractOOXML = "ooxml"
)

// Skip reasons (counted in health; no event).
var (
	errBinary   = errors.New("binary content")
	errTooLarge = errors.New("larger than max_file_bytes")
	errNotFile  = errors.New("not a regular file")
)

var ooxmlExt = map[string]bool{"docx": true, "xlsx": true, "pptx": true, "docm": true, "xlsm": true, "pptm": true}

// extracted is the text of one file (never kept beyond the scan).
type extracted struct {
	text      []byte
	size      int64
	scanned   int64
	truncated bool
	extractor string
}

// extract reads at most maxBytes of a regular file (Lstat: links are not
// followed) and returns its text. OOXML parts are decompressed up to
// 4*maxBytes in total.
func extract(path string, maxBytes int64) (*extracted, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errNotFile
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if ooxmlExt[ext] {
		if fi.Size() > maxBytes {
			return nil, errTooLarge
		}
		return extractOOXML(f, fi.Size(), maxBytes)
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, err
	}
	head := buf
	if len(head) > 8192 {
		head = head[:8192]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, errBinary
	}
	return &extracted{text: buf, size: fi.Size(), scanned: int64(len(buf)), truncated: fi.Size() > int64(len(buf)), extractor: ExtractText}, nil
}

// ooxmlPart: the parts that carry document text.
func ooxmlPart(name string) bool {
	switch {
	case name == "word/document.xml", strings.HasPrefix(name, "word/header"), strings.HasPrefix(name, "word/footer"),
		name == "word/footnotes.xml", name == "word/comments.xml",
		name == "xl/sharedStrings.xml", strings.HasPrefix(name, "xl/worksheets/sheet"),
		strings.HasPrefix(name, "ppt/slides/slide"), strings.HasPrefix(name, "ppt/notesSlides/"):
		return strings.HasSuffix(name, ".xml")
	}
	return false
}

func extractOOXML(r io.ReaderAt, size, maxBytes int64) (*extracted, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, errBinary
	}
	budget := 4 * maxBytes
	var out bytes.Buffer
	truncated := false
	for _, zf := range zr.File {
		if !ooxmlPart(zf.Name) {
			continue
		}
		if budget <= 0 {
			truncated = true
			break
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		lr := &io.LimitedReader{R: rc, N: budget}
		dec := xml.NewDecoder(lr)
		dec.Strict = false
		for {
			tok, err := dec.Token()
			if err != nil {
				break
			}
			if cd, ok := tok.(xml.CharData); ok {
				out.Write(cd)
				out.WriteByte(' ')
			}
			if int64(out.Len()) >= maxBytes {
				truncated = true
				break
			}
		}
		read := budget - lr.N
		budget -= read
		if lr.N <= 0 {
			truncated = true
		}
		rc.Close()
		if int64(out.Len()) >= maxBytes {
			break
		}
	}
	return &extracted{text: out.Bytes(), size: size, scanned: size, truncated: truncated, extractor: ExtractOOXML}, nil
}
