package devicecontrol

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
)

// parsePlist decodes an XML property list (ioreg -a, diskutil -plist) into
// map[string]interface{}, []interface{}, string, int64, bool and float64.
// Used for macOS tool output and tested on every OS with fixtures.
func parsePlist(data []byte) (interface{}, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "plist" {
			for {
				tok, err := d.Token()
				if err != nil {
					return nil, err
				}
				if se, ok := tok.(xml.StartElement); ok {
					return plistValue(d, se, 0)
				}
			}
		}
	}
}

func plistValue(d *xml.Decoder, se xml.StartElement, depth int) (interface{}, error) {
	if depth > 64 {
		return nil, errors.New("plist nested too deeply")
	}
	switch se.Name.Local {
	case "dict":
		out := map[string]interface{}{}
		key := ""
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if t.Name.Local == "key" {
					s, err := plistText(d)
					if err != nil {
						return nil, err
					}
					key = s
					continue
				}
				v, err := plistValue(d, t, depth+1)
				if err != nil {
					return nil, err
				}
				out[key] = v
			case xml.EndElement:
				return out, nil
			}
		}
	case "array":
		var out []interface{}
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				v, err := plistValue(d, t, depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			case xml.EndElement:
				return out, nil
			}
		}
	case "true", "false":
		if err := d.Skip(); err != nil && err != io.EOF {
			return nil, err
		}
		return se.Name.Local == "true", nil
	}
	s, err := plistText(d)
	if err != nil {
		return nil, err
	}
	switch se.Name.Local {
	case "integer":
		n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			u, uerr := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
			if uerr != nil {
				return nil, err
			}
			return int64(u), nil
		}
		return n, nil
	case "real":
		f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
		return f, nil
	}
	return s, nil
}

// plistText reads character data up to the matching end element.
func plistText(d *xml.Decoder) (string, error) {
	var b strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		case xml.StartElement:
			if err := d.Skip(); err != nil {
				return "", err
			}
		}
	}
}

func pStr(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func pInt(m map[string]interface{}, keys ...string) (int64, bool) {
	for _, k := range keys {
		if n, ok := m[k].(int64); ok {
			return n, true
		}
	}
	return 0, false
}

func pChildren(m map[string]interface{}) []map[string]interface{} {
	arr, _ := m["IORegistryEntryChildren"].([]interface{})
	var out []map[string]interface{}
	for _, c := range arr {
		if cm, ok := c.(map[string]interface{}); ok {
			out = append(out, cm)
		}
	}
	return out
}
