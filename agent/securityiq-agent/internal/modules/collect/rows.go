package collect

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Row is one result row. Values are string, int64, float64 or bool.
type Row map[string]interface{}

const (
	// maxValueChars caps every string value in a row.
	maxValueChars = 2048
	// OutputRowBytes caps the JSON size of the rows returned in a
	// command.Result. The control plane replaces any output over 64 KiB with
	// {"truncated": true}, so the module stays well under it.
	OutputRowBytes = 48 << 10
)

// secretField names fields that can carry a command line or free text in
// which a credential may appear: process command lines, service and driver
// image paths (Windows PathName/ImagePath carry arguments), scheduled-task
// actions, event-log parameters, URLs and descriptions. Their values go
// through redactValue (redact.go) before they leave the collector.
var secretField = regexp.MustCompile(`(?i)cmd|command|args|action|exec|line|message|program|path|image|param|url|uri|description`)

// sanitise caps string lengths, redacts secret-looking command-line values
// and drops values of unsupported types.
func sanitise(r Row) Row {
	out := make(Row, len(r))
	for k, v := range r {
		switch x := v.(type) {
		case string:
			if secretField.MatchString(k) {
				x = redactValue(x)
			}
			out[k] = capString(x)
		case int:
			out[k] = int64(x)
		case int64, float64, bool:
			out[k] = x
		case uint64:
			out[k] = int64(x)
		case nil:
		default:
			out[k] = capString(fmt.Sprint(x))
		}
	}
	return out
}

func capString(s string) string {
	if len(s) <= maxValueChars {
		return s
	}
	// Cut on a rune boundary.
	cut := maxValueChars
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut] + "…[truncated]"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// capRows sanitises rows and keeps at most maxRows of them whose total JSON
// size is at most maxBytes. It reports whether anything was dropped.
func capRows(rows []Row, maxRows, maxBytes int) ([]Row, bool) {
	out := make([]Row, 0, minInt(len(rows), maxRows))
	size := 2
	for i, r := range rows {
		if i >= maxRows {
			return out, true
		}
		s := sanitise(r)
		b, err := json.Marshal(s)
		if err != nil {
			continue
		}
		if size+len(b)+1 > maxBytes {
			return out, true
		}
		size += len(b) + 1
		out = append(out, s)
	}
	return out, false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// rowsToJSON turns rows into the []interface{} shape command.Result.Output
// carries.
func rowsToJSON(rows []Row) []interface{} {
	out := make([]interface{}, len(rows))
	for i, r := range rows {
		out[i] = map[string]interface{}(r)
	}
	return out
}

// normalise renders every value as a string, for diffing.
func normalise(r Row) map[string]string {
	out := make(map[string]string, len(r))
	for k, v := range r {
		switch x := v.(type) {
		case string:
			out[k] = x
		case int64:
			out[k] = strconv.FormatInt(x, 10)
		case float64:
			out[k] = strconv.FormatFloat(x, 'f', -1, 64)
		case bool:
			out[k] = strconv.FormatBool(x)
		default:
			out[k] = fmt.Sprint(x)
		}
	}
	return out
}

// rowKey identifies a row by the given fields, or by all fields when none
// are given.
func rowKey(r map[string]string, fields []string) string {
	if len(fields) == 0 {
		fields = make([]string, 0, len(r))
		for k := range r {
			fields = append(fields, k)
		}
		sort.Strings(fields)
	}
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = r[f]
	}
	return strings.Join(parts, "|")
}
