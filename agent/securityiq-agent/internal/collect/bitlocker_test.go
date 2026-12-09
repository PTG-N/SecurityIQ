package collect

import (
	"encoding/json"
	"testing"
)

func TestBitlockerRows(t *testing.T) {
	var r bitlockerReport
	_ = json.Unmarshal([]byte(`{"admin":true,"available":true,"volumes":[{"DriveLetter":"c:","ProtectionStatus":1},{"DriveLetter":"D:","ProtectionStatus":0}]}`), &r)
	rows, err := bitlockerRows(r)
	if err != nil || len(rows) != 2 || rows[0]["mount"] != "C:" || rows[0]["protected"] != true || rows[1]["protected"] != false {
		t.Fatalf("admin rows = %v %v", rows, err)
	}
	if _, err := bitlockerRows(bitlockerReport{Available: true}); err != errNeedsAdmin {
		t.Fatalf("non-admin must be an error, got %v", err)
	}
	rows, err = bitlockerRows(bitlockerReport{Admin: false, Available: false})
	if err != nil || len(rows) != 1 || rows[0]["protected"] != false || rows[0]["mount"] != "C:" {
		t.Fatalf("not installed = %v %v", rows, err)
	}
}
