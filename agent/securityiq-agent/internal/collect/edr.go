// EDR telemetry collectors — processes, sessions, network connections.
//
// These feed D2 (Human & Process Behavior) and D4 (Communications). They are
// point-in-time samples taken on the sweep interval, NOT a continuous kernel
// event stream: a userspace agent cannot see a process that started and exited
// between samples. Where continuous capture is required, that telemetry comes
// from Wazuh, and this collector's table shape matches so both land in the same
// pipeline.
package collect

// EDRTableNames are the fact tables that feed behavioural detection.
var EDRTableNames = []string{
	"processes", "process_tree", "logged_in_users", "network_connections", "services",
}

// buildProcessTree derives parent/child relationships from a flat process list.
//
// The tree is what makes "Word spawned PowerShell which reached the network"
// expressible at all — a flat list of processes cannot answer it.
func buildProcessTree(procs []Row) []Row {
	byPID := make(map[string]Row, len(procs))
	for _, p := range procs {
		if pid, ok := p["pid"]; ok {
			byPID[toStr(pid)] = p
		}
	}

	edges := make([]Row, 0, len(procs))
	for _, p := range procs {
		ppid := toStr(p["ppid"])
		if ppid == "" || ppid == "0" {
			continue
		}
		parent, known := byPID[ppid]
		edge := Row{
			"pid":         toStr(p["pid"]),
			"ppid":        ppid,
			"name":        p["name"],
			"path":        p["path"],
			"parent_name": nil,
			"parent_path": nil,
			// An unknown parent is meaningful: the parent exited, which is
			// exactly what process-hollowing and orphaned-shell patterns look
			// like. Recording it as unknown beats dropping the edge.
			"parent_known": known,
		}
		if known {
			edge["parent_name"] = parent["name"]
			edge["parent_path"] = parent["path"]
		}
		edges = append(edges, edge)
	}
	return edges
}

func toStr(v interface{}) string {
	switch n := v.(type) {
	case nil:
		return ""
	case string:
		return n
	case float64:
		// PIDs arrive as float64 through JSON; format without a decimal point.
		return trimFloat(n)
	default:
		return ""
	}
}

func trimFloat(f float64) string {
	i := int64(f)
	if float64(i) != f {
		return ""
	}
	return itoa(i)
}

func itoa(i int64) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}
