package netscan

import "sort"

// Finding types, shared with the server's findings store
// (vulnerability.finding_type; docs/agent/SCANNER.md "Findings").
const (
	// TypeVulnerability: a known CVE, matched on the server from the CPE.
	TypeVulnerability = "vulnerability"
	// TypeExposure: a service that should not be reachable (Telnet, an
	// admin page, Redis without authentication).
	TypeExposure = "exposure"
	// TypeMisconfiguration: a reachable service set up weakly (old TLS,
	// self-signed certificate, missing headers, SMBv1, RDP without NLA).
	TypeMisconfiguration = "misconfiguration"
)

// Severities, as the server's vulnerability.severity.
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
)

// Finding is one issue on one host (and port, when it has one).
type Finding struct {
	Host        string `json:"host"`
	Port        int    `json:"port,omitempty"`
	Type        string `json:"type"`
	CheckID     string `json:"check_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Service     string `json:"service,omitempty"`
	CPE         string `json:"cpe,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// PortResult is one open TCP port and what answered on it.
type PortResult struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Service string `json:"service,omitempty"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	CPE     string `json:"cpe,omitempty"`
	Banner  string `json:"banner,omitempty"`
	TLS     bool   `json:"tls,omitempty"`
}

// HostResult is one address that answered.
type HostResult struct {
	Address string       `json:"address"`
	Name    string       `json:"name,omitempty"`
	Alive   bool         `json:"alive"`
	Method  string       `json:"method,omitempty"`
	Ports   []PortResult `json:"ports"`
}

// Result is what the scanner uploads for one job.
type Result struct {
	JobID      string       `json:"job_id"`
	Status     string       `json:"status"` // completed | partial | failed
	Detail     string       `json:"detail,omitempty"`
	Profile    Profile      `json:"profile"`
	StartedAt  int64        `json:"started_at"`
	FinishedAt int64        `json:"finished_at"`
	HostsTried int          `json:"hosts_tried"`
	ICMP       bool         `json:"icmp"`
	Refused    []string     `json:"refused,omitempty"`
	Hosts      []HostResult `json:"hosts"`
	Findings   []Finding    `json:"findings"`
	Probes     ProbeSummary `json:"probes"`
}

func (r *Result) sort() {
	sort.Slice(r.Hosts, func(i, j int) bool { return r.Hosts[i].Address < r.Hosts[j].Address })
	for i := range r.Hosts {
		ps := r.Hosts[i].Ports
		sort.Slice(ps, func(a, b int) bool { return ps[a].Port < ps[b].Port })
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.CheckID < b.CheckID
	})
}

// clip keeps evidence and banners short and printable.
func clip(s string, n int) string {
	out := make([]rune, 0, len(s))
	for _, c := range s {
		if len(out) >= n {
			break
		}
		if c < 0x20 || c == 0x7f {
			if c == '\n' || c == '\t' {
				c = ' '
			} else {
				continue
			}
		}
		out = append(out, c)
	}
	return string(out)
}
