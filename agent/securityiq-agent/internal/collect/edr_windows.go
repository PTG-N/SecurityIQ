//go:build windows

package collect

func edrCollectors() []Collector {
	return []Collector{
		collector("processes", winProcesses),
		collector("process_tree", winProcessTree),
		collector("logged_in_users", winLoggedInUsers),
		collector("network_connections", winConnections),
		collector("services", winServices),
	}
}

func winProcesses() ([]Row, error) {
	var res []struct {
		ProcessId       float64 `json:"ProcessId"`
		ParentProcessId float64 `json:"ParentProcessId"`
		Name            string  `json:"Name"`
		ExecutablePath  string  `json:"ExecutablePath"`
		CommandLine     string  `json:"CommandLine"`
	}
	if err := ps("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine", &res); err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, p := range res {
		cmd := p.CommandLine
		if len(cmd) > 2048 {
			cmd = cmd[:2048] + "…[truncated]"
		}
		rows = append(rows, Row{
			"pid": p.ProcessId, "ppid": p.ParentProcessId,
			"name": p.Name, "path": p.ExecutablePath, "cmdline": cmd,
		})
	}
	return rows, nil
}

func winProcessTree() ([]Row, error) {
	procs, err := winProcesses()
	if err != nil {
		return nil, err
	}
	return buildProcessTree(procs), nil
}

func winLoggedInUsers() ([]Row, error) {
	var res []struct {
		UserName    string `json:"UserName"`
		SessionName string `json:"SessionName"`
	}
	// Win32_LogonSession joined to the account is heavy; the explorer-owner
	// approach is cheap and answers "who is actually at this desktop".
	if err := ps("Get-CimInstance Win32_ComputerSystem | Select-Object @{n='UserName';e={$_.UserName}},@{n='SessionName';e={'console'}}", &res); err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, u := range res {
		if u.UserName == "" {
			continue
		}
		rows = append(rows, Row{
			"user": u.UserName, "tty": u.SessionName,
			"type": "interactive", "remote_host": "",
		})
	}
	return rows, nil
}

func winConnections() ([]Row, error) {
	var res []struct {
		RemoteAddress string  `json:"RemoteAddress"`
		RemotePort    float64 `json:"RemotePort"`
		LocalAddress  string  `json:"LocalAddress"`
		OwningProcess float64 `json:"OwningProcess"`
	}
	if err := ps("Get-NetTCPConnection -State Established | Select-Object RemoteAddress,RemotePort,LocalAddress,OwningProcess", &res); err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, c := range res {
		rows = append(rows, Row{
			"remote_address": c.RemoteAddress, "remote_port": c.RemotePort,
			"local": c.LocalAddress, "pid": c.OwningProcess,
			"protocol": "tcp", "direction": "outbound", "state": "established",
		})
	}
	return rows, nil
}

func winServices() ([]Row, error) {
	var res []struct {
		Name      string `json:"Name"`
		State     string `json:"State"`
		StartMode string `json:"StartMode"`
		PathName  string `json:"PathName"`
	}
	if err := ps("Get-CimInstance Win32_Service | Select-Object Name,State,StartMode,PathName", &res); err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, s := range res {
		rows = append(rows, Row{
			"name": s.Name, "state": s.State, "start_mode": s.StartMode, "path": s.PathName,
		})
	}
	return rows, nil
}
