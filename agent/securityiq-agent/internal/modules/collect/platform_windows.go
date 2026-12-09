//go:build windows

package collect

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// The Windows collectors use fixed PowerShell pipelines (each script is a
// constant in this file, ending in ConvertTo-Json) and two fixed wevtutil
// queries. Nothing from a command, the policy or the catalogue reaches an
// argument.

func ps(script string) invocation {
	return approve(binPowerShell, 90*time.Second, 32<<20,
		"-NoProfile", "-NonInteractive", "-NoLogo", "-Command",
		"$ProgressPreference='SilentlyContinue'; "+script+" | ConvertTo-Json -Compress -Depth 2")
}

var (
	invProcesses   = ps(`Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,SessionId`)
	invListening   = ps(`@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object @{n='Protocol';e={'tcp'}},LocalAddress,LocalPort,OwningProcess) + @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object @{n='Protocol';e={'udp'}},LocalAddress,LocalPort,OwningProcess)`)
	invConnections = ps(`Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Listen' } | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,@{n='State';e={[string]$_.State}},OwningProcess`)
	invLoggedIn    = ps(`Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | ForEach-Object { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner; [pscustomobject]@{User=$o.User;Domain=$o.Domain;SessionId=$_.SessionId} }`)
	invUsers       = ps(`Get-LocalUser | Select-Object Name,Enabled,Description,@{n='SID';e={$_.SID.Value}},@{n='LastLogon';e={if($_.LastLogon){$_.LastLogon.ToUniversalTime().ToString('o')}else{''}}},PasswordRequired`)
	invAdmins      = ps(`Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object Name,@{n='SID';e={$_.SID.Value}},@{n='ObjectClass';e={[string]$_.ObjectClass}},@{n='PrincipalSource';e={[string]$_.PrincipalSource}}`)
	invSoftware    = ps(`Get-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate`)
	invServices    = ps(`Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,StartName,ProcessId`)
	invTasks       = ps(`Get-ScheduledTask | ForEach-Object { [pscustomobject]@{TaskName=$_.TaskName;TaskPath=$_.TaskPath;State=[string]$_.State;Author=$_.Author;Actions=(($_.Actions | ForEach-Object { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() }) -join ' ; ')} }`)
	invStartup     = ps(`Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User`)
	invDrivers     = ps(`Get-CimInstance Win32_SystemDriver | Select-Object Name,DisplayName,State,StartMode,PathName`)
	invUSB         = ps(`Get-CimInstance Win32_PnPEntity -Filter "PNPDeviceID LIKE 'USB%'" | Select-Object Name,PNPDeviceID,Manufacturer,Status`)
	invDNS         = ps(`Get-DnsClientCache | Select-Object Entry,Name,Data,@{n='Type';e={[int]$_.Type}},TimeToLive`)

	// Bounded, newest first. Security needs the agent's SYSTEM rights.
	invEvtSecurity = approve(binWevtutil, 2*time.Minute, 32<<20,
		"qe", "Security", "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4688)]]", "/c:1000", "/rd:true", "/f:xml")
	invEvtSystem = approve(binWevtutil, 2*time.Minute, 32<<20,
		"qe", "System", "/c:500", "/rd:true", "/f:xml")
)

func platformCollectors() map[string]collectorFunc {
	return map[string]collectorFunc{
		"processes":           psQuery(invProcesses, map[string]string{"ProcessId": "pid", "ParentProcessId": "ppid", "Name": "name", "ExecutablePath": "path", "CommandLine": "cmdline", "SessionId": "session"}),
		"listening_ports":     psQuery(invListening, map[string]string{"Protocol": "protocol", "LocalAddress": "address", "LocalPort": "port", "OwningProcess": "pid"}),
		"network_connections": winConnections,
		"logged_in_users":     psQuery(invLoggedIn, map[string]string{"User": "user", "Domain": "domain", "SessionId": "tty"}),
		"users":               psQuery(invUsers, map[string]string{"Name": "username", "Enabled": "enabled", "Description": "description", "SID": "sid", "LastLogon": "last_logon", "PasswordRequired": "password_required"}),
		"local_admins":        winAdmins,
		"installed_software":  winSoftware,
		"services":            psQuery(invServices, map[string]string{"Name": "name", "DisplayName": "display_name", "State": "state", "StartMode": "start_mode", "PathName": "path", "StartName": "run_as", "ProcessId": "pid"}),
		"scheduled_tasks":     winTasks,
		"startup_items":       winStartup,
		"kernel_modules":      winDrivers,
		"usb_devices":         psQuery(invUSB, map[string]string{"Name": "name", "PNPDeviceID": "serial", "Manufacturer": "manufacturer", "Status": "status"}),
		"dns_cache":           psQuery(invDNS, map[string]string{"Entry": "entry", "Name": "name", "Data": "data", "Type": "type", "TimeToLive": "ttl"}),
		"browser_extensions":  winBrowserExtensions,
		"process_hashes":      winProcessHashes,
		"eventlog_security":   func(ctx context.Context, e *env) ([]Row, error) { return wevt(ctx, e, invEvtSecurity) },
		"eventlog_system":     func(ctx context.Context, e *env) ([]Row, error) { return wevt(ctx, e, invEvtSystem) },
		"prefetch":            winPrefetch,
	}
}

func psRows(ctx context.Context, e *env, inv invocation) ([]Row, error) {
	out, err := e.runner.Run(ctx, inv)
	if err != nil {
		return nil, err
	}
	return parsePSJSON(out)
}

func psQuery(inv invocation, names map[string]string) collectorFunc {
	return func(ctx context.Context, e *env) ([]Row, error) {
		rows, err := psRows(ctx, e, inv)
		if err != nil {
			return nil, err
		}
		out := make([]Row, 0, len(rows))
		for _, r := range rows {
			out = append(out, renameRow(r, names))
		}
		return out, nil
	}
}

func winConnections(ctx context.Context, e *env) ([]Row, error) {
	rows, err := psQuery(invConnections, map[string]string{"LocalAddress": "local_address", "LocalPort": "local_port",
		"RemoteAddress": "remote_address", "RemotePort": "remote_port", "State": "state", "OwningProcess": "pid"})(ctx, e)
	for _, r := range rows {
		r["protocol"] = "tcp"
		if s, ok := r["state"].(string); ok {
			r["state"] = strings.ToLower(s)
		}
	}
	return rows, err
}

func winAdmins(ctx context.Context, e *env) ([]Row, error) {
	rows, err := psQuery(invAdmins, map[string]string{"Name": "username", "SID": "sid", "ObjectClass": "object_class", "PrincipalSource": "source"})(ctx, e)
	for _, r := range rows {
		r["group"] = "Administrators"
	}
	return rows, err
}

func winSoftware(ctx context.Context, e *env) ([]Row, error) {
	rows, err := psQuery(invSoftware, map[string]string{"DisplayName": "name", "DisplayVersion": "version", "Publisher": "publisher", "InstallDate": "install_date"})(ctx, e)
	for _, r := range rows {
		r["source"] = "uninstall_registry"
	}
	return rows, err
}

func winTasks(ctx context.Context, e *env) ([]Row, error) {
	rows, err := psQuery(invTasks, map[string]string{"TaskName": "task_name", "TaskPath": "task_path", "State": "state", "Author": "author", "Actions": "action"})(ctx, e)
	for _, r := range rows {
		p, _ := r["task_path"].(string)
		n, _ := r["task_name"].(string)
		r["name"] = p + n
		r["source"] = "task_scheduler"
	}
	return rows, err
}

func winStartup(ctx context.Context, e *env) ([]Row, error) {
	rows, err := psQuery(invStartup, map[string]string{"Name": "display_name", "Command": "command", "Location": "location", "User": "user"})(ctx, e)
	for _, r := range rows {
		loc, _ := r["location"].(string)
		dn, _ := r["display_name"].(string)
		u, _ := r["user"].(string)
		r["name"] = loc + "\\" + dn + " (" + u + ")"
		r["source"] = "startup_command"
	}
	return rows, err
}

func winDrivers(ctx context.Context, e *env) ([]Row, error) {
	rows, err := psQuery(invDrivers, map[string]string{"Name": "name", "DisplayName": "display_name", "State": "state", "StartMode": "start_mode", "PathName": "path"})(ctx, e)
	for _, r := range rows {
		r["source"] = "driver"
	}
	return rows, err
}

func wevt(ctx context.Context, e *env, inv invocation) ([]Row, error) {
	out, err := e.runner.Run(ctx, inv)
	if err != nil {
		return nil, err
	}
	return parseWevtXML(out, e.limit)
}

func winPrefetch(ctx context.Context, e *env) ([]Row, error) {
	dir := filepath.Join(os.Getenv("SystemRoot"), "Prefetch")
	if os.Getenv("SystemRoot") == "" {
		dir = `C:\Windows\Prefetch`
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var rows []Row
	for _, ent := range ents {
		if !strings.EqualFold(filepath.Ext(ent.Name()), ".pf") {
			continue
		}
		fi, err := ent.Info()
		if err != nil {
			continue
		}
		r := Row{"name": ent.Name(), "size": fi.Size(), "modified": fi.ModTime().UTC().Format(time.RFC3339)}
		if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
			r["created"] = time.Unix(0, d.CreationTime.Nanoseconds()).UTC().Format(time.RFC3339)
			r["accessed"] = time.Unix(0, d.LastAccessTime.Nanoseconds()).UTC().Format(time.RFC3339)
		}
		// The executable name is the part before the trailing -HASH.pf.
		base := strings.TrimSuffix(ent.Name(), filepath.Ext(ent.Name()))
		if i := strings.LastIndex(base, "-"); i > 0 {
			r["executable"] = base[:i]
		}
		rows = append(rows, r)
		if e.limit > 0 && len(rows) >= e.limit {
			break
		}
	}
	return rows, nil
}

var winBrowserRoots = []browserProfileRoot{
	{Browser: "chrome", Rel: "AppData/Local/Google/Chrome/User Data"},
	{Browser: "edge", Rel: "AppData/Local/Microsoft/Edge/User Data"},
	{Browser: "brave", Rel: "AppData/Local/BraveSoftware/Brave-Browser/User Data"},
	{Browser: "firefox", Rel: "AppData/Roaming/Mozilla/Firefox/Profiles", Firefox: true},
}

func winBrowserExtensions(ctx context.Context, e *env) ([]Row, error) {
	root := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
	if os.Getenv("SystemDrive") == "" {
		root = `C:\Users`
	}
	return browserExtensions(ctx, e, homesUnder(root), winBrowserRoots)
}

func winProcessHashes(ctx context.Context, e *env) ([]Row, error) {
	rows, err := platformCollectors()["processes"](ctx, e)
	if err != nil && len(rows) == 0 {
		return nil, err
	}
	return addHashes(ctx, e, rows, func(r Row) string { s, _ := r["path"].(string); return s })
}
