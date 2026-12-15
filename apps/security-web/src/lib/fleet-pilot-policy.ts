/**
 * The pilot policy template, copied as static data from
 * agent/securityiq-agent/cmd/devcp/examples/pilot-policy.json.
 * Keep in step with that file: fleet.test.mjs fails when they differ.
 * Keys starting with _ are comments; the console strips them before publishing.
 */
export const PILOT_POLICY_TEMPLATE: Record<string, unknown> = {
  "_comment": "SecurityIQ pilot policy (round 5). Safe defaults for the Quest Global pilot. Keys starting with _ are comments and are not sent. Before publishing: replace every CHANGE-ME value. Until then both fail closed: ISOLATE_ENDPOINT is refused (allow host does not resolve) and INSTALL_SOFTWARE is refused (no signer matches).",
  "_respond": "allow_hosts: the control plane, preferably as IP literals (names are resolved through ordinary DNS at isolation time), never a shared front-end address (CDN, Front Door). allow_agent stays false: the agent permit needs the ControlPlaneEndpoints runtime capability (docs/agent/proposals/windows-control-plane-endpoint.md). allow_hosts_any_process and dns_dhcp_any_process stay false: only the agent reaches the allow hosts, only the DNS/DHCP client services reach DNS/DHCP. Set allow_hosts_any_process to true only if the control plane is reachable through a VPN gateway listed in allow_hosts (see windows-test-guide.md (c4)). enforce_blocklist stays false: BLOCK_* commands record and report, nothing is killed.",
  "_software": "allowed_publishers: the exact Authenticode signer CNs (case-sensitive) of the vendors whose packages the pilot may install. Do not issue INSTALL_SOFTWARE before this is filled in (security review 2, SR2-07).",
  "_prevent": "auto_quarantine (decision 10): a malware detection of severity high or critical is quarantined by the agent at once, at most 20 per hour per device (beyond that it is only reported); every action is a response_action with automatic: true and is restored with RESTORE_FILE. Archive members are reported, not quarantined (include_archives false). Allow-listed files, canaries and incomplete scans are never quarantined.",
  "_telemetry": "Process, network, DNS and logon telemetry at the default rate limits; file create/delete/rename, image loads and registry are off for the pilot to keep volume low.",
  "posture": {
    "interval_minutes": 60
  },
  "telemetry": {
    "enabled": true,
    "event_types": [
      "process_start",
      "process_exit",
      "network_connect",
      "network_listen",
      "dns_query",
      "logon",
      "logoff",
      "fim_change"
    ],
    "hash_processes": true,
    "rate_limit": {
      "events_per_second": 200,
      "burst": 1000
    }
  },
  "respond": {
    "allow_hosts": [
      "change-me-control-plane.invalid"
    ],
    "enforce_blocklist": false,
    "isolation": {
      "allow_dns": true,
      "allow_dhcp": true,
      "allow_agent": false,
      "allow_hosts_any_process": false,
      "dns_dhcp_any_process": false
    }
  },
  "prevent": {
    "canaries": {
      "enabled": true
    },
    "auto_quarantine": {
      "enabled": true,
      "min_severity": "high",
      "max_per_hour": 20
    }
  },
  "inventory": {},
  "patch": {
    "maintenance_windows": [
      {
        "days": [
          "*"
        ],
        "start": "00:00",
        "end": "24:00"
      }
    ],
    "reboot": "never",
    "dry_run": true
  },
  "software": {
    "require_signed_packages": true,
    "allowed_publishers": [
      "CHANGE-ME exact signer CN of an approved vendor"
    ]
  },
  "_config": "Configuration enforcement (batch F3, docs/agent/CONFIG-ENFORCEMENT.md). The baseline itself comes only in signed APPLY_CONFIG_BASELINE commands; this sets how often items are checked for drift during the pilot (default 300 s).",
  "config": {
    "enabled": true,
    "drift_check_seconds": 30,
    "max_reapply_per_hour": 4
  }
};
