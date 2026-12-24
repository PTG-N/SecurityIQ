# Lane bitransom: BitLocker escrow and ransomware guard (decision 17, gap 5)

Full design: `docs/agent/BITLOCKER-RANSOMWARE.md`. No row of
`endpoints.tsv` names this lane; the existing row
`GET /api/v1/endpoint-security/ransomware` (lane detect) is kept and now also
counts the guard's rules. New endpoints, all under `api/v1/agent-control`:

| Method | Path | Capability | Data source |
| --- | --- | --- | --- |
| POST | `bitlocker/escrow` | agent (mTLS + request signature) | Sealed `BitLockerEscrowRequest` → `bitlocker_recovery_key` (envelope encrypted) |
| GET | `admin/bitlocker/fleet` | endpoint:read | `bitlocker_volume_status` (from `bitlocker_status` events) + escrow rows |
| GET | `admin/bitlocker/devices/:id` | endpoint:read | same, one device, with protectors and escrow history (no secrets) |
| GET | `admin/bitlocker/compliance` | report:read | MGT-02.1 control per device; `?format=csv` |
| GET/PUT | `admin/bitlocker/policy` | endpoint:read / config:write | `bitlocker` section (server inserts the escrow public key) |
| POST | `admin/bitlocker/devices/:id/escrow` | agent_command:issue | issues `ESCROW_BITLOCKER_KEY` |
| POST | `admin/bitlocker/devices/:id/enable` | config:write, approve: response:approve | two-person `ENABLE_BITLOCKER` |
| GET/POST | `admin/bitlocker/recovery-requests` | bitlocker:recover | `bitlocker_recovery_request` |
| POST | `admin/bitlocker/recovery-requests/:id/approve`, `/reject` | response:approve (not the requester) | same |
| POST | `admin/bitlocker/recovery-requests/:id/reveal` | bitlocker:recover (requester, once) | decrypts one key; audited |
| GET | `admin/ransomware/overview` | behavior:read | `ransomguard` detections, `ransomguard_stop`, module health |
| GET | `admin/ransomware/detections` | behavior:read | `security_event` rule `ransomguard.*` |
| GET | `admin/ransomware/devices` | endpoint:read | heartbeat module health + latest stop |
| GET/PUT | `admin/ransomware/policy` | endpoint:read / config:write | `ransomguard` section |
