package accesspolicy

// The device ↔ gateway tunnel (docs/agent/ZTNA-SWG-DESIGN.md 3.4): one
// TLS 1.3 connection with ALPN h2 per gateway, one HTTP/2 stream per
// application connection.
//
//	POST /v1/tunnel
//	x-siq-app:    app id
//	x-siq-target: host:port
//	x-siq-access-ticket: optional, the IdP user's access ticket (v2)
//	DATA →        client bytes; END_STREAM = client half-close
//	← 200         open; DATA carries server bytes
//	← 403         x-siq-deny: <reason>
//	← 502         x-siq-error: dial_failed | blocked_target
//	← 503         x-siq-deny: policy_stale
const (
	TunnelPath   = "/v1/tunnel"
	HeaderApp    = "X-Siq-App"
	HeaderTarget = "X-Siq-Target"
	HeaderUser   = "X-Siq-User"
	HeaderDeny   = "X-Siq-Deny"
	HeaderError  = "X-Siq-Error"
	HeaderRule   = "X-Siq-Rule"
	HeaderConnID = "X-Siq-Connection"
	// HeaderTicket carries the user's access ticket (lane idp). A bearer
	// secret for this device: never logged; the gateway compares its SHA-256.
	HeaderTicket = "X-Siq-Access-Ticket"
)
