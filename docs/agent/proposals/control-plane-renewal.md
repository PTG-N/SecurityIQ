# Proposal (control-plane lane): document certificate renewal in WIRE.md

**Status:** server implemented by the control-plane lane on 9 Dec 2026
(`AgentEnrolmentService.renew`, `revokeSuperseded`). WIRE.md is core-owned;
this proposes the text. No agent or proto change.

Add under "Endpoints", row `POST renew`:

> Authenticated like every other call (request signature + client
> certificate). The CSR must be signed by the enrolled device key and carry
> CN = device id; the new certificate keeps that CN. The server judges the
> certificate the request presented (or, where no certificate reaches the
> API, the device's newest live one):
>
> | Response | Meaning | Agent |
> | --- | --- | --- |
> | 200 `RenewResponse` | New certificate (PEM chain). | Swap it in, persist it. |
> | 409 | Not due: more than 30% of the lifetime left. | Retry later (already does, hourly). |
> | 400 | CSR invalid, wrong key or wrong CN. | Retry later. |
> | 403 | No current certificate (expired, revoked or unknown) or device revoked. | Re-enrol (client maps 403 to `ErrUnauthorized`). |
> | 503 | No device CA available. Current certificate untouched. | Retry later. |
>
> The superseded certificate stays valid for `AGENT_CERT_SUPERSEDE_GRACE_HOURS`
> (default 24) so a lost response can be retried with it, then it is revoked.

And in "Keys", per `control-plane-kms.md`: the device CA may be ECDSA P-256
(Azure Key Vault EC-HSM); leaf certificates keep the device's Ed25519 key.
