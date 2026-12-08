# agent-control self-check

The wire logic in `../wire/` is plain TypeScript with no dependency beyond
Node's standard library, so it can be checked without `node_modules`:

```bash
# from the repository root, Node 22+
node --experimental-strip-types --no-warnings \
  --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
  services/security-api/src/modules/agent-control/__selfcheck__/selfcheck.ts
```

`register.mjs` installs `loader.mjs`, which resolves the extensionless relative
imports the TypeScript compiler requires (`'./canonical'`) to `.ts` files.

What it checks — the interoperability points with the Go agent:

- the command signing golden vector from `docs/agent/WIRE.md`, byte for byte,
  and that `command_test.go` still pins the same string;
- Ed25519 sign/verify (including RFC 8032 test vector 1);
- the TypeScript command catalogue and event type list against the Go sources;
- parameter validation, queue/expiry rules, response eligibility, tokens,
  request signatures, the trusted-proxy certificate header and rate limiting;
- device CA issuance, verified by `node:crypto` and, when `openssl` is on the
  PATH, by `openssl verify -purpose sslclient` against an openssl-made CSR.

The Jest specs next to the services cover the same rules plus the Nest wiring;
CI runs those. This script exists so the signing bytes are proven against the
Go golden vector even where `npm install` is not possible.
