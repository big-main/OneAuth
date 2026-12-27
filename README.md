# OneAuth

One account, one dashboard: every API, every API key, every secret, every authorized connection.

OneAuth is a self-hosted OAuth 2.1 + MCP gateway. You connect your provider accounts once; MCP clients
(Claude, Cursor, a coding agent, your own scripts) connect to OneAuth and call tools. Provider tokens are
encrypted in a local vault and are never sent to the client.

Status: early MVP, GitHub connector, owner accounts and per-owner credential isolation in progress on the `owner-auth` branch. Not production-ready. See `PLAN.md` and `VALIDATION.md`.

## What it does

- MCP OAuth 2.1 discovery (`/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`)
  and dynamic client registration (`/register`).
- Authorization code + PKCE (S256 only). Authorize never issues a code directly: the signed-in account owner must click Allow on a consent page.
- Owner accounts use email/password sign-in, scrypt password hashing, random opaque sessions stored as SHA-256 hashes, seven-day expiry, HttpOnly cookies, and logout. Account routes: `/account/register`, `/login`, `/logout`.
- Each owner connects their own GitHub account. Provider tokens are encrypted with AES-256-GCM and stored in an owner-keyed vault.
- Client tokens are random, stored only as SHA-256 hashes, expire after 1 hour, and can be revoked (`/revoke`).
- MCP endpoint `/mcp` (Streamable HTTP, JSON responses): `initialize`, `tools/list`, `tools/call`.
- Every tool call is written to an owner-scoped audit log, viewable at `/audit` with `ADMIN_TOKEN`.
- Tool failures are returned as tool results with `isError: true`, per MCP.

## Security properties (tested)

- Redirect URIs must be registered; registration allows only https or loopback http.
- Consent is always required; deny returns `access_denied`.
- Consent form requires a per-request CSRF token.
- Authorization codes are single use and bound to client, redirect URI and PKCE verifier.
- Consent grants individual MCP tools, not an entire connector. Nothing is selected by default; unapproved tools are hidden from discovery and blocked if called directly.
- GitHub requests only `read:user`; repository listing is limited to public repositories.
- GitHub callback `state` is server-side and single use: forged or replayed callbacks fail.
- OAuth consent, provider connection, authorization codes, MCP tokens, vault lookups, and audit records are bound to the authenticated owner.
- Client-supplied names are HTML-escaped on the consent page.
- Provider tokens never appear in MCP responses.

## Setup

```bash
npm install
cp .env.example .env   # then fill in the values
npm start
```

Create a GitHub OAuth App (github.com/settings/developers). Its callback URL must be
`${BASE_URL}/connect/github/callback`. Generate `VAULT_SECRET` with:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

| Variable | Purpose |
|---|---|
| `VAULT_SECRET` | Required, 32+ chars. Encrypts the vault. Losing it makes stored credentials unreadable. |
| `BASE_URL` | Public URL of this server (must match the GitHub callback). |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | GitHub OAuth App credentials. |
| `DB_PATH` | SQLite file location (default `./oneauth.db`). |
| `OWNER_ID` | Legacy fallback identity for older test/development tokens. Production browser authorization uses the authenticated account ID. |
| `ADMIN_TOKEN` | Enables `/audit`. Unset disables it. |

## Tests

```bash
npm test
```

19 tests cover discovery, registration, PKCE, consent, per-tool grants, CSRF, code reuse, state replay, token hashing,
revocation and the MCP surface. The GitHub network calls are stubbed in tests.

## Known limits

- Early account system: no email verification, password reset, MFA, recovery workflow, or production-grade login rate limiting yet.
- One connector (GitHub). The connector requests only `read:user`; repository listing is public-only. Private repository access is intentionally not supported.
- No refresh tokens; OneAuth access tokens last 1 hour, then the client must re-authorize.
- Consent is bound to both the initiating browser session and the authenticated owner. Consent URLs expire after 10 minutes and are single use.
- Consent requires the account owner to be signed in and present.
- Verified against the official MCP TypeScript SDK client (protocol negotiation, `tools/list`, `tools/call`) with a seeded test credential, not a live GitHub account.
