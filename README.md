# OneAuth

One account, one dashboard: every API, every API key, every secret, every authorized connection.

OneAuth is a self-hosted OAuth 2.1 + MCP gateway. You connect your provider accounts once; MCP clients
(Claude, Cursor, a coding agent, your own scripts) connect to OneAuth and call tools. Provider tokens are
encrypted in a local vault and are never sent to the client.

Status: early MVP, one connector (GitHub), single owner. See `PLAN.md` and `VALIDATION.md`.

## What it does

- MCP OAuth 2.1 discovery (`/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`)
  and dynamic client registration (`/register`).
- Authorization code + PKCE (S256 only). Authorize never issues a code directly: the owner must click Allow on a consent page.
- The owner connects GitHub once. The provider token is encrypted with AES-256-GCM and stored in the vault.
- Client tokens are random, stored only as SHA-256 hashes, expire after 1 hour, and can be revoked (`/revoke`).
- MCP endpoint `/mcp` (Streamable HTTP, JSON responses): `initialize`, `tools/list`, `tools/call`.
- Every tool call is written to an audit log, viewable at `/audit` with `ADMIN_TOKEN`.
- Tool failures are returned as tool results with `isError: true`, per MCP.

## Security properties (tested)

- Redirect URIs must be registered; registration allows only https or loopback http.
- Consent is always required; deny returns `access_denied`.
- Consent form requires a per-request CSRF token.
- Authorization codes are single use and bound to client, redirect URI and PKCE verifier.
- Consent grants individual MCP tools, not an entire connector. Nothing is selected by default; unapproved tools are hidden from discovery and blocked if called directly.
- GitHub requests only `read:user`; repository listing is limited to public repositories.
- GitHub callback `state` is server-side and single use: forged or replayed callbacks fail.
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
| `OWNER_ID` | Owner identity for the vault (default `owner`). |
| `ADMIN_TOKEN` | Enables `/audit`. Unset disables it. |

## Tests

```bash
npm test
```

19 tests cover discovery, registration, PKCE, consent, per-tool grants, CSRF, code reuse, state replay, token hashing,
revocation and the MCP surface. The GitHub network calls are stubbed in tests.

## Known limits

- Single owner per instance. No multi-user accounts.
- One connector (GitHub). The connector requests only `read:user`; repository listing is public-only. Private repository access is intentionally not supported.
- No refresh tokens; OneAuth access tokens last 1 hour, then the client must re-authorize.
- The consent page is not bound to the browser that started the request. Anyone who has the consent URL can see it. Consent URLs expire after 10 minutes and are single use.
- Consent requires the owner to be present; there is no login screen yet.
- Verified against the official MCP TypeScript SDK client (protocol negotiation, `tools/list`, `tools/call`) with a seeded test credential, not a live GitHub account.
