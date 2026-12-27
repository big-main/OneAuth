# OneAuth

One account, one dashboard: every API, every API key, every secret, every authorized connection.


A working, minimal slice of the "OneAuth" idea: a **token vault + OAuth 2.1
authorization server that fronts one connector (GitHub)**, exposed as an MCP
server any MCP client (Claude, a coding agent, etc.) can connect to without
ever seeing the raw GitHub token.

This is deliberately **not** the 30-integration, 5-method, multi-phase build
described in the original plan. It is the smallest piece of that plan that
can be tested with real users this week, before any more time or money goes
into the bigger version. See `VALIDATION.md` for why.

## What it actually does

1. Implements MCP's OAuth 2.1 discovery (`/.well-known/oauth-authorization-server`,
   `/.well-known/oauth-protected-resource`) and dynamic client registration
   (`/register`) — so an MCP client can find and use it with zero manual
   developer-portal setup.
2. Runs a real (simplified) OAuth 2.1 authorization-code + PKCE flow.
3. On first connect, sends the user through GitHub's own OAuth flow, then
   **encrypts and vaults** the resulting GitHub access token (AES-256-GCM,
   `better-sqlite3` storage). The client only ever receives a OneAuth-issued
   token that is meaningless outside this server.
4. Exposes two MCP tools over a JSON-RPC `/mcp` endpoint — `github_whoami`
   and `github_list_repos` — gated on that OneAuth token. Each call decrypts
   the vaulted GitHub token in-process, calls the GitHub API, and returns
   only the result.

That's the whole "credential broker" pattern in miniature: **one vault,
one connector, one real OAuth flow, one real MCP server** — provable in an
afternoon instead of assumed across 30 platforms.

## Setup

```bash
npm install
cp .env.example .env
```

Fill in `.env`:
- Create a GitHub OAuth App at https://github.com/settings/developers
  - Authorization callback URL: `http://localhost:8787/connect/github/callback`
- Generate `VAULT_SECRET`:
  ```bash
  node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
  ```

```bash
npm start
```

## Trying it

- `GET /.well-known/oauth-authorization-server` — discovery metadata.
- `POST /register` with `{"client_name": "...", "redirect_uris": ["..."]}` —
  register a client (this is what an MCP client does automatically).
- Point any MCP-client-with-OAuth-support at `http://localhost:8787/mcp`
  and it should walk the whole flow itself: discover → register → authorize
  (you'll see a "Connect GitHub" page) → token → call `tools/list` and
  `tools/call`.
- For local testing without a real MCP client, drive the flow by hand with
  curl (see the commented example in `src/server.js`'s route handlers for
  the exact request shapes).

## What's deliberately NOT here (yet)

- Real user accounts/login (there's a single hardcoded `demo-user`).
- More than one connector.
- Refresh tokens, token revocation UI, audit logs, rate limits, teams/orgs.
- Production secrets handling (this uses a local `.env` + SQLite file).

None of that is hard — it's all additive once (if) real usage shows the
core loop is worth building out. See `VALIDATION.md` and `PLAN.md`.
