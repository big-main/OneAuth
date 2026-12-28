# ADR 0001: Durable PostgreSQL storage for hosted OneAuth

- Status: Accepted for implementation on the `oneauth` branch
- Date: 2026-12-27
- Scope: database architecture only; no hosting or production changes

## Context

OneAuth currently uses `better-sqlite3` directly in its application, owner-auth,
consent-session, and test code. The current persistence model includes users,
sessions, login attempts, OAuth clients, pending authorizations, provider OAuth
state, authorization codes, access-token hashes, encrypted provider credentials,
consent-browser sessions, and audit events.

The SQLite implementation uses synchronous prepared statements, positional
`?` parameters, `PRAGMA`, SQLite-specific upserts, `RETURNING`, and
`INSERT OR REPLACE`. Render Free web services have ephemeral filesystems, so a
local SQLite file is not durable across service restarts, deploys, or spin-down.
A PostgreSQL migration is therefore required before a hosted production launch.

## Decision

Use PostgreSQL as the durable hosted database and retain SQLite only as a
lightweight local/test adapter during the transition.

Do **not** attempt to make the existing synchronous `better-sqlite3` API look
like PostgreSQL. The PostgreSQL driver is asynchronous; hiding that difference
would create blocking behavior, unreliable transactions, or subtle race bugs.

Introduce an asynchronous storage boundary and migrate callers to await database
operations. Keep HTTP handlers and business logic independent of driver-specific
objects. Use a supported PostgreSQL driver with parameterized queries and
explicit transactions.

## Data model and invariants

The PostgreSQL schema must preserve these logical tables and constraints:

| Table | Required invariants |
|---|---|
| users | unique normalized email; password hash and salt; stable user ID |
| user_sessions | hashed opaque session token; user FK; expiry; cascade on user deletion |
| login_attempts | unique attempt key; atomic failure counter/window/lockout update |
| clients | unique client ID; registered redirect URI set |
| pending_auth | unique request ID; owner; client; PKCE challenge; expiry; one-time consumption |
| github_states | unique state; pending request; expiry; one-time consumption |
| auth_codes | unique code; owner/client/redirect/PKCE binding; expiry; one-time redemption |
| tokens | unique token hash; owner/client/grants; expiry; revocation |
| vault | unique owner + connector; encrypted provider credential only |
| consent_sessions | unique request ID; hashed browser secret; expiry; one-time cleanup |
| audit | append-only event ID, timestamp, owner, client, tool, outcome and safe error |

Security invariants:
- Never store raw OneAuth access tokens or raw consent/session secrets.
- Never return provider credentials to an MCP client.
- Every vault lookup and audit read is owner-scoped.
- Authorization codes, OAuth state and consent sessions are consumed atomically.
- Login failure counting and lockout decisions must be atomic across concurrent
  requests and across multiple application instances.
- All user-controlled values remain parameterized; never interpolate values into SQL.
- Keep the existing envelope/encryption boundary for provider credentials; database
  migration must not decrypt/re-encrypt or log credential values.

## Implementation sequence

1. Define an async repository contract around domain operations, not a generic
   synchronous `prepare()/get()/run()` compatibility shim.
2. Implement and test the PostgreSQL repository with versioned, transactional,
   repeatable migrations.
3. Refactor auth, consent, OAuth, token, vault, and audit flows to await the
   repository contract. Preserve atomic consume-and-return semantics.
4. Keep SQLite available only through an adapter implementing the same contract,
   if doing so does not compromise correctness. Otherwise migrate tests to
   PostgreSQL test containers or an isolated test database.
5. Run the complete suite against PostgreSQL, including parallel tests for
   login lockout, authorization-code replay, OAuth-state replay, consent replay,
   cross-tenant access, token revocation, and vault isolation.
6. Add migration status/health checks and document backup/restore and key-recovery
   requirements before any deployment.

## PostgreSQL-specific implementation notes

- Use `$1, $2, ...` placeholders.
- Use `BIGINT` for millisecond epoch timestamps during the first migration to
  avoid changing expiry semantics; convert to `TIMESTAMPTZ` only in a separately
  tested migration.
- Use `BIGSERIAL` or identity columns for audit IDs.
- Use `INSERT ... ON CONFLICT ... DO UPDATE` instead of SQLite
  `INSERT OR REPLACE`; replacement semantics can delete/recreate rows and
  affect foreign keys.
- Use explicit transactions for consume-and-return operations
  (`DELETE ... RETURNING`) and multi-step state changes.
- Use a transaction-safe atomic upsert for login attempts. Do not implement
  lockout as separate read-then-write queries.
- Keep JSON payloads as validated JSON/JSONB or text with explicit parsing;
  choose one representation consistently and test round trips.
- Set bounded pool size and connection timeouts; close the pool on shutdown.
- Apply migrations once under a database-level migration lock, not on every
  web request or independently on every replica.

## Rollout and rollback

- No production data exists to migrate until a live database is explicitly
  provisioned and verified. Do not create paid infrastructure as part of this ADR.
- Before production cutover, take and test a database backup and verify
  `VAULT_SECRET` recovery separately. A database backup without the matching
  encryption key is insufficient to recover provider credentials.
- Do not dual-write to SQLite and PostgreSQL. If a data migration becomes
  necessary, use a one-time, auditable export/import with row counts and
  integrity checks.
- Keep this work on the `oneauth` branch. Do not merge to `main`, change
  Render services, provision databases, or deploy without explicit approval.

## Acceptance criteria

- PostgreSQL is the production persistence path; no hosted production state
  depends on a local filesystem database.
- All existing behavioral/security tests pass against PostgreSQL.
- New concurrency and replay tests pass against PostgreSQL.
- Migrations are repeatable, versioned, transactional where supported, and
  observable.
- No secret values are emitted in logs, tests, migration output, or MCP results.
- Existing SQLite-based development remains usable if the SQLite adapter is kept.
