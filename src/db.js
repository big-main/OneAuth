import Database from 'better-sqlite3';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const db = new Database(path.join(__dirname, '..', 'oneauth.db'));

db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  -- The vault: one row per (user, connector). The raw provider token is
  -- encrypted at rest and NEVER returned to an MCP client directly.
  CREATE TABLE IF NOT EXISTS vault (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    connector TEXT NOT NULL,           -- e.g. 'github'
    access_token_enc TEXT NOT NULL,    -- encrypted provider access token
    scope TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, connector)
  );

  -- Dynamically registered MCP/OAuth clients (RFC 7591 style).
  CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT,
    redirect_uris TEXT NOT NULL,       -- JSON array
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  -- Short-lived authorization codes (PKCE).
  CREATE TABLE IF NOT EXISTS auth_codes (
    code TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    connectors TEXT NOT NULL,          -- JSON array of connector names granted
    expires_at INTEGER NOT NULL
  );

  -- OneAuth-issued access tokens handed to the MCP client. These are what
  -- the client sees; they are never a raw provider token.
  CREATE TABLE IF NOT EXISTS tokens (
    token TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    connectors TEXT NOT NULL,          -- JSON array of connector names this token may use
    expires_at INTEGER NOT NULL
  );
`);
