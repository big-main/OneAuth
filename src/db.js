import Database from 'better-sqlite3';

// Opens (and migrates) the OneAuth database. Takes a path so tests can use a temp file.
export function openDb(file) {
  const db = new Database(file);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(`
    -- Dynamically registered OAuth clients (RFC 7591).
    CREATE TABLE IF NOT EXISTS clients (
      client_id     TEXT PRIMARY KEY,
      client_name   TEXT NOT NULL,
      redirect_uris TEXT NOT NULL,           -- JSON array
      created_at    TEXT DEFAULT CURRENT_TIMESTAMP
    );

    -- An in-flight /authorize request waiting for consent. Single use, short-lived.
    CREATE TABLE IF NOT EXISTS pending_auth (
      req_id         TEXT PRIMARY KEY,
      owner_id       TEXT,
      client_id      TEXT NOT NULL,
      redirect_uri   TEXT NOT NULL,
      code_challenge TEXT NOT NULL,
      state          TEXT,
      csrf           TEXT NOT NULL,
      expires_at     INTEGER NOT NULL
    );

    -- Server-side record of each GitHub connect round-trip. The random id is the
    -- OAuth "state" value; it is single use, so a forged or replayed callback fails.
    CREATE TABLE IF NOT EXISTS github_states (
      state      TEXT PRIMARY KEY,
      req_id     TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );

    -- Authorization codes issued after consent. Single use (deleted on redemption).
    CREATE TABLE IF NOT EXISTS auth_codes (
      code           TEXT PRIMARY KEY,
      owner_id      TEXT,
      client_id      TEXT NOT NULL,
      redirect_uri   TEXT NOT NULL,
      code_challenge TEXT NOT NULL,
      connectors     TEXT NOT NULL,          -- JSON array
      expires_at     INTEGER NOT NULL
    );

    -- OneAuth access tokens. Only the SHA-256 hash is stored, never the token.
    CREATE TABLE IF NOT EXISTS tokens (
      token_hash TEXT PRIMARY KEY,
      owner_id   TEXT,
      client_id  TEXT NOT NULL,
      connectors TEXT NOT NULL,              -- JSON array
      expires_at INTEGER NOT NULL
    );

    -- Provider credentials, encrypted at rest. Keyed by owner + connector.
    CREATE TABLE IF NOT EXISTS vault (
      owner_id          TEXT NOT NULL,
      connector         TEXT NOT NULL,
      access_token_enc  TEXT NOT NULL,
      created_at        TEXT DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (owner_id, connector)
    );

    -- Every tool call, for the owner to review.
    CREATE TABLE IF NOT EXISTS audit (
      id        INTEGER PRIMARY KEY AUTOINCREMENT,
      ts        INTEGER NOT NULL,
      owner_id  TEXT,
      client_id TEXT NOT NULL,
      tool      TEXT NOT NULL,
      ok        INTEGER NOT NULL,
      error     TEXT
    );
  `);

  // Backward-compatible additive migrations for databases created by earlier MVP versions.
  const ensureColumn = (table, column, definition) => {
    const columns = db.prepare(`PRAGMA table_info(${table})`).all();
    if (!columns.some((item) => item.name === column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  };
  ensureColumn('pending_auth', 'owner_id', 'TEXT');
  ensureColumn('auth_codes', 'owner_id', 'TEXT');
  ensureColumn('tokens', 'owner_id', 'TEXT');
  ensureColumn('audit', 'owner_id', 'TEXT');

  return db;
}
