import 'dotenv/config';
import express from 'express';
import { nanoid } from 'nanoid';
import { db } from './db.js';
import { encrypt, decrypt, sha256base64url } from './crypto.js';
import { connectors } from './connectors/github.js';

const BASE_URL = process.env.BASE_URL || 'http://localhost:8787';
const PORT = process.env.PORT || 8787;

const app = express();
app.use(express.json());

// ---------------------------------------------------------------------
// 1. MCP / OAuth 2.1 discovery (RFC 9728 Protected Resource Metadata +
//    RFC 8414 Authorization Server Metadata). This is the whole reason an
//    MCP client can find and use this server with zero manual config.
// ---------------------------------------------------------------------

app.get('/.well-known/oauth-protected-resource', (req, res) => {
  res.json({
    resource: `${BASE_URL}/mcp`,
    authorization_servers: [BASE_URL]
  });
});

app.get('/.well-known/oauth-authorization-server', (req, res) => {
  res.json({
    issuer: BASE_URL,
    authorization_endpoint: `${BASE_URL}/authorize`,
    token_endpoint: `${BASE_URL}/token`,
    registration_endpoint: `${BASE_URL}/register`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none']
  });
});

// ---------------------------------------------------------------------
// 2. Dynamic Client Registration (RFC 7591) — any MCP client (Claude,
//    a coding agent, etc.) can register itself at runtime, no dashboard.
// ---------------------------------------------------------------------

app.post('/register', (req, res) => {
  const { client_name, redirect_uris } = req.body || {};
  if (!Array.isArray(redirect_uris) || redirect_uris.length === 0) {
    return res.status(400).json({ error: 'invalid_client_metadata', error_description: 'redirect_uris required' });
  }
  const client_id = nanoid(24);
  db.prepare('INSERT INTO clients (client_id, client_name, redirect_uris) VALUES (?, ?, ?)').run(
    client_id,
    client_name || 'unnamed-client',
    JSON.stringify(redirect_uris)
  );
  res.status(201).json({ client_id, client_name, redirect_uris, token_endpoint_auth_method: 'none' });
});

// ---------------------------------------------------------------------
// 3. Authorize — human-facing consent screen. For this MVP: a single
//    "Connect GitHub" button, then back to the MCP client with a code.
//    (Real build: loop over every connector the user has vaulted.)
// ---------------------------------------------------------------------

app.get('/authorize', (req, res) => {
  const { client_id, redirect_uri, code_challenge, state } = req.query;
  const client = db.prepare('SELECT * FROM clients WHERE client_id = ?').get(client_id);
  if (!client) return res.status(400).send('Unknown client_id. Register first via /register.');
  if (!JSON.parse(client.redirect_uris).includes(redirect_uri)) {
    return res.status(400).send('redirect_uri does not match registered client.');
  }

  // Demo-only: a fixed demo user. Swap for real login before shipping.
  const userId = 'demo-user';
  db.prepare('INSERT OR IGNORE INTO users (id) VALUES (?)').run(userId);

  const hasGithub = db.prepare('SELECT 1 FROM vault WHERE user_id = ? AND connector = ?').get(userId, 'github');

  const payload = Buffer.from(
    JSON.stringify({ client_id, redirect_uri, code_challenge, state, userId })
  ).toString('base64url');

  if (!hasGithub) {
    return res.send(`
      <html><body style="font-family: system-ui; max-width: 480px; margin: 80px auto;">
        <h2>Connect an account</h2>
        <p><b>${client.client_name}</b> wants to access your GitHub data through OneAuth.</p>
        <a href="/connect/github?resume=${payload}"
           style="display:inline-block;padding:10px 16px;background:#111;color:#fff;
                  border-radius:6px;text-decoration:none;">Connect GitHub</a>
      </body></html>
    `);
  }

  return issueCodeAndRedirect(res, { client_id, redirect_uri, code_challenge, state, userId, connectors: ['github'] });
});

function issueCodeAndRedirect(res, { client_id, redirect_uri, code_challenge, state, userId, connectors: granted }) {
  const code = nanoid(32);
  db.prepare(
    `INSERT INTO auth_codes (code, client_id, user_id, redirect_uri, code_challenge, connectors, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(code, client_id, userId, redirect_uri, code_challenge, JSON.stringify(granted), Date.now() + 5 * 60 * 1000);

  const url = new URL(redirect_uri);
  url.searchParams.set('code', code);
  if (state) url.searchParams.set('state', state);
  res.redirect(url.toString());
}

// ---------------------------------------------------------------------
// 4. Connector OAuth dance (GitHub). On success the raw GitHub token is
//    encrypted and vaulted — it is never shown to the MCP client.
// ---------------------------------------------------------------------

app.get('/connect/github', (req, res) => {
  const { resume } = req.query;
  const state = nanoid(16);
  db.prepare('INSERT OR IGNORE INTO users (id) VALUES (?)').run('demo-user'); // ensure exists
  const authUrl = connectors.github.buildAuthUrl({
    clientId: process.env.GITHUB_CLIENT_ID,
    redirectUri: `${BASE_URL}/connect/github/callback`,
    state: `${state}:${resume}`
  });
  res.redirect(authUrl);
});

app.get('/connect/github/callback', async (req, res) => {
  const { code, state } = req.query;
  const [, resume] = String(state).split(':');
  const token = await connectors.github.exchangeCode({
    clientId: process.env.GITHUB_CLIENT_ID,
    clientSecret: process.env.GITHUB_CLIENT_SECRET,
    code,
    redirectUri: `${BASE_URL}/connect/github/callback`
  });

  const { client_id, redirect_uri, code_challenge, state: origState, userId } = JSON.parse(
    Buffer.from(resume, 'base64url').toString('utf8')
  );

  db.prepare(
    `INSERT INTO vault (id, user_id, connector, access_token_enc, scope)
     VALUES (?, ?, 'github', ?, ?)
     ON CONFLICT(user_id, connector) DO UPDATE SET access_token_enc = excluded.access_token_enc`
  ).run(nanoid(16), userId, encrypt(token), connectors.github.scope);

  issueCodeAndRedirect(res, {
    client_id,
    redirect_uri,
    code_challenge,
    state: origState,
    userId,
    connectors: ['github']
  });
});

// ---------------------------------------------------------------------
// 5. Token endpoint — exchanges the authorization code (+ PKCE verifier)
//    for a OneAuth access token. This token is what the MCP client holds;
//    it is meaningless outside this server.
// ---------------------------------------------------------------------

app.post('/token', (req, res) => {
  const { grant_type, code, code_verifier, client_id } = req.body || {};
  if (grant_type !== 'authorization_code') {
    return res.status(400).json({ error: 'unsupported_grant_type' });
  }
  const row = db.prepare('SELECT * FROM auth_codes WHERE code = ?').get(code);
  if (!row || row.expires_at < Date.now() || row.client_id !== client_id) {
    return res.status(400).json({ error: 'invalid_grant' });
  }
  if (sha256base64url(code_verifier) !== row.code_challenge) {
    return res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE verification failed' });
  }
  db.prepare('DELETE FROM auth_codes WHERE code = ?').run(code);

  const accessToken = nanoid(40);
  const expiresIn = 3600;
  db.prepare('INSERT INTO tokens (token, client_id, user_id, connectors, expires_at) VALUES (?, ?, ?, ?, ?)').run(
    accessToken,
    row.client_id,
    row.user_id,
    row.connectors,
    Date.now() + expiresIn * 1000
  );

  res.json({ access_token: accessToken, token_type: 'Bearer', expires_in: expiresIn });
});

// ---------------------------------------------------------------------
// 6. The MCP endpoint itself — a minimal JSON-RPC surface implementing
//    initialize / tools/list / tools/call, gated on a valid OneAuth token.
//    Every tool call looks up the caller's vaulted provider token,
//    decrypts it in-process, calls the provider API, and returns only
//    the result — the provider token itself never crosses this boundary.
// ---------------------------------------------------------------------

function requireToken(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  const row = token && db.prepare('SELECT * FROM tokens WHERE token = ?').get(token);
  if (!row || row.expires_at < Date.now()) {
    res.set('WWW-Authenticate', `Bearer resource_metadata="${BASE_URL}/.well-known/oauth-protected-resource"`);
    return res.status(401).json({ error: 'invalid_token' });
  }
  req.tokenRow = row;
  next();
}

app.post('/mcp', requireToken, async (req, res) => {
  const { id, method, params } = req.body || {};
  const granted = JSON.parse(req.tokenRow.connectors);

  const allTools = {};
  for (const name of granted) {
    const c = connectors[name];
    if (!c) continue;
    for (const [toolName, tool] of Object.entries(c.tools)) {
      allTools[toolName] = { connector: name, ...tool };
    }
  }

  try {
    if (method === 'initialize') {
      return res.json({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2026-07-28',
          serverInfo: { name: 'oneauth-mvp', version: '0.1.0' },
          capabilities: { tools: {} }
        }
      });
    }

    if (method === 'tools/list') {
      return res.json({
        jsonrpc: '2.0',
        id,
        result: {
          tools: Object.entries(allTools).map(([name, t]) => ({
            name,
            description: t.description,
            inputSchema: t.inputSchema
          }))
        }
      });
    }

    if (method === 'tools/call') {
      const { name, arguments: args } = params || {};
      const tool = allTools[name];
      if (!tool) {
        return res.json({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } });
      }
      const vaultRow = db
        .prepare('SELECT * FROM vault WHERE user_id = ? AND connector = ?')
        .get(req.tokenRow.user_id, tool.connector);
      if (!vaultRow) {
        return res.json({
          jsonrpc: '2.0',
          id,
          error: { code: -32000, message: `No vaulted credential for connector '${tool.connector}'` }
        });
      }
      const providerToken = decrypt(vaultRow.access_token_enc);
      const result = await tool.handler(providerToken, args);
      return res.json({
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] }
      });
    }

    return res.json({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown method: ${method}` } });
  } catch (err) {
    return res.json({ jsonrpc: '2.0', id, error: { code: -32000, message: err.message } });
  }
});

app.get('/', (req, res) => {
  res.send('OneAuth MVP is running. See README.md for setup.');
});

app.listen(PORT, () => {
  console.log(`OneAuth MVP listening on ${BASE_URL} (port ${PORT})`);
});
