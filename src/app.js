import express from 'express';
import { encrypt, decrypt, sha256base64url, sha256hex, randomId } from './crypto.js';
import { connectors } from './connectors/github.js';

// Protocol versions this server speaks. If a client asks for one we don't know,
// we answer with the newest one we support (per the MCP lifecycle rules).
const SUPPORTED_PROTOCOLS = ['2025-06-18', '2025-11-25', '2026-07-28'];

const PENDING_TTL_MS = 10 * 60 * 1000; // consent must finish within 10 minutes
const CODE_TTL_MS = 2 * 60 * 1000; // authorization codes are short-lived
const TOKEN_TTL_MS = 60 * 60 * 1000; // OneAuth access tokens last 1 hour

const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// Redirect URIs must be https, or http on loopback (what local MCP clients use).
function isAllowedRedirectUri(uri) {
  try {
    const u = new URL(uri);
    if (u.protocol === 'https:') return true;
    return u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname);
  } catch {
    return false;
  }
}

function page(title, body) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title></head>
<body style="font-family: system-ui; max-width: 480px; margin: 80px auto; line-height: 1.5;">${body}</body></html>`;
}

/**
 * Builds the OneAuth Express app. `baseUrl` is a function so the public URL can be
 * known after the listener is bound (tests bind to an ephemeral port).
 */
export function createApp({ db, baseUrl, ownerId = 'owner', adminToken = null }) {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '100kb' }));
  app.use(express.urlencoded({ extended: false, limit: '100kb' }));

  const base = () => baseUrl();

  // Prepared statements, built once.
  const stmt = {
    getClient: db.prepare('SELECT * FROM clients WHERE client_id = ?'),
    insertClient: db.prepare('INSERT INTO clients (client_id, client_name, redirect_uris) VALUES (?, ?, ?)'),
    insertPending: db.prepare(
      'INSERT INTO pending_auth (req_id, owner_id, client_id, redirect_uri, code_challenge, state, csrf, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ),
    getPending: db.prepare('SELECT * FROM pending_auth WHERE req_id = ?'),
    deletePending: db.prepare('DELETE FROM pending_auth WHERE req_id = ?'),
    insertGhState: db.prepare('INSERT INTO github_states (state, req_id, expires_at) VALUES (?, ?, ?)'),
    takeGhState: db.prepare('DELETE FROM github_states WHERE state = ? RETURNING *'),
    insertCode: db.prepare(
      'INSERT INTO auth_codes (code, owner_id, client_id, redirect_uri, code_challenge, connectors, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ),
    takeCode: db.prepare('DELETE FROM auth_codes WHERE code = ? RETURNING *'),
    insertToken: db.prepare('INSERT INTO tokens (token_hash, owner_id, client_id, connectors, expires_at) VALUES (?, ?, ?, ?, ?)'),
    getToken: db.prepare('SELECT * FROM tokens WHERE token_hash = ?'),
    deleteToken: db.prepare('DELETE FROM tokens WHERE token_hash = ?'),
    getVault: db.prepare('SELECT * FROM vault WHERE owner_id = ? AND connector = ?'),
    upsertVault: db.prepare(
      `INSERT INTO vault (owner_id, connector, access_token_enc) VALUES (?, ?, ?)
       ON CONFLICT(owner_id, connector) DO UPDATE SET access_token_enc = excluded.access_token_enc`
    ),
    insertAudit: db.prepare('INSERT INTO audit (ts, owner_id, client_id, tool, ok, error) VALUES (?, ?, ?, ?, ?, ?)'),
    recentAudit: db.prepare('SELECT * FROM audit WHERE owner_id = ? ORDER BY id DESC LIMIT ?'),
  };

  const currentOwner = (req) => req.userId || ownerId;
  const isConnected = (owner, connector) => Boolean(stmt.getVault.get(owner, connector));

  // Loads a pending consent request, or null if it's unknown or expired.
  function livePending(reqId) {
    if (!reqId) return null;
    const row = stmt.getPending.get(String(reqId));
    if (!row || row.expires_at < Date.now()) return null;
    return row;
  }

  // Sends an OAuth error back to the client's redirect_uri (already validated).
  function redirectError(res, redirectUri, state, error, description) {
    const url = new URL(redirectUri);
    url.searchParams.set('error', error);
    if (description) url.searchParams.set('error_description', description);
    if (state) url.searchParams.set('state', state);
    return res.redirect(url.toString());
  }

  // -------------------------------------------------------------------
  // Discovery (RFC 9728 + RFC 8414)
  // -------------------------------------------------------------------

  app.get('/.well-known/oauth-protected-resource', (req, res) => {
    res.json({ resource: `${base()}/mcp`, authorization_servers: [base()] });
  });

  app.get('/.well-known/oauth-authorization-server', (req, res) => {
    res.json({
      issuer: base(),
      authorization_endpoint: `${base()}/authorize`,
      token_endpoint: `${base()}/token`,
      registration_endpoint: `${base()}/register`,
      revocation_endpoint: `${base()}/revoke`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none']
    });
  });

  // -------------------------------------------------------------------
  // Dynamic client registration (RFC 7591)
  // -------------------------------------------------------------------

  app.post('/register', (req, res) => {
    const { client_name, redirect_uris } = req.body || {};
    if (!Array.isArray(redirect_uris) || redirect_uris.length === 0 || redirect_uris.length > 10) {
      return res.status(400).json({ error: 'invalid_redirect_uri', error_description: 'redirect_uris must be 1-10 URIs' });
    }
    if (!redirect_uris.every((u) => typeof u === 'string' && isAllowedRedirectUri(u))) {
      return res.status(400).json({
        error: 'invalid_redirect_uri',
        error_description: 'redirect URIs must be https, or http on localhost'
      });
    }
    const name = String(client_name || 'unnamed-client').slice(0, 200);
    const clientId = randomId(24);
    stmt.insertClient.run(clientId, name, JSON.stringify(redirect_uris));
    res.status(201).json({
      client_id: clientId,
      client_name: name,
      redirect_uris,
      token_endpoint_auth_method: 'none'
    });
  });

  // -------------------------------------------------------------------
  // Authorize: never issues a code directly. It parks the request and sends
  // the owner to a consent screen, which is the only place a code is minted.
  // -------------------------------------------------------------------

  app.get('/authorize', (req, res) => {
    const { client_id, redirect_uri, code_challenge, code_challenge_method, state } = req.query;
    const client = stmt.getClient.get(String(client_id || ''));
    if (!client) return res.status(400).send(page('Error', '<p>Unknown client. Register it first.</p>'));

    // Never redirect anywhere the client didn't register.
    const registered = JSON.parse(client.redirect_uris);
    if (!registered.includes(redirect_uri)) {
      return res.status(400).send(page('Error', '<p>redirect_uri does not match the registered client.</p>'));
    }
    if (code_challenge_method !== 'S256' || !code_challenge) {
      return redirectError(res, String(redirect_uri), state, 'invalid_request', 'PKCE with S256 is required');
    }

    const reqId = randomId(32);
    stmt.insertPending.run(
      reqId,
      currentOwner(req),
      client.client_id,
      String(redirect_uri),
      String(code_challenge),
      state ? String(state) : null,
      randomId(32),
      Date.now() + PENDING_TTL_MS
    );
    res.redirect(`/consent?req=${encodeURIComponent(reqId)}`);
  });

  app.get('/consent', (req, res) => {
    const pending = livePending(req.query.req);
    if (!pending) {
      return res.status(400).send(page('Expired', '<p>This sign-in request expired. Start again from your app.</p>'));
    }
    if (pending.owner_id !== currentOwner(req)) return res.status(403).send(page('Forbidden', '<p>This request belongs to another account.</p>'));
    const client = stmt.getClient.get(pending.client_id);
    const name = esc(client.client_name);

    if (!isConnected(pending.owner_id, 'github')) {
      return res.send(
        page(
          'Connect an account',
          `<h2>Connect an account</h2>
           <p><b>${name}</b> wants to use your GitHub account through OneAuth.</p>
           <a href="/connect/github?req=${encodeURIComponent(pending.req_id)}"
              style="display:inline-block;padding:10px 16px;background:#111;color:#fff;border-radius:6px;text-decoration:none;">
              Connect GitHub</a>`
        )
      );
    }

    const availableTools = Object.entries(connectors).flatMap(([connectorName, connector]) =>
      Object.entries(connector.tools).map(([toolName, tool]) => ({
        name: toolName,
        connector: connectorName,
        description: tool.description
      }))
    );
    const toolChoices = availableTools.map((tool) =>
      `<label style="display:block;padding:10px;border:1px solid #ddd;border-radius:8px;margin:8px 0;">
         <input type="checkbox" name="tools" value="${esc(tool.name)}">
         <b>${esc(tool.name)}</b><br><small>${esc(tool.description)}</small>
       </label>`
    ).join('');

    res.send(
      page(
        'Allow access',
        `<h2>Choose what this agent can do</h2>
         <p><b>${name}</b> is requesting access through OneAuth. Nothing is selected by default.</p>
         <form method="post" action="/consent/decision">
           <input type="hidden" name="req" value="${esc(pending.req_id)}">
           <input type="hidden" name="csrf" value="${esc(pending.csrf)}">
           ${toolChoices}
           <div style="display:flex;gap:8px;margin-top:16px;">
             <button name="decision" value="allow" style="padding:10px 16px;">Allow selected tools</button>
             <button name="decision" value="deny" style="padding:10px 16px;">Deny</button>
           </div>
         </form>`
      )
    );
  });

  app.post('/consent/decision', (req, res) => {
    const { req: reqId, csrf, decision } = req.body || {};
    const submittedTools = req.body?.tools == null ? [] : Array.isArray(req.body.tools) ? req.body.tools : [req.body.tools];
    const pending = livePending(reqId);
    if (!pending) return res.status(400).send(page('Expired', '<p>This sign-in request expired.</p>'));
    if (pending.owner_id !== currentOwner(req)) return res.status(403).send(page('Forbidden', '<p>This request belongs to another account.</p>'));
    if (csrf !== pending.csrf) return res.status(400).send(page('Error', '<p>Invalid form submission.</p>'));

    // Single use: the request is consumed whatever the owner chose.
    stmt.deletePending.run(pending.req_id);

    if (decision !== 'allow') {
      return redirectError(res, pending.redirect_uri, pending.state, 'access_denied', 'The owner denied access');
    }
    if (!isConnected(pending.owner_id, 'github')) {
      return redirectError(res, pending.redirect_uri, pending.state, 'access_denied', 'No connected account');
    }

    const availableToolNames = new Set(
      Object.values(connectors).flatMap((connector) => Object.keys(connector.tools))
    );
    const selectedTools = [...new Set(submittedTools.map(String))];
    if (selectedTools.length === 0 || selectedTools.some((name) => !availableToolNames.has(name))) {
      return redirectError(res, pending.redirect_uri, pending.state, 'access_denied', 'No valid tools were approved');
    }

    const code = randomId(32);
    stmt.insertCode.run(
      code,
      pending.owner_id,
      pending.client_id,
      pending.redirect_uri,
      pending.code_challenge,
      JSON.stringify(selectedTools),
      Date.now() + CODE_TTL_MS
    );
    const url = new URL(pending.redirect_uri);
    url.searchParams.set('code', code);
    if (pending.state) url.searchParams.set('state', pending.state);
    res.redirect(url.toString());
  });

  // -------------------------------------------------------------------
  // GitHub connector OAuth. The state value is a server-side record,
  // so a callback can't be forged or replayed.
  // -------------------------------------------------------------------

  app.get('/connect/github', (req, res) => {
    const pending = livePending(req.query.req);
    if (!pending) return res.status(400).send(page('Expired', '<p>This sign-in request expired.</p>'));
    if (pending.owner_id !== currentOwner(req)) return res.status(403).send(page('Forbidden', '<p>This request belongs to another account.</p>'));
    if (!process.env.GITHUB_CLIENT_ID) {
      return res.status(500).send(page('Setup needed', '<p>GITHUB_CLIENT_ID is not configured.</p>'));
    }
    const state = randomId(24);
    stmt.insertGhState.run(state, pending.req_id, Date.now() + PENDING_TTL_MS);
    const authUrl = connectors.github.buildAuthUrl({
      clientId: process.env.GITHUB_CLIENT_ID,
      redirectUri: `${base()}/connect/github/callback`,
      state
    });
    res.redirect(authUrl);
  });

  app.get('/connect/github/callback', async (req, res) => {
    const { code, state, error } = req.query;
    if (error) return res.status(400).send(page('Error', `<p>GitHub returned an error: ${esc(error)}</p>`));

    // Consume the state (single use). Unknown, replayed or expired states are rejected.
    const ghState = stmt.takeGhState.get(String(state || ''));
    if (!ghState || ghState.expires_at < Date.now()) {
      return res.status(400).send(page('Error', '<p>Invalid or expired sign-in state. Start again.</p>'));
    }
    const pending = livePending(ghState.req_id);
    if (!pending) return res.status(400).send(page('Expired', '<p>This sign-in request expired.</p>'));
    if (pending.owner_id !== currentOwner(req)) return res.status(403).send(page('Forbidden', '<p>This request belongs to another account.</p>'));

    try {
      const token = await connectors.github.exchangeCode({
        clientId: process.env.GITHUB_CLIENT_ID,
        clientSecret: process.env.GITHUB_CLIENT_SECRET,
        code: String(code || ''),
        redirectUri: `${base()}/connect/github/callback`
      });
      stmt.upsertVault.run(pending.owner_id, 'github', encrypt(token));
    } catch (err) {
      return res.status(502).send(page('Error', '<p>GitHub sign-in failed. Try again.</p>'));
    }

    // Back to consent, which now offers Allow/Deny.
    res.redirect(`/consent?req=${encodeURIComponent(pending.req_id)}`);
  });

  // -------------------------------------------------------------------
  // Token endpoint (form-encoded, per OAuth 2.1)
  // -------------------------------------------------------------------

  function oauthError(res, status, error, description) {
    return res.status(status).json({ error, error_description: description });
  }

  app.post('/token', (req, res) => {
    const { grant_type, code, code_verifier, client_id, redirect_uri } = req.body || {};
    if (grant_type !== 'authorization_code') return oauthError(res, 400, 'unsupported_grant_type');

    // Atomic single use: the code is removed as it is read.
    const row = stmt.takeCode.get(String(code || ''));
    if (!row || row.expires_at < Date.now()) return oauthError(res, 400, 'invalid_grant', 'Code is invalid or expired');
    if (row.client_id !== client_id || row.redirect_uri !== redirect_uri) {
      return oauthError(res, 400, 'invalid_grant', 'Client or redirect_uri mismatch');
    }
    if (!code_verifier || sha256base64url(String(code_verifier)) !== row.code_challenge) {
      return oauthError(res, 400, 'invalid_grant', 'PKCE verification failed');
    }

    const accessToken = randomId(32);
    stmt.insertToken.run(sha256hex(accessToken), row.owner_id, row.client_id, row.connectors, Date.now() + TOKEN_TTL_MS);
    res.set('Cache-Control', 'no-store');
    res.json({ access_token: accessToken, token_type: 'Bearer', expires_in: TOKEN_TTL_MS / 1000 });
  });

  // RFC 7009 revocation: always 200, whether or not the token existed.
  app.post('/revoke', (req, res) => {
    if (req.body?.token) stmt.deleteToken.run(sha256hex(String(req.body.token)));
    res.status(200).end();
  });

  // -------------------------------------------------------------------
  // MCP endpoint (Streamable HTTP, JSON responses)
  // -------------------------------------------------------------------

  function requireToken(req, res, next) {
    const auth = req.headers.authorization || '';
    const raw = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    const row = raw && stmt.getToken.get(sha256hex(raw));
    if (!row || row.expires_at < Date.now()) {
      res.set('WWW-Authenticate', `Bearer resource_metadata="${base()}/.well-known/oauth-protected-resource"`);
      return res.status(401).json({ error: 'invalid_token' });
    }
    req.grant = { ownerId: row.owner_id || ownerId, clientId: row.client_id, tools: JSON.parse(row.connectors) };
    next();
  }

  const rpcError = (res, id, code, message) => res.json({ jsonrpc: '2.0', id, error: { code, message } });

  app.post('/mcp', requireToken, async (req, res) => {
    const { id = null, method, params } = req.body || {};
    if (typeof method !== 'string') return rpcError(res, id, -32600, 'Invalid Request');

    // Notifications carry no id and expect no body.
    if (method.startsWith('notifications/')) return res.status(202).end();

    const allTools = {};
    for (const [connectorName, connector] of Object.entries(connectors)) {
      for (const [toolName, tool] of Object.entries(connector.tools)) {
        allTools[toolName] = { connector: connectorName, ...tool };
      }
    }
    const grantedTools = new Set(req.grant.tools);

    if (method === 'initialize') {
      const asked = params?.protocolVersion;
      const version = SUPPORTED_PROTOCOLS.includes(asked) ? asked : SUPPORTED_PROTOCOLS.at(-1);
      return res.json({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: version,
          serverInfo: { name: 'oneauth', version: '0.2.0' },
          capabilities: { tools: { listChanged: false } }
        }
      });
    }

    if (method === 'tools/list') {
      return res.json({
        jsonrpc: '2.0',
        id,
        result: {
          tools: Object.entries(allTools).filter(([name]) => grantedTools.has(name)).map(([name, t]) => ({
            name,
            description: t.description,
            inputSchema: t.inputSchema
          }))
        }
      });
    }

    if (method === 'tools/call') {
      const name = params?.name;
      const tool = allTools[name];
      if (!tool) return rpcError(res, id, -32602, `Unknown tool: ${name}`);

      const log = (ok, error) => stmt.insertAudit.run(Date.now(), req.grant.ownerId, req.grant.clientId, name, ok ? 1 : 0, error || null);
      if (!grantedTools.has(name)) {
        log(false, 'permission_denied');
        return res.json({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: `Permission denied: this client was not granted ${name}.` }], isError: true }
        });
      }

      const vault = stmt.getVault.get(req.grant.ownerId, tool.connector);
      if (!vault) {
        log(false, 'no_credential');
        return res.json({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: `No connected ${tool.connector} account.` }], isError: true }
        });
      }

      try {
        const result = await tool.handler(decrypt(vault.access_token_enc), params?.arguments || {});
        log(true);
        return res.json({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }], isError: false }
        });
      } catch (err) {
        // Tool failures are reported inside the result (isError), not as protocol errors.
        log(false, err.message);
        return res.json({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: `Tool failed: ${err.message}` }], isError: true }
        });
      }
    }

    return rpcError(res, id, -32601, `Method not found: ${method}`);
  });

  // -------------------------------------------------------------------
  // Owner-only audit view. Disabled unless ADMIN_TOKEN is set.
  // -------------------------------------------------------------------

  app.get('/audit', (req, res) => {
    const auth = req.headers.authorization || '';
    if (!adminToken || auth !== `Bearer ${adminToken}`) return res.status(404).end();
    res.json(stmt.recentAudit.all(req.userId || ownerId, 100));
  });

  app.get('/', (req, res) => {
    res.type('text/plain').send('OneAuth is running. See README.md for setup.');
  });

  return app;
}
