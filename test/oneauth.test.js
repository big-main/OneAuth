import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { openDb } from '../src/db.js';
import { createApp } from '../src/app.js';
import { randomId, sha256base64url } from '../src/crypto.js';

// Test configuration. Set before the app reads it.
process.env.VAULT_SECRET = 'test-vault-secret-that-is-long-enough-0123456789';
process.env.GITHUB_CLIENT_ID = 'gh-test-client';
process.env.GITHUB_CLIENT_SECRET = 'gh-test-secret';
const ADMIN = 'admin-test-token';

// Fake GitHub: the token exchange and the user lookup are stubbed. Everything else is real network.
const realFetch = globalThis.fetch;
const githubCalls = { lastAuth: null };
globalThis.fetch = async (url, opts = {}) => {
  const u = String(url);
  if (u === 'https://github.com/login/oauth/access_token') {
    return new Response(JSON.stringify({ access_token: 'gho_fake_provider_token' }), {
      headers: { 'content-type': 'application/json' }
    });
  }
  if (u === 'https://api.github.com/user') {
    githubCalls.lastAuth = opts.headers?.Authorization;
    return Response.json({ login: 'octocat', name: 'Octo Cat', html_url: 'https://github.com/octocat' });
  }
  if (u.startsWith('https://api.github.com/users/octocat/repos?type=public')) {
    return Response.json([{ full_name: 'octocat/hello-world', updated_at: '2026-12-01T00:00:00Z', html_url: 'https://github.com/octocat/hello-world' }]);
  }
  return realFetch(url, opts);
};

let server, base, db, dbFile;

before(async () => {
  dbFile = path.join(os.tmpdir(), `oneauth-test-${randomId(6)}.db`);
  db = openDb(dbFile);
  const app = createApp({ db, baseUrl: () => base, ownerId: 'owner', adminToken: ADMIN });
  server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server?.close();
  db?.close();
  for (const f of [dbFile, `${dbFile}-wal`, `${dbFile}-shm`]) fs.rmSync(f, { force: true });
  globalThis.fetch = realFetch;
});

const noRedirect = { redirect: 'manual' };

async function register(name = 'Test Client', redirectUri = 'http://localhost:9999/cb') {
  const r = await fetch(`${base}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: name, redirect_uris: [redirectUri] })
  });
  assert.equal(r.status, 201);
  return (await r.json()).client_id;
}

function pkce() {
  const verifier = randomId(40);
  return { verifier, challenge: sha256base64url(verifier) };
}

// Runs /authorize -> consent -> decision and returns the code, or the error redirect.
async function authorize({ clientId, redirectUri = 'http://localhost:9999/cb', challenge, state = 'st-1', method = 'S256' }) {
  const q = new URLSearchParams({ client_id: clientId, redirect_uri: redirectUri, state, code_challenge: challenge, code_challenge_method: method });
  const r1 = await fetch(`${base}/authorize?${q}`, noRedirect);
  assert.equal(r1.status, 302);
  const consentLoc = r1.headers.get('location');
  assert.match(consentLoc, /^\/consent\?req=/, 'authorize must go to consent, never straight to a code');
  const reqId = new URL(consentLoc, base).searchParams.get('req');

  // The csrf field only appears once GitHub is connected; callers that need it check it.
  const page = await (await fetch(`${base}/consent?req=${reqId}`)).text();
  const csrf = page.match(/name="csrf" value="([^"]+)"/)?.[1];
  return { reqId, csrf, page };
}

async function decide({ reqId, csrf, decision = 'allow', tools = ['github_whoami', 'github_list_repos'] }) {
  const body = new URLSearchParams({ req: reqId, csrf, decision });
  for (const tool of tools) body.append('tools', tool);
  return fetch(`${base}/consent/decision`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body,
    ...noRedirect
  });
}

async function getCode(opts) {
  const { reqId, csrf } = await authorize(opts);
  assert.ok(csrf, 'consent page must include a csrf token when GitHub is connected');
  const r = await decide({ reqId, csrf });
  assert.equal(r.status, 302);
  const loc = new URL(r.headers.get('location'));
  return { code: loc.searchParams.get('code'), state: loc.searchParams.get('state'), loc };
}

async function exchange({ code, verifier, clientId, redirectUri = 'http://localhost:9999/cb' }) {
  return fetch(`${base}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: clientId, redirect_uri: redirectUri })
  });
}

async function mcp(token, body) {
  return fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify(body)
  });
}

// Connect GitHub once for the owner. Used by the tests that need a vaulted account.
async function connectGithub(clientId) {
  const q = new URLSearchParams({ client_id: clientId, redirect_uri: 'http://localhost:9999/cb', state: 'c', code_challenge: pkce().challenge, code_challenge_method: 'S256' });
  const first = await fetch(`${base}/authorize?${q}`, noRedirect);
  const reqId = new URL(first.headers.get('location'), base).searchParams.get('req');
  const r = await fetch(`${base}/connect/github?req=${reqId}`, noRedirect);
  assert.equal(r.status, 302);
  const authUrl = new URL(r.headers.get('location'));
  assert.equal(authUrl.searchParams.get('scope'), 'read:user', 'GitHub OAuth must request only profile scope');
  const ghState = authUrl.searchParams.get('state');
  const cb = await fetch(`${base}/connect/github/callback?code=gh-code&state=${ghState}`, noRedirect);
  assert.equal(cb.status, 302);
  assert.match(cb.headers.get('location'), /^\/consent\?req=/);
}

test('discovery advertises PKCE S256 and the MCP endpoints', async () => {
  const meta = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();
  assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
  assert.ok(meta.registration_endpoint.endsWith('/register'));
  const pr = await (await fetch(`${base}/.well-known/oauth-protected-resource`)).json();
  assert.equal(pr.resource, `${base}/mcp`);
});

test('registration rejects non-https, non-loopback redirect URIs', async () => {
  const r = await fetch(`${base}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'x', redirect_uris: ['http://evil.example/cb'] })
  });
  assert.equal(r.status, 400);
});

test('client name is escaped on the consent page (no HTML injection)', async () => {
  const clientId = await register('<img src=x onerror=alert(1)>');
  const { page } = await authorize({ clientId, challenge: pkce().challenge });
  assert.ok(!page.includes('<img src=x'), 'raw client name must not appear');
  assert.ok(page.includes('&lt;img src=x'));
});

test('authorize refuses an unregistered redirect_uri (no redirect to attacker)', async () => {
  const clientId = await register();
  const q = new URLSearchParams({ client_id: clientId, redirect_uri: 'http://localhost:6666/steal', state: 's', code_challenge: pkce().challenge, code_challenge_method: 'S256' });
  const r = await fetch(`${base}/authorize?${q}`, noRedirect);
  assert.equal(r.status, 400);
  assert.equal(r.headers.get('location'), null);
});

test('authorize requires PKCE S256', async () => {
  const clientId = await register();
  const q = new URLSearchParams({ client_id: clientId, redirect_uri: 'http://localhost:9999/cb', state: 'abc', code_challenge: 'x', code_challenge_method: 'plain' });
  const r = await fetch(`${base}/authorize?${q}`, noRedirect);
  assert.equal(r.status, 302);
  assert.match(r.headers.get('location'), /error=invalid_request/);
});

test('full flow: connect GitHub, consent, token, and MCP tool call', async () => {
  const clientId = await register('Full Flow Client');
  const { verifier, challenge } = pkce();

  await connectGithub(clientId);

  const { code, state, loc } = await getCode({ clientId, challenge, state: 'st-full' });
  assert.ok(code, 'consent must yield a code');
  assert.equal(state, 'st-full');
  assert.equal(loc.origin + loc.pathname, 'http://localhost:9999/cb');

  const tok = await exchange({ code, verifier, clientId });
  assert.equal(tok.status, 200);
  const { access_token: token } = await tok.json();
  assert.ok(token);

  const init = await mcp(token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
  const initBody = await init.json();
  assert.equal(initBody.result.protocolVersion, '2025-06-18');

  const note = await mcp(token, { jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(note.status, 202);

  const list = await (await mcp(token, { jsonrpc: '2.0', id: 2, method: 'tools/list' })).json();
  const names = list.result.tools.map((t) => t.name);
  assert.ok(names.includes('github_whoami'));

  const call = await (await mcp(token, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'github_whoami', arguments: {} } })).json();
  assert.equal(call.result.isError, false);
  assert.match(call.result.content[0].text, /octocat/);
  assert.equal(githubCalls.lastAuth, 'Bearer gho_fake_provider_token', 'provider token used server-side');
  assert.ok(!JSON.stringify(call).includes('gho_fake_provider_token'), 'provider token never returned to client');

  const repos = await (await mcp(token, { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'github_list_repos', arguments: {} } })).json();
  assert.equal(repos.result.isError, false);
  assert.ok(repos.result.content[0].text.includes('octocat/hello-world'));

  const audit = await (await fetch(`${base}/audit`, { headers: { authorization: `Bearer ${ADMIN}` } })).json();
  assert.ok(audit.some((row) => row.tool === 'github_whoami' && row.ok === 1));
});


test('per-tool consent limits discovery and blocks ungranted operations', async () => {
  const clientId = await register('Least Privilege Client');
  const { verifier, challenge } = pkce();
  await connectGithub(clientId);
  const { code } = await getCode({ clientId, challenge });
  const tokenResponse = await exchange({ code, verifier, clientId });
  const { access_token: token } = await tokenResponse.json();

  const listed = await (await mcp(token, { jsonrpc: '2.0', id: 1, method: 'tools/list' })).json();
  const names = listed.result.tools.map((tool) => tool.name);
  assert.deepEqual(names, ['github_list_repos', 'github_whoami']);

  const limitedClient = await register('Profile Only Client');
  const { verifier: verifier2, challenge: challenge2 } = pkce();
  const auth = await authorize({ clientId: limitedClient, challenge: challenge2 });
  const decision = await decide({ reqId: auth.reqId, csrf: auth.csrf, tools: ['github_whoami'] });
  assert.equal(decision.status, 302);
  const code2 = new URL(decision.headers.get('location'), base).searchParams.get('code');
  const token2 = (await (await exchange({ code: code2, verifier: verifier2, clientId: limitedClient })).json()).access_token;

  const limitedList = await (await mcp(token2, { jsonrpc: '2.0', id: 2, method: 'tools/list' })).json();
  assert.deepEqual(limitedList.result.tools.map((tool) => tool.name), ['github_whoami']);

  const denied = await (await mcp(token2, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'github_list_repos', arguments: {} } })).json();
  assert.equal(denied.result.isError, true);
  assert.match(denied.result.content[0].text, /Permission denied/);
});

test('consent is required even when GitHub is already connected (no silent code)', async () => {
  const clientId = await register('Silent Check');
  const { challenge } = pkce();
  const q = new URLSearchParams({ client_id: clientId, redirect_uri: 'http://localhost:9999/cb', state: 's', code_challenge: challenge, code_challenge_method: 'S256' });
  const r = await fetch(`${base}/authorize?${q}`, noRedirect);
  assert.match(r.headers.get('location'), /^\/consent\?req=/);
});

test('deny returns access_denied and no code', async () => {
  const clientId = await register();
  const { reqId, csrf } = await authorize({ clientId, challenge: pkce().challenge, state: 'deny-st' });
  const r = await decide({ reqId, csrf, decision: 'deny' });
  const loc = new URL(r.headers.get('location'));
  assert.equal(loc.searchParams.get('error'), 'access_denied');
  assert.equal(loc.searchParams.get('code'), null);
});

test('consent decision rejects a wrong csrf token', async () => {
  const clientId = await register();
  const { reqId } = await authorize({ clientId, challenge: pkce().challenge });
  const r = await decide({ reqId, csrf: 'forged' });
  assert.equal(r.status, 400);
});

test('authorization code is single use', async () => {
  const clientId = await register();
  const { verifier, challenge } = pkce();
  const { code } = await getCode({ clientId, challenge });
  assert.equal((await exchange({ code, verifier, clientId })).status, 200);
  assert.equal((await exchange({ code, verifier, clientId })).status, 400, 'second redemption must fail');
});

test('wrong PKCE verifier is rejected', async () => {
  const clientId = await register();
  const { challenge } = pkce();
  const { code } = await getCode({ clientId, challenge });
  const r = await exchange({ code, verifier: 'not-the-right-verifier-0000000000000000000', clientId });
  assert.equal(r.status, 400);
});

test('forged or replayed GitHub callback state is rejected', async () => {
  const r = await fetch(`${base}/connect/github/callback?code=anything&state=forged-state`, noRedirect);
  assert.equal(r.status, 400);
});

test('GitHub state is single use', async () => {
  const clientId = await register();
  const { reqId } = await authorize({ clientId, challenge: pkce().challenge });
  const r = await fetch(`${base}/connect/github?req=${reqId}`, noRedirect);
  const ghState = new URL(r.headers.get('location')).searchParams.get('state');
  assert.equal((await fetch(`${base}/connect/github/callback?code=c&state=${ghState}`, noRedirect)).status, 302);
  assert.equal((await fetch(`${base}/connect/github/callback?code=c&state=${ghState}`, noRedirect)).status, 400, 'replay must fail');
});

test('MCP rejects a missing or unknown token', async () => {
  const r = await fetch(`${base}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
  assert.equal(r.status, 401);
  assert.match(r.headers.get('www-authenticate'), /resource_metadata=/);
  assert.equal((await mcp('not-a-real-token', { jsonrpc: '2.0', id: 1, method: 'tools/list' })).status, 401);
});

test('revoked token stops working', async () => {
  const clientId = await register();
  const { verifier, challenge } = pkce();
  const { code } = await getCode({ clientId, challenge });
  const { access_token: token } = await (await exchange({ code, verifier, clientId })).json();
  assert.equal((await mcp(token, { jsonrpc: '2.0', id: 1, method: 'tools/list' })).status, 200);
  await fetch(`${base}/revoke`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token }) });
  assert.equal((await mcp(token, { jsonrpc: '2.0', id: 2, method: 'tools/list' })).status, 401);
});

test('tokens are stored hashed, not in plaintext', async () => {
  const clientId = await register();
  const { verifier, challenge } = pkce();
  const { code } = await getCode({ clientId, challenge });
  const { access_token: token } = await (await exchange({ code, verifier, clientId })).json();
  const stored = db.prepare('SELECT token_hash FROM tokens').all().map((r) => r.token_hash);
  assert.ok(!stored.includes(token));
  assert.ok(stored.length > 0);
});

test('/audit is hidden without the admin token', async () => {
  assert.equal((await fetch(`${base}/audit`)).status, 404);
  assert.equal((await fetch(`${base}/audit`, { headers: { authorization: 'Bearer wrong' } })).status, 404);
});

test('unknown protocol version gets the newest supported version back', async () => {
  const clientId = await register();
  const { verifier, challenge } = pkce();
  const { code } = await getCode({ clientId, challenge });
  const { access_token: token } = await (await exchange({ code, verifier, clientId })).json();
  const r = await (await mcp(token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '1999-01-01' } })).json();
  assert.equal(r.result.protocolVersion, '2026-07-28');
});
