import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { openDb } from '../src/db.js';
import { createApp } from '../src/app.js';
import { installConsentSession } from '../src/consent-session.js';
import { randomId, sha256base64url } from '../src/crypto.js';

process.env.VAULT_SECRET = 'test-vault-secret-that-is-long-enough-0123456789';

let server;
let base;
let db;
let dbFile;

before(async () => {
  dbFile = path.join(os.tmpdir(), `oneauth-consent-${randomId(6)}.db`);
  db = openDb(dbFile);
  const app = createApp({ db, baseUrl: () => base });
  installConsentSession(app, db, () => base);
  server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server?.close();
  db?.close();
  for (const file of [dbFile, `${dbFile}-wal`, `${dbFile}-shm`]) fs.rmSync(file, { force: true });
});

test('consent is bound to the browser that received the authorize redirect', async () => {
  const redirectUri = 'http://localhost:9999/cb';
  const verifier = randomId(40);
  const challenge = sha256base64url(verifier);
  const registration = await fetch(`${base}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'Browser Binding Test', redirect_uris: [redirectUri] })
  });
  const { client_id: clientId } = await registration.json();

  const query = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'browser-binding'
  });
  const authorize = await fetch(`${base}/authorize?${query}`, { redirect: 'manual' });
  assert.equal(authorize.status, 302);
  const cookieHeader = authorize.headers.get('set-cookie');
  assert.ok(cookieHeader, 'authorize must issue a consent-session cookie');
  const cookie = cookieHeader.split(';')[0];
  const consentUrl = new URL(authorize.headers.get('location'), base);

  const noCookie = await fetch(new URL(`/consent?req=${consentUrl.searchParams.get('req')}`, base));
  assert.equal(noCookie.status, 403, 'a different browser must not view the consent request');

  const wrongCookie = await fetch(new URL(`/consent?req=${consentUrl.searchParams.get('req')}`, base), {
    headers: { cookie: cookie.replace(/=.*/, '=attacker-controlled') }
  });
  assert.equal(wrongCookie.status, 403, 'a forged cookie must be rejected');

  const sameBrowser = await fetch(consentUrl, { headers: { cookie } });
  assert.equal(sameBrowser.status, 200, 'the initiating browser can continue consent');
  assert.match(await sameBrowser.text(), /Connect GitHub/);
});
