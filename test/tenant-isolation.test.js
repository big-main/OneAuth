import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { openDb } from '../src/db.js';
import { createApp } from '../src/app.js';
import { installOwnerAuth } from '../src/auth.js';

const challengeFor = (verifier) =>
  crypto.createHash('sha256').update(verifier).digest('base64url');

test('pending OAuth consent requests are isolated between owner accounts', async () => {
  const db = openDb(':memory:');
  const app = createApp({ db, baseUrl: () => base, ownerId: 'legacy-owner' });
  let base = 'http://127.0.0.1';
  installOwnerAuth(app, db, () => base);
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;

  const postForm = (path, values, cookie) => fetch(`${base}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      origin: base,
      ...(cookie ? { cookie } : {})
    },
    body: new URLSearchParams(values),
    redirect: 'manual'
  });

  const registerOwner = async (email) => {
    const response = await postForm('/account/register', {
      email,
      password: 'correct-horse-battery-staple'
    });
    assert.equal(response.status, 302);
    return response.headers.get('set-cookie').split(';')[0];
  };

  try {
    const ownerACookie = await registerOwner('owner-a@example.com');
    const ownerBCookie = await registerOwner('owner-b@example.com');

    const clientResponse = await fetch(`${base}/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Tenant isolation test client',
        redirect_uris: ['http://localhost/callback']
      })
    });
    assert.equal(clientResponse.status, 201);
    const client = await clientResponse.json();

    const verifier = 'a'.repeat(64);
    const authorizeUrl = new URL('/authorize', base);
    authorizeUrl.searchParams.set('client_id', client.client_id);
    authorizeUrl.searchParams.set('redirect_uri', 'http://localhost/callback');
    authorizeUrl.searchParams.set('code_challenge', challengeFor(verifier));
    authorizeUrl.searchParams.set('code_challenge_method', 'S256');
    authorizeUrl.searchParams.set('state', 'tenant-test');

    const ownerARequest = await fetch(authorizeUrl, {
      headers: { cookie: ownerACookie },
      redirect: 'manual'
    });
    assert.equal(ownerARequest.status, 302);
    const consentPath = ownerARequest.headers.get('location');
    assert.match(consentPath, /^\/consent\?req=/);
    const reqId = new URL(consentPath, base).searchParams.get('req');

    const pending = db.prepare('SELECT owner_id, csrf FROM pending_auth WHERE req_id = ?').get(reqId);
    assert.ok(pending?.owner_id);
    const ownerA = db.prepare('SELECT user_id FROM users WHERE email = ?').get('owner-a@example.com');
    const ownerB = db.prepare('SELECT user_id FROM users WHERE email = ?').get('owner-b@example.com');
    assert.equal(pending.owner_id, ownerA.user_id);
    assert.notEqual(ownerA.user_id, ownerB.user_id);

    const ownerBConsent = await fetch(`${base}${consentPath}`, {
      headers: { cookie: ownerBCookie },
      redirect: 'manual'
    });
    assert.equal(ownerBConsent.status, 403);

    const ownerBDecision = await postForm('/consent/decision', {
      req: reqId,
      csrf: pending.csrf,
      decision: 'allow',
      tools: 'get_authenticated_user'
    }, ownerBCookie);
    assert.equal(ownerBDecision.status, 403);

    // The failed cross-tenant attempts must not consume or alter the owner's request.
    const stillPending = db.prepare('SELECT owner_id FROM pending_auth WHERE req_id = ?').get(reqId);
    assert.equal(stillPending.owner_id, ownerA.user_id);

    const ownerAConsent = await fetch(`${base}${consentPath}`, {
      headers: { cookie: ownerACookie },
      redirect: 'manual'
    });
    assert.equal(ownerAConsent.status, 200);
    assert.match(await ownerAConsent.text(), /Connect GitHub/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    db.close();
  }
});
