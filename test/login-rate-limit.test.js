import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import Database from 'better-sqlite3';
import { installOwnerAuth } from '../src/auth.js';

test('owner login throttles repeated failures and clears the counter after success', async () => {
  const db = new Database(':memory:');
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  installOwnerAuth(app, db, () => 'http://localhost');
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  const submit = (email, password) => fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base },
    body: new URLSearchParams({ email, password }),
    redirect: 'manual'
  });

  try {
    const registration = await fetch(`${base}/account/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base },
      body: new URLSearchParams({
        email: 'ratelimit@example.com',
        password: 'correct-horse-battery-staple'
      }),
      redirect: 'manual'
    });
    assert.equal(registration.status, 302);

    assert.equal((await submit('ratelimit@example.com', 'wrong-password')).status, 401);
    assert.equal((await submit('ratelimit@example.com', 'wrong-password')).status, 401);
    const successfulLogin = await submit('ratelimit@example.com', 'correct-horse-battery-staple');
    assert.equal(successfulLogin.status, 302);
    assert.equal(db.prepare('SELECT COUNT(*) AS count FROM login_attempts').get().count, 0);

    for (let i = 0; i < 5; i++) {
      assert.equal((await submit('ratelimit@example.com', 'wrong-password')).status, 401);
    }
    const blocked = await submit('ratelimit@example.com', 'correct-horse-battery-staple');
    assert.equal(blocked.status, 429);
    assert.ok(Number(blocked.headers.get('retry-after')) > 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    db.close();
  }
});
