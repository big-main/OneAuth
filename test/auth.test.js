import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import Database from 'better-sqlite3';
import { installOwnerAuth } from '../src/auth.js';

test('owner registration, login, session, and logout', async () => {
  const db = new Database(':memory:');
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json());
  let base;
  installOwnerAuth(app, db, () => base);
  app.get('/private', (req, res) => req.userId ? res.json({ userId: req.userId, email: req.userEmail }) : res.status(401).end());
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;

  try {
    const unauthenticated = await fetch(`${base}/authorize?client_id=not-real`, { redirect: 'manual' });
    assert.equal(unauthenticated.status, 302);
    assert.ok(unauthenticated.headers.get('location').includes('/login?next='));

    const missingOrigin = await fetch(`${base}/account/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ email: 'blocked@example.com', password: 'correct-horse-battery-staple' }),
      redirect: 'manual'
    });
    assert.equal(missingOrigin.status, 403);

    const wrongOrigin = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://attacker.example' },
      body: new URLSearchParams({ email: 'owner@example.com', password: 'anything' }),
      redirect: 'manual'
    });
    assert.equal(wrongOrigin.status, 403);

    const register = await fetch(`${base}/account/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base },
      body: new URLSearchParams({ email: 'owner@example.com', password: 'correct-horse-battery-staple', next: '/private' }),
      redirect: 'manual'
    });
    assert.equal(register.status, 302);
    const cookie = register.headers.get('set-cookie').split(';')[0];
    assert.ok(cookie.startsWith('oneauth_session='));

    const privatePage = await fetch(`${base}/private`, { headers: { cookie } });
    assert.equal(privatePage.status, 200);
    const identity = await privatePage.json();
    assert.ok(identity.userId);
    assert.equal(identity.email, 'owner@example.com');

    const duplicate = await fetch(`${base}/account/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base },
      body: new URLSearchParams({ email: 'OWNER@example.com', password: 'correct-horse-battery-staple' }),
      redirect: 'manual'
    });
    assert.equal(duplicate.status, 409);

    const badLogin = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base },
      body: new URLSearchParams({ email: 'owner@example.com', password: 'wrong-password' }),
      redirect: 'manual'
    });
    assert.equal(badLogin.status, 401);

    const login = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base },
      body: new URLSearchParams({ email: 'owner@example.com', password: 'correct-horse-battery-staple' }),
      redirect: 'manual'
    });
    assert.equal(login.status, 302);
    const loginCookie = login.headers.get('set-cookie').split(';')[0];
    assert.equal((await fetch(`${base}/private`, { headers: { cookie: loginCookie } })).status, 200);

    const logout = await fetch(`${base}/logout`, {
      method: 'POST',
      headers: { cookie: loginCookie, origin: base },
      redirect: 'manual'
    });
    assert.equal(logout.status, 302);
    assert.equal((await fetch(`${base}/private`, { headers: { cookie: loginCookie } })).status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    db.close();
  }
});
