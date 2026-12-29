import crypto from 'node:crypto';

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 5;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const DUMMY_SALT = 'oneauth-dummy-salt-v1';
const COOKIE = 'oneauth_session';

function hash(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function passwordHash(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[c]);
}

function page(title, body) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title></head><body style="font-family:system-ui;max-width:440px;margin:64px auto;padding:0 18px;line-height:1.5"><h1>${escapeHtml(title)}</h1>${body}</body></html>`;
}

function safeNext(value) {
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//') && !value.includes('\\')
    ? value
    : '/';
}

function rejectCrossOrigin(req, res, baseUrl) {
  const expectedOrigin = new URL(baseUrl()).origin;
  const suppliedOrigin = req.headers.origin;
  const suppliedReferer = req.headers.referer;
  // Browser form POSTs must prove their source. Missing Origin is not a pass.
  try {
    if (suppliedOrigin) {
      if (new URL(suppliedOrigin).origin === expectedOrigin) return false;
    } else if (suppliedReferer) {
      if (new URL(suppliedReferer).origin === expectedOrigin) return false;
    }
  } catch {}
  res.status(403).type('text').send('Request origin could not be verified.');
  return true;
}

function cookieValue(header) {
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i >= 0 && part.slice(0, i).trim() === COOKIE) {
      try { return decodeURIComponent(part.slice(i + 1).trim()); } catch { return null; }
    }
  }
  return null;
}

export function installOwnerAuth(app, db, baseUrl) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      user_id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS user_sessions (
      session_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id);
    CREATE TABLE IF NOT EXISTS login_attempts (
      attempt_key TEXT PRIMARY KEY,
      window_started_at INTEGER NOT NULL,
      failures INTEGER NOT NULL,
      locked_until INTEGER NOT NULL DEFAULT 0
    );
  `);

  const bySession = db.prepare('SELECT user_id, expires_at FROM user_sessions WHERE session_hash = ?');
  const createSession = db.prepare('INSERT INTO user_sessions (session_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)');
  const deleteSession = db.prepare('DELETE FROM user_sessions WHERE session_hash = ?');
  const getUser = db.prepare('SELECT user_id, email, password_hash, password_salt FROM users WHERE email = ? COLLATE NOCASE');
  const createUser = db.prepare('INSERT INTO users (user_id, email, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?, ?)');
  const getLoginAttempt = db.prepare('SELECT window_started_at, failures, locked_until FROM login_attempts WHERE attempt_key = ?');
  const saveLoginAttempt = db.prepare(`INSERT INTO login_attempts (attempt_key, window_started_at, failures, locked_until)
    VALUES (?, ?, ?, ?) ON CONFLICT(attempt_key) DO UPDATE SET
    window_started_at = excluded.window_started_at,
    failures = excluded.failures,
    locked_until = excluded.locked_until`);
  const clearLoginAttempt = db.prepare('DELETE FROM login_attempts WHERE attempt_key = ?');

  const originalHandle = app.handle;
  app.handle = function ownerAuthHandle(req, res, done) {
    const path = new URL(req.url, 'http://localhost').pathname;
    const raw = cookieValue(req.headers.cookie);
    req.userId = null;
    req.userEmail = null;

    if (raw) {
      const digest = hash(raw);
      const session = bySession.get(digest);
      if (session && session.expires_at > Date.now()) {
        req.userId = session.user_id;
        req.userEmail = db.prepare('SELECT email FROM users WHERE user_id = ?').get(session.user_id)?.email || null;
      } else if (session) {
        deleteSession.run(digest);
      }
    }

    const protectedPath =
      (req.method === 'GET' && ['/authorize', '/consent', '/connect/github', '/connect/github/callback'].includes(path)) ||
      (req.method === 'POST' && path === '/consent/decision');

    if (protectedPath && !req.userId) {
      const next = safeNext(req.url);
      res.statusCode = 302;
      res.setHeader('Location', `/login?next=${encodeURIComponent(next)}`);
      return res.end();
    }

    return originalHandle.call(this, req, res, done);
  };

  app.get('/login', (req, res) => {
    if (req.userId) return res.redirect(safeNext(req.query.next));
    const next = safeNext(req.query.next);
    res.type('html').send(page('Sign in', `
      <form method="post" action="/login">
        <input type="hidden" name="next" value="${escapeHtml(next)}">
        <label>Email<br><input name="email" type="email" autocomplete="email" required></label><br><br>
        <label>Password<br><input name="password" type="password" autocomplete="current-password" required></label><br><br>
        <button type="submit">Sign in</button>
      </form><p><a href="/account/register?next=${encodeURIComponent(next)}">Create an account</a></p>
    `));
  });

  app.post('/login', (req, res) => {
    if (rejectCrossOrigin(req, res, baseUrl)) return;
    const { email, password } = req.body || {};
    const normalized = String(email || '').trim().toLowerCase();
    const remoteAddress = req.socket?.remoteAddress || 'unknown';
    const attemptKey = hash(`${normalized}\\0${remoteAddress}`);
    const now = Date.now();
    const previous = getLoginAttempt.get(attemptKey);

    if (previous?.locked_until > now) {
      res.set('Retry-After', String(Math.ceil((previous.locked_until - now) / 1000)));
      return res.status(429).type('html').send(page('Try again later', '<p>Too many unsuccessful sign-in attempts. Wait before trying again.</p>'));
    }

    const user = getUser.get(normalized);
    const suppliedPassword = typeof password === 'string' ? password : '';
    const expectedHash = user?.password_hash || passwordHash('invalid-password-placeholder', DUMMY_SALT);
    const salt = user?.password_salt || DUMMY_SALT;
    const validPassword = safeEqual(passwordHash(suppliedPassword, salt), expectedHash);

    if (!user || !validPassword) {
      const inWindow = previous && now - previous.window_started_at < LOGIN_WINDOW_MS;
      const failures = inWindow ? previous.failures + 1 : 1;
      const windowStartedAt = inWindow ? previous.window_started_at : now;
      const lockedUntil = failures >= LOGIN_MAX_FAILURES ? now + LOGIN_LOCK_MS : 0;
      saveLoginAttempt.run(attemptKey, windowStartedAt, failures, lockedUntil);
      return res.status(401).type('html').send(page('Sign in failed', '<p>Email or password is incorrect.</p><p><a href="/login">Try again</a></p>'));
    }

    clearLoginAttempt.run(attemptKey);
    const token = crypto.randomBytes(32).toString('base64url');
    createSession.run(hash(token), user.user_id, Date.now() + SESSION_TTL_MS, Date.now());
    const secure = String(baseUrl()).startsWith('https://') ? '; Secure' : '';
    res.append('Set-Cookie', `${COOKIE}=${token}; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}; Path=/; HttpOnly; SameSite=Lax${secure}`);
    res.redirect(safeNext(req.body?.next));
  });

  app.get('/account/register', (req, res) => {
    if (req.userId) return res.redirect('/');
    const next = safeNext(req.query.next);
    res.type('html').send(page('Create your OneAuth account', `
      <form method="post" action="/account/register">
        <input type="hidden" name="next" value="${escapeHtml(next)}">
        <label>Email<br><input name="email" type="email" autocomplete="email" required></label><br><br>
        <label>Password (at least 12 characters)<br><input name="password" type="password" autocomplete="new-password" minlength="12" required></label><br><br>
        <button type="submit">Create account</button>
      </form><p><a href="/login">Already have an account? Sign in</a></p>
    `));
  });

  app.post('/account/register', (req, res) => {
    if (rejectCrossOrigin(req, res, baseUrl)) return;
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = req.body?.password;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return res.status(400).type('html').send(page('Invalid email', '<p>Enter a valid email address.</p><p><a href="/account/register">Try again</a></p>'));
    }
    if (typeof password !== 'string' || password.length < 12 || Buffer.byteLength(password, 'utf8') > 1024) {
      return res.status(400).type('html').send(page('Invalid password', '<p>Use a password between 12 and 1024 bytes.</p><p><a href="/register">Try again</a></p>'));
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const userId = crypto.randomUUID();
    try {
      createUser.run(userId, email, passwordHash(password, salt), salt, Date.now());
    } catch (err) {
      if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
        return res.status(409).type('html').send(page('Account exists', '<p>An account with that email already exists. <a href="/login">Sign in</a>.</p>'));
      }
      throw err;
    }

    const token = crypto.randomBytes(32).toString('base64url');
    createSession.run(hash(token), userId, Date.now() + SESSION_TTL_MS, Date.now());
    const secure = String(baseUrl()).startsWith('https://') ? '; Secure' : '';
    res.append('Set-Cookie', `${COOKIE}=${token}; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}; Path=/; HttpOnly; SameSite=Lax${secure}`);
    res.redirect(safeNext(req.body?.next));
  });

  app.post('/logout', (req, res) => {
    if (rejectCrossOrigin(req, res, baseUrl)) return;
    const token = cookieValue(req.headers.cookie);
    if (token) deleteSession.run(hash(token));
    res.append('Set-Cookie', `${COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax${String(baseUrl()).startsWith('https://') ? '; Secure' : ''}`);
    res.redirect('/login');
  });
}
