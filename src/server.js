import 'dotenv/config';
import { openDb } from './db.js';
import { createApp } from './app.js';
import { installConsentSession } from './consent-session.js';
import { installOwnerAuth } from './auth.js';

const BASE_URL = process.env.BASE_URL || 'http://localhost:8787';
const PORT = Number(process.env.PORT || 8787);

if (!process.env.VAULT_SECRET || process.env.VAULT_SECRET.length < 32) {
  console.error('VAULT_SECRET must be set (32+ characters). See .env.example.');
  process.exit(1);
}
if (!process.env.GITHUB_CLIENT_ID || !process.env.GITHUB_CLIENT_SECRET) {
  console.warn('GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET not set: the GitHub connector will not work.');
}

const db = openDb(process.env.DB_PATH || './oneauth.db');
const app = createApp({
  db,
  baseUrl: () => BASE_URL,
  ownerId: process.env.OWNER_ID || 'owner',
  adminToken: process.env.ADMIN_TOKEN || null
});
installOwnerAuth(app, db, () => BASE_URL);
installConsentSession(app, db, () => BASE_URL);

app.listen(PORT, () => {
  console.log(`OneAuth listening on ${BASE_URL} (port ${PORT})`);
});
