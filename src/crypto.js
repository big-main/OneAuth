import crypto from 'node:crypto';

function key() {
  const secret = process.env.VAULT_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error(
      'VAULT_SECRET is missing or too short. Generate one with: ' +
        `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
    );
  }
  return crypto.createHash('sha256').update(secret).digest();
}

/** Encrypt a provider token for the vault (AES-256-GCM, fresh IV per call). */
export function encrypt(plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), enc]).toString('base64');
}

/** Decrypt a vaulted provider token. Server-side only; never returned to a client. */
export function decrypt(blob) {
  const buf = Buffer.from(blob, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key(), buf.subarray(0, 12));
  decipher.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString('utf8');
}

/** PKCE S256 transform: BASE64URL(SHA256(verifier)). */
export function sha256base64url(input) {
  return crypto.createHash('sha256').update(input).digest('base64url');
}

export function sha256hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function randomId(bytes = 24) {
  return crypto.randomBytes(bytes).toString('base64url');
}
