import crypto from 'node:crypto';
import net from 'node:net';

// ==========================================
// 1. Password Hashing (scrypt + per-user salt)
// ==========================================
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;

export function hashPasswordScrypt(passphrase: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(passphrase, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt}$${derived.toString('hex')}`;
}

export function verifyPasswordScrypt(passphrase: string, encoded: string): boolean {
  if (!passphrase || !encoded || !encoded.startsWith('scrypt$')) return false;
  const parts = encoded.split('$');
  if (parts.length !== 6) return false;
  const n = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const salt = parts[4];
  const expectedHex = parts[5];
  if (!Number.isFinite(n) || !Number.isFinite(r) || !Number.isFinite(p) || !salt || !expectedHex) {
    return false;
  }
  try {
    const derived = crypto.scryptSync(passphrase, salt, expectedHex.length / 2, { N: n, r, p });
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function validatePasswordStrength(passphrase: string): string | null {
  if (typeof passphrase !== 'string' || passphrase.length < 12) {
    return 'Passphrase must be at least 12 characters long for banking PAM standards.';
  }
  if (!/[A-Z]/.test(passphrase)) return 'Passphrase must include at least one uppercase letter.';
  if (!/[a-z]/.test(passphrase)) return 'Passphrase must include at least one lowercase letter.';
  if (!/\d/.test(passphrase)) return 'Passphrase must include at least one digit.';
  if (!/[^A-Za-z0-9]/.test(passphrase)) return 'Passphrase must include at least one special character.';
  return null;
}

// ==========================================
// 2. RFC 6238 TOTP (Base32 + HMAC-SHA1)
// ==========================================
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < buf.length; i += 1) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function base32Decode(input: string): Buffer {
  const clean = input.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (let i = 0; i < clean.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20));
}

export function buildOtpauthUri(issuer: string, accountName: string, secret: string): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(accountName)}`;
  return `otpauth://totp/${label}?secret=${encodeURIComponent(secret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

export function computeTotpCode(secret: string, timeStepCounter: number): string {
  const key = base32Decode(secret);
  const counterBuf = Buffer.alloc(8);
  const high = Math.floor(timeStepCounter / 0x100000000);
  const low = timeStepCounter >>> 0;
  counterBuf.writeUInt32BE(high, 0);
  counterBuf.writeUInt32BE(low, 4);
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

export function verifyTotpCode(
  secret: string,
  submittedCode: string,
  lastUsedStep?: number,
  windowSteps = 1,
): { valid: boolean; matchedStep?: number; replayed?: boolean } {
  const clean = submittedCode.trim();
  if (!/^\d{6}$/.test(clean) || !secret) return { valid: false };
  const currentStep = Math.floor(Date.now() / 1000 / 30);
  const submittedBuf = Buffer.from(clean, 'utf8');
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const step = currentStep + delta;
    const expected = computeTotpCode(secret, step);
    const expectedBuf = Buffer.from(expected, 'utf8');
    if (expectedBuf.length === submittedBuf.length && crypto.timingSafeEqual(expectedBuf, submittedBuf)) {
      if (typeof lastUsedStep === 'number' && step <= lastUsedStep) {
        return { valid: false, replayed: true };
      }
      return { valid: true, matchedStep: step };
    }
  }
  return { valid: false };
}

// ==========================================
// 3. FIDO2 / WebAuthn Challenge Verification
// ==========================================
export type WebAuthnCredentialRecord = {
  credentialId: string;
  publicKeyPem: string;
  label: string;
  createdAt: string;
  signCount: number;
};

type PendingChallenge = {
  challenge: string;
  username: string;
  purpose: 'login' | 'register';
  expiresAt: number;
};

const pendingWebAuthnChallenges = new Map<string, PendingChallenge>();

function pruneChallenges() {
  const now = Date.now();
  for (const [key, item] of pendingWebAuthnChallenges.entries()) {
    if (item.expiresAt <= now) pendingWebAuthnChallenges.delete(key);
  }
}

export function issueWebAuthnChallenge(username: string, purpose: 'login' | 'register'): {
  challengeId: string;
  challenge: string;
  expiresAt: string;
} {
  pruneChallenges();
  const challengeId = crypto.randomUUID();
  const challenge = crypto.randomBytes(32).toString('base64url');
  const expiresAtMs = Date.now() + 120_000;
  pendingWebAuthnChallenges.set(challengeId, {
    challenge,
    username: username.trim().toLowerCase(),
    purpose,
    expiresAt: expiresAtMs,
  });
  return {
    challengeId,
    challenge,
    expiresAt: new Date(expiresAtMs).toISOString(),
  };
}

export function verifyWebAuthnAssertionSignature(params: {
  challengeId: string;
  username: string;
  expectedOrigin?: string;
  clientDataJSON: string; // base64url
  authenticatorData: string; // base64url
  signature: string; // base64url
  credential: WebAuthnCredentialRecord;
}): { ok: boolean; error?: string; newSignCount?: number } {
  pruneChallenges();
  const rec = pendingWebAuthnChallenges.get(params.challengeId);
  if (!rec) return { ok: false, error: 'WebAuthn challenge expired or not found.' };
  pendingWebAuthnChallenges.delete(params.challengeId); // Single-use nonce
  if (rec.purpose !== 'login' || rec.username !== params.username.trim().toLowerCase()) {
    return { ok: false, error: 'WebAuthn challenge does not match this operator.' };
  }
  try {
    const clientDataBuf = Buffer.from(params.clientDataJSON, 'base64url');
    const authDataBuf = Buffer.from(params.authenticatorData, 'base64url');
    const sigBuf = Buffer.from(params.signature, 'base64url');
    if (authDataBuf.length < 37) return { ok: false, error: 'Invalid authenticatorData payload.' };

    const clientData = JSON.parse(clientDataBuf.toString('utf8')) as {
      type?: string;
      challenge?: string;
      origin?: string;
    };
    if (clientData.type !== 'webauthn.get') {
      return { ok: false, error: 'Invalid WebAuthn assertion type.' };
    }
    if (clientData.challenge !== rec.challenge) {
      return { ok: false, error: 'WebAuthn challenge mismatch.' };
    }
    if (params.expectedOrigin && clientData.origin && clientData.origin !== params.expectedOrigin) {
      return { ok: false, error: 'WebAuthn origin mismatch.' };
    }
    // User Present flag (bit 0 of byte 32)
    const flags = authDataBuf[32];
    if ((flags & 0x01) === 0) {
      return { ok: false, error: 'Security key user presence verification flag missing.' };
    }
    const clientDataHash = crypto.createHash('sha256').update(clientDataBuf).digest();
    const signedData = Buffer.concat([authDataBuf, clientDataHash]);
    const valid = crypto.verify('sha256', signedData, params.credential.publicKeyPem, sigBuf);
    if (!valid) {
      return { ok: false, error: 'FIDO2 cryptographic signature verification failed.' };
    }
    const newSignCount = authDataBuf.readUInt32BE(33);
    if (params.credential.signCount > 0 && newSignCount <= params.credential.signCount) {
      return { ok: false, error: 'Potential cloned security key detected (counter regression).' };
    }
    return { ok: true, newSignCount };
  } catch {
    return { ok: false, error: 'Malformed WebAuthn assertion payload.' };
  }
}

// ==========================================
// 4. Rate Limiting & Account Lockout
// ==========================================
type AttemptBucket = {
  failures: number;
  windowStart: number;
  lockedUntil: number;
};

const MAX_USER_FAILURES = 5;
const MAX_IP_FAILURES = 20;
const WINDOW_MS = 15 * 60_000;
const LOCKOUT_MS = 15 * 60_000;

const userBuckets = new Map<string, AttemptBucket>();
const ipBuckets = new Map<string, AttemptBucket>();

function checkBucket(map: Map<string, AttemptBucket>, key: string): { locked: boolean; retryAfterSec: number; failures: number } {
  const b = map.get(key);
  if (!b) return { locked: false, retryAfterSec: 0, failures: 0 };
  const now = Date.now();
  if (b.lockedUntil > now) {
    return { locked: true, retryAfterSec: Math.ceil((b.lockedUntil - now) / 1000), failures: b.failures };
  }
  if (now - b.windowStart > WINDOW_MS) {
    map.delete(key);
    return { locked: false, retryAfterSec: 0, failures: 0 };
  }
  return { locked: false, retryAfterSec: 0, failures: b.failures };
}

export function checkLoginLockout(username: string, ip: string): { locked: boolean; retryAfterSec: number; scope?: 'user' | 'ip' } {
  const u = checkBucket(userBuckets, username.toLowerCase());
  if (u.locked) return { locked: true, retryAfterSec: u.retryAfterSec, scope: 'user' };
  const i = checkBucket(ipBuckets, ip);
  if (i.locked) return { locked: true, retryAfterSec: i.retryAfterSec, scope: 'ip' };
  return { locked: false, retryAfterSec: 0 };
}

export function recordLoginFailure(username: string, ip: string): { justLockedUser: boolean; lockedUntilIso?: string; remainingAttempts: number } {
  const now = Date.now();
  const uKey = username.toLowerCase();
  const existingU = userBuckets.get(uKey);
  const uBucket: AttemptBucket =
    existingU && now - existingU.windowStart <= WINDOW_MS
      ? existingU
      : { failures: 0, windowStart: now, lockedUntil: 0 };
  uBucket.failures += 1;
  let justLockedUser = false;
  if (uBucket.failures >= MAX_USER_FAILURES) {
    uBucket.lockedUntil = now + LOCKOUT_MS;
    justLockedUser = true;
  }
  userBuckets.set(uKey, uBucket);

  const existingI = ipBuckets.get(ip);
  const iBucket: AttemptBucket =
    existingI && now - existingI.windowStart <= WINDOW_MS
      ? existingI
      : { failures: 0, windowStart: now, lockedUntil: 0 };
  iBucket.failures += 1;
  if (iBucket.failures >= MAX_IP_FAILURES) {
    iBucket.lockedUntil = now + LOCKOUT_MS;
  }
  ipBuckets.set(ip, iBucket);

  return {
    justLockedUser,
    lockedUntilIso: justLockedUser ? new Date(uBucket.lockedUntil).toISOString() : undefined,
    remainingAttempts: Math.max(0, MAX_USER_FAILURES - uBucket.failures),
  };
}

export function clearLoginFailures(username: string) {
  userBuckets.delete(username.toLowerCase());
}

export function getLockedAccounts(): Array<{ username: string; lockedUntil: string; failures: number }> {
  const now = Date.now();
  const out: Array<{ username: string; lockedUntil: string; failures: number }> = [];
  for (const [username, b] of userBuckets.entries()) {
    if (b.lockedUntil > now) {
      out.push({ username, lockedUntil: new Date(b.lockedUntil).toISOString(), failures: b.failures });
    }
  }
  return out;
}

// ==========================================
// 5. AES-256-GCM Envelope-Encrypted Vault
// ==========================================
export type VaultEnvelope = {
  version: number;
  alg: 'AES-256-GCM';
  keyBackend: 'local-kek' | 'env-kek' | 'hashicorp-vault';
  iv: string; // base64
  tag: string; // base64
  ciphertext: string; // base64
  wrappedDek: string; // base64
  dekIv: string; // base64
  dekTag: string; // base64
  fingerprint: string; // sha256 prefix of plaintext
  rotatedAt: string;
};

let cachedRuntimeKek: Buffer | null = null;
function getVaultKek(): { key: Buffer; backend: 'local-kek' | 'env-kek' } {
  const raw = process.env.VAULT_MASTER_KEY?.trim() ?? '';
  if (raw && !/^(REPLACE_WITH_|CHANGEME|YOUR_)/i.test(raw)) {
    const derived = crypto.createHash('sha256').update(raw, 'utf8').digest();
    return { key: derived, backend: 'env-kek' };
  }
  if (!cachedRuntimeKek) {
    cachedRuntimeKek = crypto.randomBytes(32);
  }
  return { key: cachedRuntimeKek, backend: 'local-kek' };
}

export function isVaultMasterKeyConfigured(): boolean {
  const raw = process.env.VAULT_MASTER_KEY?.trim() ?? '';
  return Boolean(raw && !/^(REPLACE_WITH_|CHANGEME|YOUR_)/i.test(raw));
}

export function sealSecretEnvelope(plaintext: string, version = 1): VaultEnvelope {
  const { key: kek, backend } = getVaultKek();
  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  const dekIv = crypto.randomBytes(12);
  const dekCipher = crypto.createCipheriv('aes-256-gcm', kek, dekIv);
  const wrappedDek = Buffer.concat([dekCipher.update(dek), dekCipher.final()]);
  const dekTag = dekCipher.getAuthTag();

  const fingerprint = crypto.createHash('sha256').update(plaintext, 'utf8').digest('hex').slice(0, 16);
  return {
    version,
    alg: 'AES-256-GCM',
    keyBackend: backend,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: ct.toString('base64'),
    wrappedDek: wrappedDek.toString('base64'),
    dekIv: dekIv.toString('base64'),
    dekTag: dekTag.toString('base64'),
    fingerprint,
    rotatedAt: new Date().toISOString(),
  };
}

export function unsealSecretEnvelope(env: VaultEnvelope): string {
  const { key: kek } = getVaultKek();
  const dekDecipher = crypto.createDecipheriv('aes-256-gcm', kek, Buffer.from(env.dekIv, 'base64'));
  dekDecipher.setAuthTag(Buffer.from(env.dekTag, 'base64'));
  const dek = Buffer.concat([dekDecipher.update(Buffer.from(env.wrappedDek, 'base64')), dekDecipher.final()]);

  const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(env.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(env.tag, 'base64'));
  const pt = Buffer.concat([decipher.update(Buffer.from(env.ciphertext, 'base64')), decipher.final()]);
  return pt.toString('utf8');
}

export function generateStrongCredentialMaterial(credentialType: string): string {
  if (credentialType === 'SSH Key') {
    const pair = crypto.generateKeyPairSync('ed25519', {
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    return pair.privateKey;
  }
  if (credentialType === 'API Token') {
    return `bpam_${crypto.randomBytes(32).toString('base64url')}`;
  }
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*()-_=+';
  const bytes = crypto.randomBytes(24);
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export async function pushSecretToHashiCorpVault(
  secretPath: string,
  payload: Record<string, string>,
): Promise<{ synced: boolean; error?: string }> {
  const addr = process.env.VAULT_ADDR?.trim().replace(/\/$/, '') ?? '';
  const token = process.env.VAULT_TOKEN?.trim() ?? '';
  const mount = process.env.VAULT_KV_MOUNT?.trim().replace(/^\/|\/$/g, '') || 'secret';
  if (!addr || !token) return { synced: false, error: 'HashiCorp Vault not configured' };
  const urlCheck = validateOutboundHttpUrl(addr);
  if (!urlCheck.ok) return { synced: false, error: urlCheck.error };
  try {
    const cleanPath = secretPath.replace(/^vault:\/\//, '').replace(/#v\d+$/, '').replace(/^\/+/, '');
    const res = await fetch(`${addr}/v1/${mount}/data/${cleanPath}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Vault-Token': token,
      },
      body: JSON.stringify({ data: payload }),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return { synced: false, error: `Vault HTTP ${res.status}` };
    return { synced: true };
  } catch (err) {
    return { synced: false, error: err instanceof Error ? err.message : 'Vault connection failed' };
  }
}

// ==========================================
// 6. One-Time WebSocket Proxy Tickets
// ==========================================
export type ProxyTicket = {
  ticket: string;
  sessionId: string;
  operator: string;
  targetHost: string;
  targetPort: number;
  protocol: string;
  username: string;
  vaultItemId?: string;
  expiresAt: number;
};

const pendingProxyTickets = new Map<string, ProxyTicket>();

export function issueProxyTicket(input: Omit<ProxyTicket, 'ticket' | 'expiresAt'>): ProxyTicket {
  const now = Date.now();
  for (const [k, v] of pendingProxyTickets.entries()) {
    if (v.expiresAt <= now) pendingProxyTickets.delete(k);
  }
  const ticket = crypto.randomBytes(24).toString('base64url');
  const record: ProxyTicket = {
    ...input,
    ticket,
    expiresAt: now + 60_000,
  };
  pendingProxyTickets.set(ticket, record);
  return record;
}

export function consumeProxyTicket(ticket: string): ProxyTicket | null {
  const rec = pendingProxyTickets.get(ticket);
  if (!rec) return null;
  pendingProxyTickets.delete(ticket);
  if (rec.expiresAt <= Date.now()) return null;
  return rec;
}

// ==========================================
// 7. SSRF-Safe Outbound URL Validation
// ==========================================
function isBlockedMetadataOrLocalIp(host: string): boolean {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (clean === 'localhost' || clean === 'metadata.google.internal' || clean === 'metadata') return true;
  const ipVer = net.isIP(clean);
  if (ipVer === 4) {
    const oct = clean.split('.').map(Number);
    if (oct[0] === 127) return true; // loopback
    if (oct[0] === 169 && oct[1] === 254) return true; // link-local / cloud metadata
    if (oct[0] === 0) return true;
  }
  if (ipVer === 6) {
    if (clean === '::1' || clean === '::' || clean.startsWith('fe80:')) return true;
  }
  return false;
}

export function validateOutboundHttpUrl(rawUrl: string): { ok: boolean; url?: URL; error?: string } {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, error: 'Only http:// and https:// endpoints are permitted.' };
    }
    if (isBlockedMetadataOrLocalIp(parsed.hostname)) {
      return { ok: false, error: 'Loopback and cloud metadata endpoints are blocked by SSRF policy.' };
    }
    return { ok: true, url: parsed };
  } catch {
    return { ok: false, error: 'Invalid endpoint URL format.' };
  }
}

export function isPrivateOrMetadataProbeBlocked(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return true;
  if (clean === 'metadata.google.internal' || clean === '169.254.169.254') return true;
  if (net.isIP(clean) === 4 && clean.startsWith('169.254.')) return true;
  return false;
}
