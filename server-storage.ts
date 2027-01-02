import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { validateOutboundHttpUrl } from './server-security.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DATA_DIR = path.resolve(__dirname, 'data');
const WORM_DIR = path.resolve(DATA_DIR, 'worm');
const RECORDINGS_DIR = path.resolve(WORM_DIR, 'recordings');
const STATE_FILE = path.resolve(DATA_DIR, 'state.json');
const AUDIT_WORM_FILE = path.resolve(WORM_DIR, 'audit.ndjson');
const AUDIT_SEAL_FILE = path.resolve(WORM_DIR, 'audit.seal');

function ensureSafeDir(dir: string) {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
}

ensureSafeDir(DATA_DIR);
ensureSafeDir(WORM_DIR);
ensureSafeDir(RECORDINGS_DIR);

// ==========================================
// Optional PostgreSQL Durable Pool
// ==========================================
let pgPool: pg.Pool | null = null;
let pgReady = false;
let pgLastError: string | null = null;

function buildPgConfig(): pg.PoolConfig | null {
  const connStr = process.env.DATABASE_URL?.trim();
  if (connStr) return { connectionString: connStr, max: 5, connectionTimeoutMillis: 4000 };
  const host = process.env.DB_HOST?.trim();
  const password = process.env.DB_PASSWORD?.trim();
  if (host && password && !/^(REPLACE_WITH_|CHANGEME|YOUR_)/i.test(password)) {
    return {
      host,
      port: Number(process.env.DB_PORT || 5432),
      database: process.env.DB_NAME?.trim() || 'bank_pam',
      user: process.env.DB_USERNAME?.trim() || 'pam_app',
      password,
      max: 5,
      connectionTimeoutMillis: 4000,
    };
  }
  return null;
}

export async function initDatabaseLayer(): Promise<{ mode: 'postgresql' | 'file-durable'; ready: boolean; error?: string }> {
  const cfg = buildPgConfig();
  if (!cfg) {
    return { mode: 'file-durable', ready: true };
  }
  try {
    pgPool = new pg.Pool(cfg);
    await pgPool.query(`
      CREATE TABLE IF NOT EXISTS pam_state_snapshots (
        id INTEGER PRIMARY KEY,
        revision INTEGER NOT NULL,
        payload JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS pam_audit_worm (
        seq BIGINT PRIMARY KEY,
        event_id TEXT NOT NULL UNIQUE,
        actor TEXT NOT NULL,
        event_type TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        framework TEXT NOT NULL,
        summary TEXT NOT NULL,
        previous_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL
      );
      CREATE TABLE IF NOT EXISTS pam_revoked_tokens (
        jti TEXT PRIMARY KEY,
        expires_at TIMESTAMPTZ NOT NULL
      );
    `);
    pgReady = true;
    pgLastError = null;
    return { mode: 'postgresql', ready: true };
  } catch (err) {
    pgReady = false;
    pgLastError = err instanceof Error ? err.message : 'PostgreSQL connection failed';
    return { mode: 'file-durable', ready: true, error: pgLastError };
  }
}

export function getPersistenceStatus() {
  return {
    mode: pgReady ? 'postgresql+worm-file' : 'atomic-file+worm',
    postgresConfigured: Boolean(buildPgConfig()),
    postgresConnected: pgReady,
    postgresError: pgLastError,
    stateFilePath: 'data/state.json',
    wormAuditPath: 'data/worm/audit.ndjson',
    s3WormConfigured: Boolean(process.env.S3_WORM_ENDPOINT?.trim() && process.env.S3_WORM_BUCKET?.trim()),
    redisConfigured: Boolean(process.env.REDIS_URL?.trim() || (process.env.REDIS_HOST?.trim() && process.env.REDIS_PASSWORD?.trim())),
  };
}

// ==========================================
// Atomic Durable State Snapshot (Disk + PG)
// ==========================================
export function loadDurableState<T>(): T | null {
  try {
    if (!fs.existsSync(STATE_FILE)) return null;
    const raw = fs.readFileSync(STATE_FILE, 'utf8');
    if (!raw.trim()) return null;
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function loadDurableStateFromPg<T>(): Promise<T | null> {
  if (!pgReady || !pgPool) return null;
  try {
    const res = await pgPool.query('SELECT payload FROM pam_state_snapshots WHERE id = 1');
    if (res.rows.length === 0) return null;
    return res.rows[0].payload as T;
  } catch {
    return null;
  }
}

let saveTimer: ReturnType<typeof setTimeout> | null = null;
let lastQueuedSnapshot: { revision: number; data: unknown } | null = null;

export function writeDurableStateAtomic(snapshot: { revision: number; data: unknown }) {
  ensureSafeDir(DATA_DIR);
  const tmpFile = `${STATE_FILE}.tmp.${process.pid}`;
  const content = JSON.stringify(snapshot.data);
  const fd = fs.openSync(tmpFile, 'w', 0o600);
  try {
    fs.writeFileSync(fd, content, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpFile, STATE_FILE);

  if (pgReady && pgPool) {
    pgPool
      .query(
        `INSERT INTO pam_state_snapshots (id, revision, payload, updated_at)
         VALUES (1, $1, $2::jsonb, NOW())
         ON CONFLICT (id) DO UPDATE SET revision = EXCLUDED.revision, payload = EXCLUDED.payload, updated_at = NOW()`,
        [snapshot.revision, content],
      )
      .catch((err) => {
        pgLastError = err instanceof Error ? err.message : 'PG write error';
      });
  }
}

export function scheduleDurableSave(revision: number, data: unknown) {
  lastQueuedSnapshot = { revision, data };
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    if (lastQueuedSnapshot) {
      const snap = lastQueuedSnapshot;
      lastQueuedSnapshot = null;
      try {
        writeDurableStateAtomic(snap);
      } catch (err) {
        console.error('Failed to persist durable state:', err);
      }
    }
  }, 150);
}

export function flushDurableSaveSync() {
  if (saveTimer) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }
  if (lastQueuedSnapshot) {
    try {
      writeDurableStateAtomic(lastQueuedSnapshot);
    } catch {
      // ignore shutdown race
    }
    lastQueuedSnapshot = null;
  }
}

// ==========================================
// WORM Append-Only Audit Ledger + Seal
// ==========================================
export type WormAuditRecord = {
  id: number;
  eventId: string;
  actor: string;
  eventType: string;
  resourceType: string;
  resourceId: string;
  framework: string;
  summary: string;
  previousHash: string;
  eventHash: string;
  createdAt: string;
};

export function appendWormAudit(ev: WormAuditRecord) {
  ensureSafeDir(WORM_DIR);
  const line = `${JSON.stringify(ev)}\n`;
  fs.appendFileSync(AUDIT_WORM_FILE, line, { encoding: 'utf8', mode: 0o600 });
  const seal = {
    latestSeq: ev.id,
    latestEventId: ev.eventId,
    headHash: ev.eventHash,
    sealedAt: new Date().toISOString(),
  };
  const tmpSeal = `${AUDIT_SEAL_FILE}.tmp`;
  fs.writeFileSync(tmpSeal, JSON.stringify(seal), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpSeal, AUDIT_SEAL_FILE);

  if (pgReady && pgPool) {
    pgPool
      .query(
        `INSERT INTO pam_audit_worm (seq, event_id, actor, event_type, resource_type, resource_id, framework, summary, previous_hash, event_hash, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (event_id) DO NOTHING`,
        [
          ev.id,
          ev.eventId,
          ev.actor,
          ev.eventType,
          ev.resourceType,
          ev.resourceId,
          ev.framework,
          ev.summary,
          ev.previousHash,
          ev.eventHash,
          ev.createdAt,
        ],
      )
      .catch(() => {
        // non-fatal PG mirror lag
      });
  }

  // Optional S3 Object Lock offload (fire-and-forget)
  void offloadWormAnchorToS3(ev);
}

async function offloadWormAnchorToS3(ev: WormAuditRecord) {
  const endpoint = process.env.S3_WORM_ENDPOINT?.trim().replace(/\/$/, '');
  const bucket = process.env.S3_WORM_BUCKET?.trim();
  const token = process.env.S3_WORM_TOKEN?.trim();
  if (!endpoint || !bucket) return;
  const check = validateOutboundHttpUrl(endpoint);
  if (!check.ok) return;
  try {
    await fetch(`${endpoint}/${encodeURIComponent(bucket)}/audit/${ev.id}-${ev.eventId}.json`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        'x-amz-object-lock-mode': 'COMPLIANCE',
      },
      body: JSON.stringify(ev),
      signal: AbortSignal.timeout(4000),
    });
  } catch {
    // non-fatal external archive lag
  }
}

export function verifyWormAuditDisk(): {
  exists: boolean;
  valid: boolean;
  totalLines: number;
  brokenAt: number | null;
  headHash: string;
  sealMatches: boolean;
} {
  if (!fs.existsSync(AUDIT_WORM_FILE)) {
    return { exists: false, valid: true, totalLines: 0, brokenAt: null, headHash: '0'.repeat(64), sealMatches: true };
  }
  const lines = fs
    .readFileSync(AUDIT_WORM_FILE, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  let prev = '0'.repeat(64);
  for (let i = 0; i < lines.length; i += 1) {
    try {
      const ev = JSON.parse(lines[i]) as WormAuditRecord;
      const expected = crypto
        .createHash('sha256')
        .update(`${ev.previousHash}|${ev.actor}|${ev.eventType}|${ev.resourceType}|${ev.resourceId}|${ev.summary}|${ev.createdAt}`)
        .digest('hex');
      if (i > 0 && ev.previousHash !== prev) {
        return { exists: true, valid: false, totalLines: lines.length, brokenAt: ev.id, headHash: prev, sealMatches: false };
      }
      if (ev.eventHash !== expected) {
        return { exists: true, valid: false, totalLines: lines.length, brokenAt: ev.id, headHash: prev, sealMatches: false };
      }
      prev = ev.eventHash;
    } catch {
      return { exists: true, valid: false, totalLines: lines.length, brokenAt: i + 1, headHash: prev, sealMatches: false };
    }
  }
  let sealMatches = true;
  if (fs.existsSync(AUDIT_SEAL_FILE)) {
    try {
      const seal = JSON.parse(fs.readFileSync(AUDIT_SEAL_FILE, 'utf8')) as { headHash?: string };
      sealMatches = !lines.length || seal.headHash === prev;
    } catch {
      sealMatches = false;
    }
  }
  return { exists: true, valid: true, totalLines: lines.length, brokenAt: null, headHash: prev, sealMatches };
}

// ==========================================
// WORM Append-Only Session Recording Store
// ==========================================
function safeRecordingPath(sessionId: string): string | null {
  const cleanId = sessionId.replace(/[^a-zA-Z0-9_-]/g, '');
  if (!cleanId) return null;
  const resolved = path.resolve(RECORDINGS_DIR, `${cleanId}.ndjson`);
  if (!resolved.startsWith(RECORDINGS_DIR + path.sep)) return null;
  return resolved;
}

export function appendWormRecordingEvent(
  sessionId: string,
  entry: { offsetSec: number; timestamp: string; command: string; output: string; flagged: boolean; flagReason?: string },
): string | null {
  const filePath = safeRecordingPath(sessionId);
  if (!filePath) return null;
  ensureSafeDir(RECORDINGS_DIR);
  let prevHash = '0'.repeat(64);
  if (fs.existsSync(filePath)) {
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    if (raw) {
      const last = raw.split('\n').pop() ?? '';
      try {
        prevHash = (JSON.parse(last) as { lineHash?: string }).lineHash ?? prevHash;
      } catch {
        // leave prevHash
      }
    }
  }
  const lineHash = crypto
    .createHash('sha256')
    .update(`${prevHash}|${entry.offsetSec}|${entry.timestamp}|${entry.command}|${entry.output}|${entry.flagged}`)
    .digest('hex');
  const record = { ...entry, previousHash: prevHash, lineHash };
  fs.appendFileSync(filePath, `${JSON.stringify(record)}\n`, { encoding: 'utf8', mode: 0o600 });
  return lineHash;
}

// ==========================================
// Optional Redis RESP Client (Revoked JWTs)
// ==========================================
function getRedisConfig(): { host: string; port: number; password?: string } | null {
  const urlStr = process.env.REDIS_URL?.trim();
  if (urlStr) {
    try {
      const u = new URL(urlStr);
      return {
        host: u.hostname,
        port: Number(u.port || 6379),
        password: u.password || undefined,
      };
    } catch {
      return null;
    }
  }
  const host = process.env.REDIS_HOST?.trim();
  const password = process.env.REDIS_PASSWORD?.trim();
  if (host && password && !/^(REPLACE_WITH_|CHANGEME)/i.test(password)) {
    return { host, port: Number(process.env.REDIS_PORT || 6379), password };
  }
  return null;
}

function sendRedisCommand(args: string[]): Promise<string | null> {
  const cfg = getRedisConfig();
  if (!cfg) return Promise.resolve(null);
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: cfg.host, port: cfg.port });
    let buffer = '';
    let done = false;
    const finish = (val: string | null) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(val);
    };
    socket.setTimeout(1500, () => finish(null));
    socket.on('error', () => finish(null));
    const encode = (cmd: string[]) =>
      `*${cmd.length}\r\n` + cmd.map((a) => `$${Buffer.byteLength(a)}\r\n${a}\r\n`).join('');
    socket.on('connect', () => {
      if (cfg.password) socket.write(encode(['AUTH', cfg.password]));
      socket.write(encode(args));
    });
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      if (buffer.includes('\r\n')) {
        finish(buffer.trim());
      }
    });
  });
}

export async function recordRevokedTokenPersistent(jti: string, ttlSeconds: number, expiresAtIso: string) {
  if (pgReady && pgPool) {
    pgPool
      .query(
        'INSERT INTO pam_revoked_tokens (jti, expires_at) VALUES ($1, $2) ON CONFLICT (jti) DO NOTHING',
        [jti, expiresAtIso],
      )
      .catch(() => {});
  }
  await sendRedisCommand(['SETEX', `pam:revoked:${jti}`, String(Math.max(60, ttlSeconds)), '1']);
}
