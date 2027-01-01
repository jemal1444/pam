import express from 'express';
import type { Request, Response } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || process.env.SERVER_PORT || 3000);
const HOST = '0.0.0.0';
const FRONTEND_ROOT = path.resolve(__dirname, 'frontend');
const FRONTEND_DIST = path.resolve(FRONTEND_ROOT, 'dist');
const IS_PROD = process.env.NODE_ENV === 'production';

// Allowed protocols matching AssetController.java and V1__pam_core.sql
const ALLOWED_PROTOCOLS = new Set([
  'SSH',
  'RDP',
  'HTTPS',
  'POSTGRES',
  'MYSQL',
  'KUBERNETES',
]);

type Asset = {
  id: string;
  name: string;
  hostname: string;
  protocol: string;
  environment: string;
  criticality: string;
};

type RequestRecord = {
  id: string;
  assetId: string;
  requester: string;
  justification: string;
  ticketReference: string;
  requestedMinutes: number;
  accessLevel: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  approver: string | null;
  createdAt: string;
  expiresAt: string | null;
};

// In-memory stores (replacing ConcurrentHashMap in Java controllers; no DB connected in preview)
const assets = new Map<string, Asset>();
const accessRequests = new Map<string, RequestRecord>();

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

// Security headers mirroring SecurityConfig.java
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

// Helper to resolve requester/approver subject (stubbed OIDC subject header for local preview)
function getSubject(req: Request, fallback: string): string {
  const header = req.header('x-user-subject');
  if (typeof header === 'string' && header.trim().length > 0) {
    return header.trim();
  }
  return fallback;
}

// HealthController.java: GET /api/v1/health
app.get('/api/v1/health', (_req: Request, res: Response) => {
  res.json({ status: 'UP', service: 'bank-pam-api' });
});

// AssetController.java: GET /api/v1/assets
app.get('/api/v1/assets', (_req: Request, res: Response) => {
  res.json(Array.from(assets.values()));
});

// AssetController.java: POST /api/v1/assets
app.post('/api/v1/assets', (req: Request, res: Response) => {
  const body = req.body ?? {};
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const hostname = typeof body.hostname === 'string' ? body.hostname.trim() : '';
  const protocol = typeof body.protocol === 'string' ? body.protocol.trim() : '';
  const environment = typeof body.environment === 'string' ? body.environment.trim() : '';
  const criticality = typeof body.criticality === 'string' ? body.criticality.trim() : '';

  if (!name || !hostname || !protocol || !environment || !criticality) {
    res.status(400).json({ error: 'name, hostname, protocol, environment, and criticality are required' });
    return;
  }
  if (!ALLOWED_PROTOCOLS.has(protocol)) {
    res.status(400).json({ error: `protocol must be one of: ${Array.from(ALLOWED_PROTOCOLS).join(', ')}` });
    return;
  }

  const asset: Asset = {
    id: crypto.randomUUID(),
    name,
    hostname,
    protocol,
    environment,
    criticality,
  };
  assets.set(asset.id, asset);
  res.status(201).json(asset);
});

// AssetController.java: GET /api/v1/assets/{id}
app.get('/api/v1/assets/:id', (req: Request, res: Response) => {
  const asset = assets.get(req.params.id);
  if (!asset) {
    res.status(404).json({ error: 'Asset not found' });
    return;
  }
  res.json(asset);
});

// AccessRequestController.java: GET /api/v1/access-requests
app.get('/api/v1/access-requests', (_req: Request, res: Response) => {
  res.json(Array.from(accessRequests.values()));
});

// AccessRequestController.java: POST /api/v1/access-requests
app.post('/api/v1/access-requests', (req: Request, res: Response) => {
  const body = req.body ?? {};
  const assetId = typeof body.assetId === 'string' ? body.assetId.trim() : '';
  const justification = typeof body.justification === 'string' ? body.justification.trim() : '';
  const ticketReference = typeof body.ticketReference === 'string' ? body.ticketReference.trim() : '';
  const accessLevel = typeof body.accessLevel === 'string' ? body.accessLevel.trim() : '';
  const requestedMinutes = Number(body.requestedMinutes);

  if (!assetId || !justification || !ticketReference || !accessLevel) {
    res.status(400).json({ error: 'assetId, justification, ticketReference, and accessLevel are required' });
    return;
  }
  if (!Number.isInteger(requestedMinutes) || requestedMinutes < 5 || requestedMinutes > 240) {
    res.status(400).json({ error: 'requestedMinutes must be an integer between 5 and 240' });
    return;
  }

  const record: RequestRecord = {
    id: crypto.randomUUID(),
    assetId,
    requester: getSubject(req, 'pam-user-preview'),
    justification,
    ticketReference,
    requestedMinutes,
    accessLevel,
    status: 'PENDING',
    approver: null,
    createdAt: new Date().toISOString(),
    expiresAt: null,
  };
  accessRequests.set(record.id, record);
  res.status(201).json(record);
});

// AccessRequestController.java: POST /api/v1/access-requests/{id}/decision
app.post('/api/v1/access-requests/:id/decision', (req: Request, res: Response) => {
  const existing = accessRequests.get(req.params.id);
  if (!existing) {
    res.status(404).json({ error: 'Access request not found' });
    return;
  }
  const body = req.body ?? {};
  const decision = typeof body.decision === 'string' ? body.decision.trim() : '';
  const comment = typeof body.comment === 'string' ? body.comment.trim() : '';
  if (!decision || !comment) {
    res.status(400).json({ error: 'decision and comment are required' });
    return;
  }

  const approver = getSubject(req, 'pam-approver-preview');
  if (existing.requester === approver) {
    res.status(403).json({ error: 'Self-approval prohibited' });
    return;
  }
  if (existing.status !== 'PENDING') {
    res.status(409).json({ error: 'Request already decided' });
    return;
  }
  if (decision !== 'APPROVE' && decision !== 'REJECT') {
    res.status(400).json({ error: 'decision must be APPROVE or REJECT' });
    return;
  }

  const approved = decision === 'APPROVE';
  const updated: RequestRecord = {
    ...existing,
    status: approved ? 'APPROVED' : 'REJECTED',
    approver,
    expiresAt: approved
      ? new Date(Date.now() + existing.requestedMinutes * 60_000).toISOString()
      : null,
  };
  accessRequests.set(existing.id, updated);
  res.json(updated);
});

// intelligence/app/main.py: GET /health (mounted under /api/v1/intelligence/health)
app.get('/api/v1/intelligence/health', (_req: Request, res: Response) => {
  res.json({ status: 'UP', service: 'pam-intelligence' });
});

// intelligence/app/main.py: POST /v1/score (explainable baseline heuristic)
function handleScore(req: Request, res: Response) {
  const body = req.body ?? {};
  const failedLogins1h = Number(body.failed_logins_1h);
  const distinctAssets24h = Number(body.distinct_assets_24h);
  const offHours = Boolean(body.off_hours ?? false);
  const privilegedCommandCount = Number(body.privileged_command_count);
  const newSourceIp = Boolean(body.new_source_ip ?? false);
  const approvedTicket = body.approved_ticket !== undefined ? Boolean(body.approved_ticket) : true;

  if (
    !Number.isInteger(failedLogins1h) || failedLogins1h < 0 || failedLogins1h > 10000 ||
    !Number.isInteger(distinctAssets24h) || distinctAssets24h < 0 || distinctAssets24h > 10000 ||
    !Number.isInteger(privilegedCommandCount) || privilegedCommandCount < 0 || privilegedCommandCount > 100000
  ) {
    res.status(400).json({ error: 'Invalid activity metrics' });
    return;
  }

  let score = 0;
  const reasons: string[] = [];
  if (failedLogins1h >= 5) {
    score += 20;
    reasons.push('Repeated failed authentication');
  }
  if (distinctAssets24h >= 8) {
    score += 15;
    reasons.push('Unusually broad asset access');
  }
  if (offHours) {
    score += 10;
    reasons.push('Access outside approved business hours');
  }
  if (privilegedCommandCount >= 40) {
    score += 20;
    reasons.push('High privileged command volume');
  }
  if (newSourceIp) {
    score += 15;
    reasons.push('New source IP');
  }
  if (!approvedTicket) {
    score += 30;
    reasons.push('No approved change or access ticket');
  }
  score = Math.min(score, 100);
  const severity = score >= 80 ? 'CRITICAL' : score >= 60 ? 'HIGH' : score >= 30 ? 'MEDIUM' : 'LOW';

  res.json({
    risk_score: score,
    severity,
    reasons,
    decision: score >= 60 ? 'REVIEW_REQUIRED' : 'ADVISORY_ONLY',
    autonomous_access_grant: false,
  });
}

app.post('/api/v1/intelligence/score', handleScore);
app.post('/v1/score', handleScore);

async function start() {
  if (IS_PROD && fs.existsSync(FRONTEND_DIST)) {
    app.use(express.static(FRONTEND_DIST));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(FRONTEND_DIST, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      root: FRONTEND_ROOT,
      configFile: path.resolve(FRONTEND_ROOT, 'vite.config.ts'),
      server: {
        middlewareMode: true,
        host: HOST,
        port: PORT,
        allowedHosts: true,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, HOST, () => {
    console.log(`Bank PAM server listening on http://${HOST}:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start Bank PAM server:', err);
  process.exit(1);
});
