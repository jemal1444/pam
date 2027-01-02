import type http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import { WebSocketServer, type WebSocket } from 'ws';
import { Client as SshClient, type ClientChannel } from 'ssh2';
import {
  consumeProxyTicket,
  isPrivateOrMetadataProbeBlocked,
  validateOutboundHttpUrl,
} from './server-security.ts';

// ==========================================
// 1. Real TCP Socket Reachability Probe
// ==========================================
export type TcpProbeResult = {
  reachable: boolean;
  latencyMs: number;
  probeMethod: 'TCP_CONNECT' | 'TLS_HANDSHAKE';
  host: string;
  port: number;
  error?: string;
};

export function tcpProbeHost(host: string, port: number, timeoutMs = 2500, useTls = false): Promise<TcpProbeResult> {
  const cleanHost = host.trim();
  if (!cleanHost || !Number.isFinite(port) || port < 1 || port > 65535) {
    return Promise.resolve({
      reachable: false,
      latencyMs: 0,
      probeMethod: useTls ? 'TLS_HANDSHAKE' : 'TCP_CONNECT',
      host: cleanHost,
      port,
      error: 'Invalid host or port.',
    });
  }
  if (isPrivateOrMetadataProbeBlocked(cleanHost)) {
    return Promise.resolve({
      reachable: false,
      latencyMs: 0,
      probeMethod: useTls ? 'TLS_HANDSHAKE' : 'TCP_CONNECT',
      host: cleanHost,
      port,
      error: 'Blocked metadata endpoint.',
    });
  }
  return new Promise((resolve) => {
    const start = performance.now();
    let settled = false;
    const finish = (res: Omit<TcpProbeResult, 'host' | 'port' | 'probeMethod'>) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({
        ...res,
        host: cleanHost,
        port,
        probeMethod: useTls ? 'TLS_HANDSHAKE' : 'TCP_CONNECT',
      });
    };

    const socket = useTls
      ? tls.connect({ host: cleanHost, port, servername: cleanHost, timeout: timeoutMs }, () => {
          finish({ reachable: true, latencyMs: Math.max(1, Math.round(performance.now() - start)) });
        })
      : net.createConnection({ host: cleanHost, port, timeout: timeoutMs }, () => {
          finish({ reachable: true, latencyMs: Math.max(1, Math.round(performance.now() - start)) });
        });

    socket.setTimeout(timeoutMs, () => {
      finish({ reachable: false, latencyMs: Math.round(performance.now() - start), error: 'Connection timed out' });
    });
    socket.on('error', (err) => {
      finish({
        reachable: false,
        latencyMs: Math.round(performance.now() - start),
        error: (err as NodeJS.ErrnoException).code || err.message || 'Unreachable',
      });
    });
  });
}

// ==========================================
// 2. Real SIEM Forwarding Queue
// ==========================================
type SiemQueueEvent = {
  eventId: string;
  eventType: string;
  actor: string;
  resourceType: string;
  resourceId: string;
  framework: string;
  summary: string;
  eventHash: string;
  createdAt: string;
};

const siemQueue: SiemQueueEvent[] = [];
const MAX_SIEM_QUEUE = 500;
let siemStats = {
  deliveredCount: 0,
  failedCount: 0,
  lastSync: 'Never',
  lastError: null as string | null,
};

export function getSiemDeliveryStatus() {
  const webhookUrl = process.env.SIEM_WEBHOOK_URL?.trim() || '';
  const elasticUrl = process.env.ELASTICSEARCH_URL?.trim() || '';
  const elasticKey = process.env.ELASTICSEARCH_API_KEY?.trim() || '';
  const configured = Boolean(webhookUrl || (elasticUrl && elasticKey && !/^(REPLACE_WITH_|CHANGEME)/i.test(elasticKey)));
  return {
    configured,
    mode: webhookUrl ? 'webhook' : elasticKey ? 'elasticsearch' : 'queued-local',
    endpoint: webhookUrl || elasticUrl || 'Not configured',
    queuedCount: siemQueue.length,
    ...siemStats,
  };
}

export function enqueueSiemEvent(ev: SiemQueueEvent) {
  if (siemQueue.length >= MAX_SIEM_QUEUE) siemQueue.shift();
  siemQueue.push(ev);
}

export async function flushSiemQueue(): Promise<{ flushed: number; remaining: number; ok: boolean; error?: string }> {
  const webhookUrl = process.env.SIEM_WEBHOOK_URL?.trim() || '';
  const elasticUrl = process.env.ELASTICSEARCH_URL?.trim().replace(/\/$/, '') || '';
  const elasticKey = process.env.ELASTICSEARCH_API_KEY?.trim() || '';
  const targetUrl = webhookUrl || (elasticKey ? `${elasticUrl}/bank-pam-audit/_doc` : '');
  if (!targetUrl) {
    return { flushed: 0, remaining: siemQueue.length, ok: false, error: 'SIEM_WEBHOOK_URL or ELASTICSEARCH_API_KEY is not configured.' };
  }
  const check = validateOutboundHttpUrl(targetUrl);
  if (!check.ok) {
    siemStats.lastError = check.error ?? 'Blocked SIEM endpoint';
    return { flushed: 0, remaining: siemQueue.length, ok: false, error: siemStats.lastError };
  }
  const batch = siemQueue.splice(0, 50);
  if (batch.length === 0) return { flushed: 0, remaining: 0, ok: true };
  try {
    const res = await fetch(targetUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(elasticKey ? { Authorization: `ApiKey ${elasticKey}` } : {}),
        ...(process.env.SIEM_WEBHOOK_TOKEN?.trim()
          ? { Authorization: `Bearer ${process.env.SIEM_WEBHOOK_TOKEN.trim()}` }
          : {}),
      },
      body: JSON.stringify(webhookUrl ? { source: 'bank-pam', events: batch } : batch[0]),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      siemQueue.unshift(...batch);
      siemStats.failedCount += 1;
      siemStats.lastError = `SIEM HTTP ${res.status}`;
      return { flushed: 0, remaining: siemQueue.length, ok: false, error: siemStats.lastError };
    }
    siemStats.deliveredCount += batch.length;
    siemStats.lastSync = new Date().toISOString();
    siemStats.lastError = null;
    return { flushed: batch.length, remaining: siemQueue.length, ok: true };
  } catch (err) {
    siemQueue.unshift(...batch);
    siemStats.failedCount += 1;
    siemStats.lastError = err instanceof Error ? err.message : 'SIEM delivery error';
    return { flushed: 0, remaining: siemQueue.length, ok: false, error: siemStats.lastError };
  }
}

// ==========================================
// 3. Real ITSM Change Ticket Verification
// ==========================================
export async function verifyItsmTicket(ticketId: string): Promise<{
  verified: boolean;
  source: 'itsm-api' | 'format-policy';
  status: string;
  detail: string;
}> {
  const clean = ticketId.trim();
  const formatValid = /^(CHG|INC|JMP|MNT|SR|BG)-\d{4}-\d{3,6}$/i.test(clean);
  const itsmUrl = process.env.ITSM_API_URL?.trim().replace(/\/$/, '') || '';
  const itsmKey = process.env.ITSM_API_KEY?.trim() || '';
  if (!itsmUrl || !itsmKey) {
    return {
      verified: formatValid,
      source: 'format-policy',
      status: formatValid ? 'Format Valid (ITSM API Unconfigured)' : 'Invalid Format',
      detail: formatValid
        ? 'Ticket matches banking format; Maker-Checker manual review required until ITSM_API_URL is configured.'
        : 'Expected format like CHG-2027-1042 or INC-2027-0091.',
    };
  }
  const check = validateOutboundHttpUrl(itsmUrl);
  if (!check.ok) {
    return { verified: false, source: 'itsm-api', status: 'Blocked URL', detail: check.error ?? 'Blocked ITSM endpoint' };
  }
  try {
    const res = await fetch(`${itsmUrl}/tickets/${encodeURIComponent(clean)}`, {
      headers: { Authorization: `Bearer ${itsmKey}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) {
      return { verified: false, source: 'itsm-api', status: `HTTP ${res.status}`, detail: 'ITSM ticket lookup rejected or not found.' };
    }
    const data = (await res.json()) as { status?: string; approved?: boolean };
    const approved = Boolean(data.approved || ['APPROVED', 'SCHEDULED', 'IN_PROGRESS'].includes(String(data.status).toUpperCase()));
    return {
      verified: approved,
      source: 'itsm-api',
      status: data.status ?? (approved ? 'APPROVED' : 'PENDING'),
      detail: approved ? 'Live ITSM ticket verified and approved.' : 'ITSM ticket exists but is not yet approved.',
    };
  } catch (err) {
    return { verified: false, source: 'itsm-api', status: 'Unreachable', detail: err instanceof Error ? err.message : 'ITSM timeout' };
  }
}

// ==========================================
// 4. Real Live SSH Bastion WebSocket Proxy
// ==========================================
const DANGEROUS_COMMAND_PATTERNS: Array<{ re: RegExp; reason: string }> = [
  { re: /\bdrop\s+database\b/i, reason: 'Blocked destructive SQL DROP DATABASE' },
  { re: /\btruncate\s+table\b/i, reason: 'Blocked destructive TRUNCATE TABLE' },
  { re: /\bexpdp\b.*customer|kyc/i, reason: 'Blocked bulk KYC/customer export' },
  { re: /\brm\s+-rf\s+\/(\s|$)/i, reason: 'Blocked root filesystem wipe' },
  { re: /\bmkfs(\.\w+)?\s+/i, reason: 'Blocked filesystem format command' },
  { re: /\b(shutdown|poweroff|halt)\b/i, reason: 'Blocked unscheduled host shutdown' },
];

type ActiveProxyHandle = {
  ws: WebSocket;
  ssh?: SshClient;
  stream?: ClientChannel;
  operator: string;
};

const activeProxyHandles = new Map<string, ActiveProxyHandle>();

export function terminateLiveProxySession(sessionId: string): boolean {
  const handle = activeProxyHandles.get(sessionId);
  if (!handle) return false;
  try {
    handle.ws.send(JSON.stringify({ type: 'error', message: '[PAM KILL SWITCH] Session terminated immediately by Security Operations.' }));
    handle.stream?.end();
    handle.ssh?.end();
    handle.ws.close(1000, 'Terminated by SOC');
  } catch {
    // ignore close race
  }
  activeProxyHandles.delete(sessionId);
  return true;
}

export function getActiveProxyCount(): number {
  return activeProxyHandles.size;
}

export function attachSshProxyWebSocket(
  httpServer: http.Server,
  deps: {
    resolveCredential: (vaultItemId: string) => { secret: string; credentialType: string } | null;
    onCommandRecorded: (
      sessionId: string,
      entry: { command: string; output: string; flagged: boolean; flagReason?: string },
    ) => void;
    onSessionClosed: (sessionId: string, reason: string) => void;
  },
) {
  const wss = new WebSocketServer({ server: httpServer, path: '/api/v1/proxy/ws' });

  wss.on('connection', (ws, req) => {
    const reqUrl = new URL(req.url ?? '/', 'http://localhost');
    const ticketCode = reqUrl.searchParams.get('ticket') ?? '';
    const ticket = consumeProxyTicket(ticketCode);
    if (!ticket) {
      ws.send(JSON.stringify({ type: 'error', message: 'Invalid or expired one-time Jump Proxy ticket.' }));
      ws.close(4001, 'Invalid ticket');
      return;
    }

    if (isPrivateOrMetadataProbeBlocked(ticket.targetHost)) {
      ws.send(JSON.stringify({ type: 'error', message: 'Target host blocked by SSRF security policy.' }));
      ws.close(4003, 'Blocked host');
      return;
    }

    const cred = ticket.vaultItemId ? deps.resolveCredential(ticket.vaultItemId) : null;
    const handle: ActiveProxyHandle = { ws, operator: ticket.operator };
    activeProxyHandles.set(ticket.sessionId, handle);

    const send = (payload: Record<string, unknown>) => {
      if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(payload));
    };

    send({
      type: 'status',
      message: `Connecting SSH bastion proxy -> ${ticket.username}@${ticket.targetHost}:${ticket.targetPort} (WORM recording active)...`,
    });

    if (!cred) {
      send({
        type: 'error',
        message: `No vaulted credential linked for ${ticket.targetHost}. Bind a sealed SSH Key or Password entry in Credential Vault to establish a live SSH tunnel.`,
      });
      deps.onSessionClosed(ticket.sessionId, 'Missing vaulted credential');
      activeProxyHandles.delete(ticket.sessionId);
      ws.close(4004, 'Credential required');
      return;
    }

    const ssh = new SshClient();
    handle.ssh = ssh;
    let lineBuffer = '';
    let outputBuffer = '';

    ssh.on('ready', () => {
      send({ type: 'connected', target: `${ticket.targetHost}:${ticket.targetPort}`, sessionId: ticket.sessionId });
      deps.onCommandRecorded(ticket.sessionId, {
        command: `ssh ${ticket.username}@${ticket.targetHost} -p ${ticket.targetPort}`,
        output: 'Live SSH bastion tunnel established with zero-credential injection.',
        flagged: false,
      });

      ssh.shell({ term: 'xterm-256color', cols: 100, rows: 30 }, (err, stream) => {
        if (err) {
          send({ type: 'error', message: `Shell allocation failed: ${err.message}` });
          ssh.end();
          return;
        }
        handle.stream = stream;

        stream.on('data', (chunk: Buffer) => {
          const text = chunk.toString('utf8');
          outputBuffer = (outputBuffer + text).slice(-2000);
          send({ type: 'data', data: text });
        });

        stream.stderr.on('data', (chunk: Buffer) => {
          const text = chunk.toString('utf8');
          outputBuffer = (outputBuffer + text).slice(-2000);
          send({ type: 'data', data: text });
        });

        stream.on('close', () => {
          deps.onSessionClosed(ticket.sessionId, 'Remote SSH stream closed');
          activeProxyHandles.delete(ticket.sessionId);
          ws.close(1000, 'Stream closed');
        });
      });
    });

    ssh.on('error', (err) => {
      send({
        type: 'error',
        message: `Live SSH connection failed (${ticket.targetHost}:${ticket.targetPort}): ${err.message}`,
      });
      deps.onCommandRecorded(ticket.sessionId, {
        command: `ssh ${ticket.username}@${ticket.targetHost} -p ${ticket.targetPort}`,
        output: `[PROXY CONNECT ERROR] ${err.message}`,
        flagged: false,
      });
      deps.onSessionClosed(ticket.sessionId, `SSH error: ${err.message}`);
      activeProxyHandles.delete(ticket.sessionId);
      ws.close(4005, 'SSH error');
    });

    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf8')) as { type?: string; data?: string; cols?: number; rows?: number };
        if (msg.type === 'resize' && handle.stream && msg.cols && msg.rows) {
          handle.stream.setWindow(msg.rows, msg.cols, 0, 0);
          return;
        }
        if (msg.type === 'input' && typeof msg.data === 'string' && handle.stream) {
          const data = msg.data;
          if (data.includes('\r') || data.includes('\n')) {
            const cmd = (lineBuffer + data).replace(/[\r\n]+/g, '').trim();
            lineBuffer = '';
            const violation = DANGEROUS_COMMAND_PATTERNS.find((p) => p.re.test(cmd));
            if (violation) {
              send({ type: 'data', data: `\r\n[PAM POLICY BLOCKED] ${violation.reason}\r\n` });
              deps.onCommandRecorded(ticket.sessionId, {
                command: cmd,
                output: `[PAM BLOCKED] ${violation.reason}`,
                flagged: true,
                flagReason: violation.reason,
              });
              handle.stream.write('\x03'); // Ctrl+C abort
              return;
            }
            if (cmd) {
              deps.onCommandRecorded(ticket.sessionId, {
                command: cmd,
                output: outputBuffer.slice(-400),
                flagged: false,
              });
              outputBuffer = '';
            }
          } else {
            lineBuffer = (lineBuffer + data).slice(0, 512);
          }
          handle.stream.write(data);
        }
      } catch {
        // ignore malformed client frame
      }
    });

    ws.on('close', () => {
      handle.stream?.end();
      handle.ssh?.end();
      activeProxyHandles.delete(ticket.sessionId);
    });

    try {
      const connectOpts: Record<string, unknown> = {
        host: ticket.targetHost,
        port: ticket.targetPort,
        username: ticket.username,
        readyTimeout: 6000,
      };
      if (cred.credentialType === 'SSH Key') {
        connectOpts.privateKey = cred.secret;
      } else {
        connectOpts.password = cred.secret;
      }
      ssh.connect(connectOpts);
    } catch (err) {
      send({ type: 'error', message: err instanceof Error ? err.message : 'Unable to initiate SSH handshake.' });
      activeProxyHandles.delete(ticket.sessionId);
      ws.close(4005, 'Connect error');
    }
  });
}
