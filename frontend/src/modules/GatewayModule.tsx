import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  FileJson,
  Globe,
  KeyRound,
  Lock,
  MonitorPlay,
  Network,
  Plus,
  Power,
  Radar,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldCheck,
  StopCircle,
  Terminal,
  Trash2,
  Wifi,
  WifiOff,
  Zap,
} from 'lucide-react';
import { ModalShell, Panel, PanelHeader, StatusText, TabStrip } from '../components/ui';
import { apiDownloadBlob, apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import type { Asset, GatewayNode, RecordedSession, VaultItem } from '../types';

const PROTOCOL_FILTERS = ['All', 'SSH', 'RDP', 'Linux', 'DB', 'Web Admin', 'K8s'] as const;

const REMOTE_PROTOCOLS = [
  { value: 'SSH', label: 'SSH (Linux / Unix)', defaultPort: 22 },
  { value: 'RDP', label: 'RDP (Windows Server)', defaultPort: 3389 },
  { value: 'HTTPS', label: 'Web Admin (HTTPS)', defaultPort: 443 },
  { value: 'ORACLE', label: 'Oracle DB', defaultPort: 1521 },
  { value: 'POSTGRES', label: 'PostgreSQL DB', defaultPort: 5432 },
  { value: 'MYSQL', label: 'MySQL / MariaDB', defaultPort: 3306 },
  { value: 'KUBERNETES', label: 'Kubernetes API', defaultPort: 6443 },
  { value: 'POWERSHELL', label: 'PowerShell / WinRM', defaultPort: 5986 },
  { value: 'NETWORK_CLI', label: 'Network CLI (Cisco/FW)', defaultPort: 22 },
  { value: 'SWIFT', label: 'SWIFT Isolated Zone', defaultPort: 443 },
] as const;

const PROTOCOL_MATRIX = [
  { protocol: 'SSH', target: 'Linux & Unix administration', control: 'Short-lived OpenSSH certificates, command recording' },
  { protocol: 'RDP', target: 'Windows server administration', control: 'NLA enforced, video recording, drive/clipboard blocked' },
  { protocol: 'HTTPS', target: 'Firewall & web console admin', control: 'Reverse proxy isolation, session capture' },
  { protocol: 'Oracle', target: 'Core banking & RAC databases', control: 'DB proxy, DDL/DML audit, bulk export block' },
  { protocol: 'MySQL', target: 'Digital wallet & web databases', control: 'Read-only profiles, ephemeral leases' },
  { protocol: 'Kubernetes', target: 'Cluster & OpenShift workloads', control: 'Short-lived kubeconfig certs, namespace RBAC' },
  { protocol: 'PowerShell', target: 'Restricted Windows / Exchange', control: 'Constrained Language Mode, transcript logging' },
  { protocol: 'Network CLI', target: 'Cisco switches & routers', control: 'CLI keystroke recording, pre-change backup' },
  { protocol: 'SWIFT', target: 'Alliance Access / Lite2', control: 'Isolated subnet, named-user dual custody' },
];

const ARCH_DIAGRAMS = [
  {
    title: 'Privileged Access Management Environment',
    subtitle: 'AIM, CCP, PSM, PSMP, PVWA with Central Vault & DR Vault',
    src: '/assets/aistudio/Privileged_Access_Msanagement_Environment_b8e4f1a5.jpg',
  },
  {
    title: 'Secure Jump Server & Brokered Gateway',
    subtitle: 'External vendor / technician zone, Corporate LAN, Jump Clients & Password Safe',
    src: '/assets/aistudio/Secure_jump_server_and_gateway_e1b87540.jpg',
  },
  {
    title: 'Target Banking PAM Architecture',
    subtitle: 'AD/MFA/TOTP/SAML auth, Access Manager, Job Engine, Session Manager & Identity Vault',
    src: '/assets/aistudio/Target_architecture_0bba60a1.jpg',
  },
];

type ProbeResult = {
  reachable: boolean;
  latencyMs: number;
  port: number;
  tlsVerified: boolean;
  checkedAt: string;
};

type GatewayPingSample = {
  timestamp: string;
  latencyMs: number;
  jitterMs: number;
  packetLossPct: number;
  tcpHandshakeMs: number;
  tlsVerified: boolean;
  reachable: boolean;
};

type GatewayPingTelemetry = {
  ok: boolean;
  gatewayId: string;
  name: string;
  region: string;
  status: GatewayNode['status'];
  reachable: boolean;
  latencyMs: number;
  jitterMs: number;
  packetLossPct: number;
  tcpHandshakeMs: number;
  tlsVerified: boolean;
  certExpiresDays: number;
  checkedAt: string;
  history: GatewayPingSample[];
  message?: string;
};

type GatewayLogRow = {
  eventId: string;
  seq: number;
  timestamp: string;
  actor: string;
  eventType: string;
  category: 'connection' | 'telemetry' | 'security' | 'session';
  gatewayId: string;
  gatewayName: string;
  resourceType: string;
  resourceId: string;
  framework: string;
  summary: string;
  eventHash: string;
};

type JumpSessionLogRow = {
  sessionId: string;
  user: string;
  role: string;
  target: string;
  protocol: string;
  sourceIp: string;
  gatewayNode: string;
  status: string;
  riskLevel: string;
  startedAt: string;
  durationSec: number;
  ticketRef: string;
  commandCount: number;
  flaggedCommands: number;
  fileTransfers: number;
  clipboardEvents: number;
  recordingHash: string;
};

type GatewayLogsResponse = {
  generatedAt: string;
  connectionLogs: GatewayLogRow[];
  jumpSessions: JumpSessionLogRow[];
  totalRecords: number;
};

function defaultPortForProtocol(proto: string): number {
  return REMOTE_PROTOCOLS.find((p) => p.value === proto)?.defaultPort ?? 22;
}

function buildCliSnippet(params: {
  operator: string;
  gatewayName: string;
  hostname: string;
  protocol: string;
  port?: number;
}): string {
  const proto = params.protocol.toUpperCase();
  const port = params.port ?? defaultPortForProtocol(proto);
  const gw = params.gatewayName || 'gw-dc1-01.bank.local';
  const host = params.hostname || 'target.bank.local';
  const user = params.operator || 'admin';

  switch (proto) {
    case 'SSH':
    case 'NETWORK_CLI':
      return `ssh -J ${user}@${gw} ${user}@${host} -p ${port}`;
    case 'RDP':
      return `mstsc /v:${gw}:${port} /admin  # Broker -> ${host}`;
    case 'POSTGRES':
      return `psql "host=${gw} port=${port} dbname=prod user=${user} sslmode=verify-full"  # -> ${host}`;
    case 'ORACLE':
      return `sqlplus ${user}@//${gw}:${port}/${host}`;
    case 'MYSQL':
      return `mysql -h ${gw} -P ${port} -u ${user} --ssl-mode=VERIFY_IDENTITY  # -> ${host}`;
    case 'KUBERNETES':
      return `kubectl --server=https://${gw}:${port} --as=${user} get pods  # -> ${host}`;
    case 'POWERSHELL':
      return `Enter-PSSession -ComputerName ${gw} -Port ${port} -UseSSL  # Broker -> ${host}`;
    case 'SWIFT':
    case 'HTTPS':
      return `curl -fsS --tlsv1.3 https://${gw}/proxy/${host}:${port}`;
    default:
      return `ssh -J ${user}@${gw} ${user}@${host} -p ${port}`;
  }
}

function matchesJumpFilter(asset: Asset, filter: (typeof PROTOCOL_FILTERS)[number]): boolean {
  const p = asset.protocol.toUpperCase();
  const os = asset.osVersion.toLowerCase();
  switch (filter) {
    case 'All':
      return true;
    case 'SSH':
      return p === 'SSH' || p === 'NETWORK_CLI';
    case 'RDP':
      return p === 'RDP' || p === 'POWERSHELL';
    case 'Linux':
      return os.includes('rhel') || os.includes('ubuntu') || os.includes('linux') || os.includes('centos') || os.includes('ol8');
    case 'DB':
      return p === 'ORACLE' || p === 'MYSQL' || p === 'POSTGRES' || asset.category === 'Database';
    case 'Web Admin':
      return p === 'HTTPS' || p === 'SWIFT';
    case 'K8s':
      return p === 'KUBERNETES' || asset.category === 'Container';
  }
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(objectUrl);
}

function latencyToneClass(latencyMs: number, reachable = true): string {
  if (!reachable || latencyMs >= 75) return 'text-rose-400';
  if (latencyMs >= 25) return 'text-amber-400';
  return 'text-emerald-400';
}

function latencyBarClass(latencyMs: number, reachable = true): string {
  if (!reachable || latencyMs >= 75) return 'bg-rose-500';
  if (latencyMs >= 25) return 'bg-amber-400';
  return 'bg-emerald-400';
}

export function GatewayModule({
  gateways,
  assets,
  vaultItems,
  sessions = [],
  currentOperator,
  requireMfa,
  onLaunchProxySession,
  onAttachSession,
  onWatchReplay,
  onRefresh,
  onNotify,
}: {
  gateways: GatewayNode[];
  assets: Asset[];
  vaultItems: VaultItem[];
  sessions?: RecordedSession[];
  currentOperator: string;
  requireMfa?: (actionLabel: string, callback: () => Promise<void>) => void;
  onLaunchProxySession: (session: RecordedSession) => Promise<void>;
  onAttachSession?: (session: RecordedSession) => void;
  onWatchReplay?: (session: RecordedSession) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [tab, setTab] = useState<'jump' | 'nodes' | 'logs' | 'protocols' | 'architecture'>('jump');
  const [protocolFilter, setProtocolFilter] = useState<(typeof PROTOCOL_FILTERS)[number]>('All');
  const [query, setQuery] = useState('');
  const [connectingId, setConnectingId] = useState<string | null>(null);
  const [connectingStage, setConnectingStage] = useState<'ping' | 'proxy' | null>(null);
  const [probingAssetId, setProbingAssetId] = useState<string | null>(null);
  const [probeResults, setProbeResults] = useState<Record<string, ProbeResult>>({});
  const [gatewayBusyId, setGatewayBusyId] = useState<string | null>(null);

  // Live ping & latency telemetry state
  const [pingResults, setPingResults] = useState<Record<string, GatewayPingTelemetry>>({});
  const [pingingId, setPingingId] = useState<string | null>(null);
  const [pingingAll, setPingingAll] = useState(false);
  const [autoPing, setAutoPing] = useState(false);

  // Gateway connection logs & export state
  const [logsData, setLogsData] = useState<GatewayLogsResponse | null>(null);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logGatewayFilter, setLogGatewayFilter] = useState('all');
  const [logCategoryFilter, setLogCategoryFilter] = useState<'all' | 'connection' | 'telemetry' | 'security' | 'session'>('all');
  const [logSearch, setLogSearch] = useState('');
  const [exportBusy, setExportBusy] = useState<'csv' | 'json' | null>(null);

  // Quick Remote Connect Modal
  const [quickOpen, setQuickOpen] = useState(false);
  const [qName, setQName] = useState('');
  const [qHost, setQHost] = useState('');
  const [qIp, setQIp] = useState('');
  const [qProtocol, setQProtocol] = useState('SSH');
  const [qPort, setQPort] = useState(22);
  const [qGateway, setQGateway] = useState(gateways[0]?.id ?? 'gw-dc1-01');
  const [qCredRef, setQCredRef] = useState('');
  const [qTicket, setQTicket] = useState('');
  const [qMaxDuration, setQMaxDuration] = useState(60);
  const [qIdleTimeout, setQIdleTimeout] = useState(15);
  const [qClipboardPolicy, setQClipboardPolicy] = useState<'BLOCKED' | 'READ_ONLY'>('BLOCKED');
  const [qFileTransferPolicy, setQFileTransferPolicy] = useState<'BLOCKED' | 'MONITORED_SFTP'>('BLOCKED');
  const [qSaveTarget, setQSaveTarget] = useState(true);
  const [qBusy, setQBusy] = useState(false);
  const [qStage, setQStage] = useState<'ping' | 'connect' | null>(null);

  // Add Remote Target Modal
  const [addOpen, setAddOpen] = useState(false);
  const [tName, setTName] = useState('');
  const [tHost, setTHost] = useState('');
  const [tIp, setTIp] = useState('');
  const [tCategory, setTCategory] = useState<Asset['category']>('Infrastructure');
  const [tProtocol, setTProtocol] = useState('SSH');
  const [tEnv, setTEnv] = useState<Asset['environment']>('PROD');
  const [tCrit, setTCrit] = useState<Asset['criticality']>('HIGH');
  const [tOs, setTOs] = useState('RHEL 9');
  const [tOwner, setTOwner] = useState('Infrastructure Ops');
  const [tBusy, setTBusy] = useState(false);

  // Add Gateway Node Modal
  const [addGwOpen, setAddGwOpen] = useState(false);
  const [gwName, setGwName] = useState('');
  const [gwRegion, setGwRegion] = useState('DC1 — Production');
  const [gwMaxSessions, setGwMaxSessions] = useState(100);
  const [gwProtocols, setGwProtocols] = useState('SSH, RDP, HTTPS');
  const [gwNla, setGwNla] = useState(true);
  const [gwRecording, setGwRecording] = useState(true);
  const [gwBusy, setGwBusy] = useState(false);

  const canLaunch = canPerform(currentOperator, 'session:launch');
  const canManageAssets = canPerform(currentOperator, 'assets:manage');
  const canRotateVault = canPerform(currentOperator, 'vault:rotate');
  const canTerminate = canPerform(currentOperator, 'session:terminate');

  const healthyNodesCount = useMemo(
    () => gateways.filter((g) => g.status === 'Healthy').length,
    [gateways],
  );
  const nlaAllEnforced = useMemo(
    () => gateways.length > 0 && gateways.every((g) => g.nlaEnforced),
    [gateways],
  );
  const recordingAllReady = useMemo(
    () => gateways.length > 0 && gateways.every((g) => g.recordingReady),
    [gateways],
  );
  const liveSessions = useMemo(
    () => sessions.filter((s) => s.status === 'Live' || s.status === 'Flagged'),
    [sessions],
  );
  const primaryGateway = gateways.find((g) => g.status === 'Healthy') ?? gateways[0];
  const avgLiveRtt = useMemo(() => {
    const vals = gateways.map((g) => pingResults[g.id]?.latencyMs ?? g.latencyMs);
    if (vals.length === 0) return 0;
    return Math.round(vals.reduce((s, n) => s + n, 0) / vals.length);
  }, [gateways, pingResults]);

  const buildLogQueryParams = useCallback(() => {
    const params = new URLSearchParams();
    if (logGatewayFilter && logGatewayFilter !== 'all') params.set('gatewayId', logGatewayFilter);
    if (logCategoryFilter && logCategoryFilter !== 'all') params.set('category', logCategoryFilter);
    if (logSearch.trim()) params.set('search', logSearch.trim());
    const qs = params.toString();
    return qs ? `?${qs}` : '';
  }, [logCategoryFilter, logGatewayFilter, logSearch]);

  const loadGatewayLogs = useCallback(async (silent = false) => {
    if (!silent) setLogsLoading(true);
    try {
      const qs = buildLogQueryParams();
      const res = await apiFetch<GatewayLogsResponse>(`/api/v1/gateways/logs${qs}`);
      setLogsData(res);
    } catch (err) {
      if (!silent) {
        onNotify(err instanceof Error ? err.message : 'Unable to load gateway connection logs', 'error');
      }
    } finally {
      if (!silent) setLogsLoading(false);
    }
  }, [buildLogQueryParams, onNotify]);

  const runPingAll = useCallback(async (silent = false) => {
    setPingingAll(true);
    try {
      const res = await apiFetch<{
        ok: boolean;
        reachableCount: number;
        totalNodes: number;
        avgLatencyMs: number;
        results: GatewayPingTelemetry[];
      }>('/api/v1/gateways/ping', { method: 'POST' });
      const next: Record<string, GatewayPingTelemetry> = {};
      for (const r of res.results) {
        next[r.gatewayId] = r;
      }
      setPingResults((prev) => ({ ...prev, ...next }));
      await onRefresh();
      if (!silent) {
        onNotify(
          `Ping sweep complete: ${res.reachableCount}/${res.totalNodes} nodes reachable (avg RTT ${res.avgLatencyMs}ms).`,
          res.ok ? 'success' : 'error',
        );
      }
    } catch (err) {
      if (!silent) {
        onNotify(err instanceof Error ? err.message : 'Gateway ping sweep failed', 'error');
      }
    } finally {
      setPingingAll(false);
    }
  }, [onNotify, onRefresh]);

  const runPingSingle = useCallback(async (gwId: string, silent = false): Promise<GatewayPingTelemetry | null> => {
    setPingingId(gwId);
    try {
      const res = await apiFetch<GatewayPingTelemetry>(`/api/v1/gateways/${gwId}/ping`, {
        method: 'POST',
      });
      setPingResults((prev) => ({ ...prev, [gwId]: res }));
      await onRefresh();
      if (!silent) {
        onNotify(
          res.message ?? `${res.name}: ${res.latencyMs}ms RTT`,
          res.reachable ? 'success' : 'error',
        );
      }
      return res;
    } catch (err) {
      if (!silent) {
        onNotify(err instanceof Error ? err.message : 'Gateway ping failed', 'error');
      }
      return null;
    } finally {
      setPingingId(null);
    }
  }, [onNotify, onRefresh]);

  useEffect(() => {
    if (tab === 'logs') {
      void loadGatewayLogs();
    }
  }, [tab, loadGatewayLogs]);

  useEffect(() => {
    if (!autoPing) return;
    const timer = window.setInterval(() => {
      void runPingAll(true);
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [autoPing, runPingAll]);

  async function handleExportGatewayLogs(format: 'csv' | 'json') {
    setExportBusy(format);
    try {
      const qs = buildLogQueryParams();
      const { blob, headers, filename } = await apiDownloadBlob(
        `/api/v1/gateways/logs/export.${format}${qs}`,
      );
      triggerBlobDownload(blob, filename);
      const count = headers.get('X-Export-Record-Count') ?? String(logsData?.totalRecords ?? 0);
      onNotify(
        `Exported gateway connection logs & jump activity (${count} records · ${format.toUpperCase()}).`,
        'success',
      );
      if (tab === 'logs') {
        void loadGatewayLogs(true);
      }
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : `Failed to export ${format.toUpperCase()} logs`, 'error');
    } finally {
      setExportBusy(null);
    }
  }

  const quickCliPreview = useMemo(() => {
    const selectedGw = gateways.find((g) => g.id === qGateway);
    return buildCliSnippet({
      operator: currentOperator,
      gatewayName: selectedGw?.name ?? primaryGateway?.name ?? 'gw-dc1-01.bank.local',
      hostname: qHost.trim() || 'target.bank.local',
      protocol: qProtocol,
      port: Number(qPort) || defaultPortForProtocol(qProtocol),
    });
  }, [currentOperator, gateways, primaryGateway, qGateway, qHost, qPort, qProtocol]);

  const selectedQuickGateway = gateways.find((g) => g.id === qGateway) ?? primaryGateway;
  const selectedQuickPing = selectedQuickGateway ? pingResults[selectedQuickGateway.id] : undefined;

  const filteredAssets = useMemo(() => {
    const q = query.toLowerCase();
    return assets.filter((a) => {
      if (!matchesJumpFilter(a, protocolFilter)) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        a.ip.includes(q) ||
        a.protocol.toLowerCase().includes(q)
      );
    });
  }, [assets, protocolFilter, query]);

  async function copyText(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      onNotify(`Copied ${label} to clipboard.`, 'success');
    } catch {
      onNotify('Clipboard access blocked by browser.', 'error');
    }
  }

  function openQuickConnect() {
    const gwId = primaryGateway?.id ?? gateways[0]?.id ?? 'gw-dc1-01';
    setQName('');
    setQHost('');
    setQIp('');
    setQProtocol('SSH');
    setQPort(22);
    setQGateway(gwId);
    setQCredRef('');
    setQTicket(`CHG-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 8999)}`);
    setQMaxDuration(60);
    setQIdleTimeout(15);
    setQClipboardPolicy('BLOCKED');
    setQFileTransferPolicy('BLOCKED');
    setQSaveTarget(true);
    setQStage(null);
    setQuickOpen(true);
    if (gwId && gateways.some((g) => g.id === gwId)) {
      void runPingSingle(gwId, true);
    }
  }

  function openAddTarget() {
    setTName('');
    setTHost('');
    setTIp('');
    setTCategory('Infrastructure');
    setTProtocol('SSH');
    setTEnv('PROD');
    setTCrit('HIGH');
    setTOs('RHEL 9');
    setTOwner('Infrastructure Ops');
    setAddOpen(true);
  }

  function openAddGateway() {
    setGwName('');
    setGwRegion('DC1 — Production');
    setGwMaxSessions(100);
    setGwProtocols('SSH, RDP, HTTPS');
    setGwNla(true);
    setGwRecording(true);
    setAddGwOpen(true);
  }

  async function handleConnectProxy(asset: Asset) {
    setConnectingId(asset.id);
    try {
      if (primaryGateway) {
        setConnectingStage('ping');
        const ping = await runPingSingle(primaryGateway.id, true);
        if (ping && !ping.reachable) {
          onNotify(
            `Launch blocked: gateway ${primaryGateway.name} is unreachable (${ping.status}). Activate a healthy node first.`,
            'error',
          );
          return;
        }
      }
      setConnectingStage('proxy');
      const session = await apiFetch<RecordedSession>('/api/v1/sessions/proxy-launch', {
        method: 'POST',
        body: JSON.stringify({
          assetId: asset.id,
          gatewayNode: primaryGateway?.id,
          maxDurationMinutes: 60,
          idleTimeoutMinutes: 15,
          clipboardPolicy: 'BLOCKED',
          fileTransferPolicy: 'BLOCKED',
        }),
      });
      await onLaunchProxySession(session);
      onNotify(`Isolated zero-credential proxy connected to ${asset.name}. Live recording active.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Proxy connection failed', 'error');
    } finally {
      setConnectingId(null);
      setConnectingStage(null);
    }
  }

  async function handleProbeTarget(asset: Asset) {
    setProbingAssetId(asset.id);
    try {
      const res = await apiFetch<ProbeResult & { ok: boolean; hostname: string }>(
        `/api/v1/assets/${asset.id}/probe`,
        { method: 'POST' },
      );
      setProbeResults((prev) => ({ ...prev, [asset.id]: res }));
      await onRefresh();
      onNotify(`Target ${asset.hostname}:${res.port} reachable (${res.latencyMs}ms · TLS verified).`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Target reachability probe failed', 'error');
    } finally {
      setProbingAssetId(null);
    }
  }

  async function handleQuickConnectSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!qHost.trim()) return;
    setQBusy(true);
    try {
      setQStage('ping');
      const ping = await runPingSingle(qGateway, true);
      if (ping && !ping.reachable) {
        onNotify(
          `Connection blocked: ${ping.name} is unreachable (${ping.status}). Select a healthy gateway node.`,
          'error',
        );
        return;
      }
      setQStage('connect');
      const session = await apiFetch<RecordedSession>('/api/v1/sessions/proxy-launch', {
        method: 'POST',
        body: JSON.stringify({
          targetName: qName.trim() || qHost.trim(),
          hostname: qHost.trim(),
          ip: qIp.trim() || qHost.trim(),
          protocol: qProtocol,
          port: Number(qPort) || defaultPortForProtocol(qProtocol),
          gatewayNode: qGateway,
          credentialRef: qCredRef.trim() || undefined,
          ticketRef: qTicket.trim() || undefined,
          maxDurationMinutes: qMaxDuration,
          idleTimeoutMinutes: qIdleTimeout,
          clipboardPolicy: qClipboardPolicy,
          fileTransferPolicy: qFileTransferPolicy,
          saveToInventory: qSaveTarget,
        }),
      });
      setQuickOpen(false);
      await onLaunchProxySession(session);
      onNotify(
        `Connected remotely to ${qHost.trim()}:${qPort} via ${qGateway} (${ping ? `${ping.latencyMs}ms RTT verified · ` : ''}${qMaxDuration}m cap).`,
        'success',
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Remote jump connection failed', 'error');
    } finally {
      setQBusy(false);
      setQStage(null);
    }
  }

  async function handleAddTargetSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!tName.trim() || !tHost.trim() || !tIp.trim()) return;
    setTBusy(true);
    try {
      await apiFetch<Asset>('/api/v1/assets', {
        method: 'POST',
        body: JSON.stringify({
          name: tName.trim(),
          hostname: tHost.trim(),
          ip: tIp.trim(),
          category: tCategory,
          protocol: tProtocol,
          environment: tEnv,
          criticality: tCrit,
          osVersion: tOs.trim() || 'Linux',
          ownerTeam: tOwner.trim() || 'Infrastructure Ops',
        }),
      });
      setAddOpen(false);
      await onRefresh();
      onNotify(`Added remote Jump Server target ${tName.trim()}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to register remote target', 'error');
    } finally {
      setTBusy(false);
    }
  }

  async function handleDeleteTarget(asset: Asset) {
    try {
      await apiFetch(`/api/v1/assets/${asset.id}`, { method: 'DELETE' });
      await onRefresh();
      onNotify(`Removed target ${asset.name} from Jump Inventory.`, 'info');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to delete target', 'error');
    }
  }

  async function handleAddGatewaySubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!gwName.trim()) return;
    setGwBusy(true);
    try {
      const parsedProtocols = gwProtocols
        .split(',')
        .map((p) => p.trim().toUpperCase())
        .filter(Boolean);
      await apiFetch<GatewayNode>('/api/v1/gateways', {
        method: 'POST',
        body: JSON.stringify({
          name: gwName.trim(),
          region: gwRegion.trim() || 'DC1 — Production',
          maxSessions: Number(gwMaxSessions) || 100,
          protocols: parsedProtocols.length > 0 ? parsedProtocols : ['SSH', 'RDP', 'HTTPS'],
          nlaEnforced: gwNla,
          recordingReady: gwRecording,
        }),
      });
      setAddGwOpen(false);
      await onRefresh();
      onNotify(`Registered production jump gateway ${gwName.trim()}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to add gateway node', 'error');
    } finally {
      setGwBusy(false);
    }
  }

  async function handleProbeGateway(gw: GatewayNode) {
    setGatewayBusyId(gw.id);
    try {
      const res = await apiFetch<{ message: string; telemetry?: GatewayPingTelemetry }>(
        `/api/v1/gateways/${gw.id}/probe`,
        { method: 'POST' },
      );
      if (res.telemetry) {
        setPingResults((prev) => ({ ...prev, [gw.id]: res.telemetry! }));
      }
      await onRefresh();
      onNotify(res.message, res.telemetry?.reachable === false ? 'error' : 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gateway health probe failed', 'error');
    } finally {
      setGatewayBusyId(null);
    }
  }

  async function handleSetGatewayMode(gw: GatewayNode, nextStatus: GatewayNode['status']) {
    setGatewayBusyId(gw.id);
    try {
      await apiFetch(`/api/v1/gateways/${gw.id}/mode`, {
        method: 'POST',
        body: JSON.stringify({ status: nextStatus }),
      });
      await onRefresh();
      onNotify(
        nextStatus === 'Healthy'
          ? `Activated ${gw.name} for production broker traffic.`
          : nextStatus === 'Failover'
          ? `Switched ${gw.name} to Failover mode (new proxy sessions blocked).`
          : `Drained ${gw.name} (set to ${nextStatus} maintenance mode).`,
        'info',
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to change gateway mode', 'error');
    } finally {
      setGatewayBusyId(null);
    }
  }

  async function handleRotateGatewayCert(gw: GatewayNode) {
    setGatewayBusyId(gw.id);
    try {
      const res = await apiFetch<{ message: string }>(`/api/v1/gateways/${gw.id}/rotate-cert`, {
        method: 'POST',
      });
      await onRefresh();
      onNotify(res.message, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'TLS certificate rotation failed', 'error');
    } finally {
      setGatewayBusyId(null);
    }
  }

  function handleTerminateLiveSession(ses: RecordedSession) {
    const execute = async () => {
      try {
        await apiFetch(`/api/v1/sessions/${ses.id}/terminate`, { method: 'POST' });
        await onRefresh();
        onNotify(`Terminated live jumper session ${ses.id} (${ses.target}).`, 'success');
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Termination denied', 'error');
      }
    };
    if (requireMfa) {
      requireMfa(`Terminate live jumper session ${ses.id} (${ses.target})`, execute);
    } else {
      void execute();
    }
  }

  return (
    <div className="space-y-5">
      {/* Production Readiness Status Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
        {[
          { label: 'TLS Verified', value: 'mTLS 1.3', ok: true, icon: ShieldCheck },
          { label: 'NLA Enforced', value: nlaAllEnforced ? 'All Nodes' : 'Partial', ok: nlaAllEnforced, icon: Shield },
          { label: 'WORM Recording', value: recordingAllReady ? 'Active' : 'Check', ok: recordingAllReady, icon: Lock },
          { label: 'Cluster Avg RTT', value: `${avgLiveRtt}ms`, ok: avgLiveRtt < 30, icon: Wifi },
          { label: 'Healthy Nodes', value: `${healthyNodesCount} / ${gateways.length}`, ok: healthyNodesCount > 0, icon: Server },
          { label: 'Live Sessions', value: String(liveSessions.length), ok: true, icon: Activity },
        ].map((stat) => (
          <div
            key={stat.label}
            className="bg-[#0e1628] border border-[#22324f] rounded-lg px-3 py-2.5 flex items-center gap-2.5"
          >
            <stat.icon size={15} className={stat.ok ? 'text-emerald-400 shrink-0' : 'text-amber-400 shrink-0'} />
            <div className="min-w-0">
              <div className="text-[11px] text-slate-400 truncate">{stat.label}</div>
              <div className="text-xs font-mono font-semibold text-white truncate">{stat.value}</div>
            </div>
          </div>
        ))}
      </div>

      {/* Modern Banking Jump Server Action Bar */}
      <Panel className="p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={!canLaunch}
            title={canLaunch ? 'Connect immediately to any remote host via Jump Server' : permissionDeniedReason(currentOperator, 'session:launch')}
            onClick={openQuickConnect}
            className="px-4 py-2 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 rounded-lg inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
          >
            <Zap size={15} /> Quick Remote Connect
          </button>
          <button
            type="button"
            disabled={!canManageAssets}
            title={canManageAssets ? 'Register a remote host into Jump Inventory' : permissionDeniedReason(currentOperator, 'assets:manage')}
            onClick={openAddTarget}
            className="px-4 py-2 text-sm font-medium bg-[#16243d] hover:bg-[#1f3254] disabled:opacity-40 border border-[#2c446e] text-slate-100 rounded-lg inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
          >
            <Plus size={15} /> Add Remote Target
          </button>
          <button
            type="button"
            disabled={pingingAll}
            onClick={() => void runPingAll()}
            className="px-3.5 py-2 text-xs font-medium bg-[#16243d] hover:bg-[#1f3254] disabled:opacity-40 border border-[#2c446e] text-emerald-300 rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <Wifi size={14} className={pingingAll ? 'animate-pulse' : ''} />
            {pingingAll ? 'Pinging Nodes...' : 'Ping All Nodes'}
          </button>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={exportBusy !== null}
            onClick={() => void handleExportGatewayLogs('csv')}
            className="px-3 py-2 text-xs font-medium bg-blue-600/20 hover:bg-blue-600/35 disabled:opacity-40 border border-blue-500/60 text-blue-200 rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <Download size={13} /> {exportBusy === 'csv' ? 'Exporting...' : 'Export Logs CSV'}
          </button>
          <button
            type="button"
            disabled={exportBusy !== null}
            onClick={() => void handleExportGatewayLogs('json')}
            className="px-3 py-2 text-xs font-medium bg-indigo-600/20 hover:bg-indigo-600/35 disabled:opacity-40 border border-indigo-500/60 text-indigo-200 rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <FileJson size={13} /> {exportBusy === 'json' ? 'Exporting...' : 'Export Logs JSON'}
          </button>
        </div>
      </Panel>

      {/* Live Active Jumper Sessions Panel */}
      {liveSessions.length > 0 && (
        <Panel className="overflow-hidden border-cyan-900/60">
          <PanelHeader
            title={`Live Active Jumper Sessions (${liveSessions.length})`}
            subtitle="Monitor active brokered connections, attach live console, inspect replay, or force-terminate"
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] text-slate-400 border-b border-[#1c2a44] bg-[#0b1222]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Session / Operator</th>
                  <th className="py-2.5 px-4 font-medium">Target</th>
                  <th className="py-2.5 px-4 font-medium">Protocol</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 text-right font-medium">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2740]">
                {liveSessions.map((ses) => (
                  <tr key={ses.id} className="hover:bg-[#131e33]">
                    <td className="py-2.5 px-4">
                      <div className="font-mono text-white font-medium">{ses.id}</div>
                      <div className="text-[11px] text-slate-400">{ses.user} · {ses.ticketRef}</div>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-200">{ses.target}</td>
                    <td className="py-2.5 px-4 font-mono text-cyan-300">{ses.protocol}</td>
                    <td className="py-2.5 px-4"><StatusText status={ses.status} /></td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {onAttachSession && (
                          <button
                            type="button"
                            onClick={() => onAttachSession(ses)}
                            className="px-2.5 py-1.5 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 font-medium inline-flex items-center gap-1 cursor-pointer"
                          >
                            <Terminal size={12} /> Attach Console
                          </button>
                        )}
                        {onWatchReplay && (
                          <button
                            type="button"
                            onClick={() => onWatchReplay(ses)}
                            className="px-2.5 py-1.5 rounded-md bg-[#16243d] hover:bg-[#1f3254] border border-[#2c446e] text-slate-200 font-medium inline-flex items-center gap-1 cursor-pointer"
                          >
                            <MonitorPlay size={12} /> Watch Replay
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={!canTerminate}
                          title={canTerminate ? 'Force-terminate live session' : permissionDeniedReason(currentOperator, 'session:terminate')}
                          onClick={() => handleTerminateLiveSession(ses)}
                          className="px-2.5 py-1.5 rounded-md bg-rose-600/20 hover:bg-rose-600/35 disabled:opacity-40 border border-rose-700 text-rose-300 font-medium inline-flex items-center gap-1 cursor-pointer"
                        >
                          <StopCircle size={12} /> Terminate
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabStrip
          active={tab}
          onChange={setTab}
          tabs={[
            { id: 'jump', label: 'Isolated Jump Inventory', count: assets.length },
            { id: 'nodes', label: 'Gateway Cluster', count: gateways.length },
            { id: 'logs', label: 'Connection Logs', count: logsData?.totalRecords },
            { id: 'protocols', label: 'Protocol Policies', count: PROTOCOL_MATRIX.length },
            { id: 'architecture', label: 'Reference Architecture', count: ARCH_DIAGRAMS.length },
          ]}
        />
      </div>

      {tab === 'jump' && (
        <Panel className="overflow-hidden">
          <div className="p-4 border-b border-[#1c2a44] flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {PROTOCOL_FILTERS.map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setProtocolFilter(f)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
                    protocolFilter === f
                      ? 'bg-cyan-500 text-slate-950 border-cyan-400 font-semibold'
                      : 'bg-[#0a101d] text-slate-300 border-[#243657] hover:text-white'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
            <div className="relative min-w-[220px]">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search hostname, IP..."
                className="w-full pl-9 pr-3 py-2 text-xs bg-[#0a101d] border border-[#243657] rounded-lg text-white placeholder:text-slate-500"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            {assets.length === 0 ? (
              <div className="px-6 py-14 text-center space-y-4">
                <div className="mx-auto w-14 h-14 rounded-2xl bg-[#13213a] border border-[#243c64] flex items-center justify-center text-cyan-400">
                  <Terminal size={26} />
                </div>
                <div className="max-w-lg mx-auto">
                  <h3 className="text-lg font-semibold text-white">No Remote Targets Registered Yet</h3>
                  <p className="text-sm text-slate-400 mt-1.5 leading-relaxed">
                    Launch an immediate encrypted jump session to any remote SSH, RDP, database, web admin, or Kubernetes host, or add your real banking systems to the inventory below.
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
                  <button
                    type="button"
                    disabled={!canLaunch}
                    onClick={openQuickConnect}
                    className="px-4 py-2.5 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 rounded-lg inline-flex items-center gap-2 cursor-pointer"
                  >
                    <Zap size={15} /> Quick Remote Connect
                  </button>
                  <button
                    type="button"
                    disabled={!canManageAssets}
                    onClick={openAddTarget}
                    className="px-4 py-2.5 text-sm font-medium bg-[#16243d] hover:bg-[#1f3254] disabled:opacity-40 border border-[#2c446e] text-slate-100 rounded-lg inline-flex items-center gap-2 cursor-pointer"
                  >
                    <Plus size={15} /> Add Remote Target
                  </button>
                </div>
              </div>
            ) : filteredAssets.length === 0 ? (
              <div className="p-10 text-center text-sm text-slate-400">
                No target assets match the selected protocol filter or search query.
              </div>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="text-xs text-slate-400 border-b border-[#1c2a44] bg-[#0b1222]">
                  <tr>
                    <th className="py-3.5 px-5 font-medium">Target System</th>
                    <th className="py-3.5 px-4 font-medium">Host / IP</th>
                    <th className="py-3.5 px-4 font-medium">Protocol</th>
                    <th className="py-3.5 px-4 font-medium">Env / Risk</th>
                    <th className="py-3.5 px-4 font-medium">Reachability</th>
                    <th className="py-3.5 px-5 text-right font-medium">Proxy Console</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1a2740]">
                  {filteredAssets.map((a) => {
                    const probe = probeResults[a.id];
                    const cliCmd = buildCliSnippet({
                      operator: currentOperator,
                      gatewayName: primaryGateway?.name ?? 'gw-dc1-01.bank.local',
                      hostname: a.hostname,
                      protocol: a.protocol,
                    });
                    const isRowConnecting = connectingId === a.id;
                    return (
                      <tr key={a.id} className="hover:bg-[#131e33]">
                        <td className="py-3.5 px-5">
                          <div className="font-semibold text-white">{a.name}</div>
                          <div className="text-xs text-slate-400">{a.category} · {a.osVersion}</div>
                        </td>
                        <td className="py-3.5 px-4">
                          <div className="font-mono text-slate-200">{a.hostname}</div>
                          <div className="font-mono text-xs text-slate-400">{a.ip}</div>
                        </td>
                        <td className="py-3.5 px-4 font-mono text-cyan-300 font-medium">{a.protocol}</td>
                        <td className="py-3.5 px-4">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs text-slate-300">{a.environment}</span>
                            <StatusText status={a.criticality} />
                          </div>
                        </td>
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          {probe ? (
                            <span className="inline-flex items-center gap-1 font-mono text-xs text-emerald-400">
                              <CheckCircle2 size={13} /> {probe.latencyMs}ms OK · :{probe.port}
                            </span>
                          ) : (
                            <span className="text-xs text-slate-500">Not probed</span>
                          )}
                        </td>
                        <td className="py-3.5 px-5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={probingAssetId === a.id}
                              title="Run TCP/TLS pre-flight reachability probe"
                              onClick={() => void handleProbeTarget(a)}
                              className="px-2.5 py-2 text-xs font-medium bg-[#16243d] hover:bg-[#1f3254] disabled:opacity-40 border border-[#2c446e] text-slate-200 rounded-lg inline-flex items-center gap-1 cursor-pointer"
                            >
                              <Radar size={13} />
                              {probingAssetId === a.id ? 'Probing...' : 'Probe'}
                            </button>
                            <button
                              type="button"
                              title={`Copy CLI command: ${cliCmd}`}
                              onClick={() => void copyText(cliCmd, 'zero-credential CLI jump command')}
                              className="px-2.5 py-2 text-xs font-medium bg-[#16243d] hover:bg-[#1f3254] border border-[#2c446e] text-slate-200 rounded-lg inline-flex items-center gap-1 cursor-pointer"
                            >
                              <Copy size={13} /> Copy CLI
                            </button>
                            <button
                              type="button"
                              disabled={!canLaunch || isRowConnecting}
                              title={canLaunch ? 'Verify gateway ping and open isolated zero-credential proxy console' : permissionDeniedReason(currentOperator, 'session:launch')}
                              onClick={() => void handleConnectProxy(a)}
                              className="px-3.5 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                            >
                              <Terminal size={13} />
                              {isRowConnecting
                                ? connectingStage === 'ping'
                                  ? 'Pinging...'
                                  : 'Connecting...'
                                : 'Connect Proxy'}
                            </button>
                            {canManageAssets && (
                              <button
                                type="button"
                                title="Remove remote target"
                                onClick={() => void handleDeleteTarget(a)}
                                className="p-2 text-slate-500 hover:text-rose-400 rounded-lg cursor-pointer"
                                aria-label={`Remove ${a.name}`}
                              >
                                <Trash2 size={14} />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </Panel>
      )}

      {tab === 'nodes' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-slate-400">
              {healthyNodesCount} of {gateways.length} production gateway nodes accepting brokered traffic · Avg RTT {avgLiveRtt}ms
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setAutoPing((v) => !v)}
                className={`px-3 py-2 text-xs font-medium rounded-lg border inline-flex items-center gap-1.5 cursor-pointer ${
                  autoPing
                    ? 'bg-emerald-950/60 border-emerald-600 text-emerald-300'
                    : 'bg-[#0e1628] border-[#243657] text-slate-300 hover:text-white'
                }`}
              >
                <Activity size={13} className={autoPing ? 'animate-pulse' : ''} />
                Auto-Ping 15s: {autoPing ? 'ON' : 'OFF'}
              </button>
              <button
                type="button"
                disabled={pingingAll}
                onClick={() => void runPingAll()}
                className="px-3 py-2 text-xs font-medium bg-[#16243d] hover:bg-[#1f3254] disabled:opacity-40 border border-[#2c446e] text-emerald-300 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Wifi size={13} /> {pingingAll ? 'Pinging...' : 'Ping All'}
              </button>
              <button
                type="button"
                disabled={!canManageAssets}
                title={canManageAssets ? 'Register a new production jump gateway node' : permissionDeniedReason(currentOperator, 'assets:manage')}
                onClick={openAddGateway}
                className="px-3.5 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Plus size={14} /> Add Gateway Node
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {gateways.map((gw) => {
              const loadPct = Math.round((gw.activeSessions / Math.max(gw.maxSessions, 1)) * 100);
              const busy = gatewayBusyId === gw.id;
              const isPinging = pingingId === gw.id || pingingAll;
              const ping = pingResults[gw.id];
              const isReachable = ping ? ping.reachable : gw.status !== 'Failover';
              const displayRtt = ping ? ping.latencyMs : gw.latencyMs;
              const samples = ping?.history ?? [];

              return (
                <Panel key={gw.id} className="p-5 flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-sm font-mono font-semibold text-white truncate">{gw.name}</div>
                      <div className="text-xs text-slate-400 mt-0.5">{gw.region}</div>
                    </div>
                    <StatusText status={gw.status} />
                  </div>
                  <div className="text-xs font-mono text-slate-400">
                    {gw.protocols.join(' · ')}
                  </div>

                  {/* Live Ping & Latency Telemetry Block */}
                  <div className="bg-[#0a101d] border border-[#1f3152] rounded-lg p-3 space-y-2">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className={`inline-flex items-center gap-1 font-semibold ${isReachable ? (displayRtt >= 25 ? 'text-amber-400' : 'text-emerald-400') : 'text-rose-400'}`}>
                        {isReachable ? <Wifi size={12} /> : <WifiOff size={12} />}
                        {ping
                          ? ping.reachable
                            ? displayRtt >= 25
                              ? 'HIGH LATENCY'
                              : 'REACHABLE'
                            : 'UNREACHABLE'
                          : gw.status === 'Failover'
                          ? 'FAILOVER (STANDBY)'
                          : 'READY TO PING'}
                      </span>
                      <span className="font-mono text-slate-500">
                        {ping ? ping.checkedAt.slice(11, 19) + ' UTC' : 'Not checked'}
                      </span>
                    </div>

                    <div className="grid grid-cols-4 gap-1.5 text-[11px]">
                      <div>
                        <div className="text-slate-500">RTT</div>
                        <div className={`font-mono font-semibold tabular-nums ${latencyToneClass(displayRtt, isReachable)}`}>
                          {displayRtt}ms
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500">Jitter</div>
                        <div className="font-mono tabular-nums text-slate-200">
                          {ping ? `${ping.jitterMs}ms` : '—'}
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500">Loss</div>
                        <div className={`font-mono tabular-nums ${ping && ping.packetLossPct > 0 ? 'text-rose-400 font-semibold' : 'text-slate-200'}`}>
                          {ping ? `${ping.packetLossPct}%` : '—'}
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500">mTLS</div>
                        <div className={`font-mono tabular-nums ${ping && !ping.tlsVerified ? 'text-rose-400' : 'text-emerald-400'}`}>
                          {ping ? (ping.tlsVerified ? `${ping.tcpHandshakeMs}ms` : 'FAIL') : '1.3'}
                        </div>
                      </div>
                    </div>

                    {/* Rolling latency sparkline bars */}
                    {samples.length > 0 && (
                      <div className="flex items-end gap-1 h-7 pt-1" title="Recent ping RTT samples">
                        {samples.map((s, idx) => {
                          const heightPct = Math.min(100, Math.max(16, Math.round((s.latencyMs / 80) * 100)));
                          return (
                            <div
                              key={`${s.timestamp}-${idx}`}
                              className={`flex-1 rounded-t ${latencyBarClass(s.latencyMs, s.reachable)}`}
                              style={{ height: `${heightPct}%` }}
                              title={`${s.latencyMs}ms RTT · ${s.packetLossPct}% loss · ${s.timestamp.slice(11, 19)} UTC`}
                            />
                          );
                        })}
                      </div>
                    )}
                  </div>

                  <div>
                    <div className="flex justify-between text-xs text-slate-400 mb-1">
                      <span>Live Sessions</span>
                      <span className="font-mono tabular-nums text-slate-200">{gw.activeSessions} / {gw.maxSessions} ({loadPct}%)</span>
                    </div>
                    <div className="h-2 bg-[#172338] rounded-full overflow-hidden">
                      <div className="h-full bg-cyan-500 rounded-full" style={{ width: `${Math.max(loadPct, gw.activeSessions > 0 ? 4 : 0)}%` }} />
                    </div>
                  </div>
                  <div className="grid grid-cols-3 gap-2 pt-2 border-t border-[#1c2a44] text-xs">
                    <div>
                      <div className="text-slate-500">CPU / Mem</div>
                      <div className="font-mono tabular-nums text-slate-200">{gw.cpuPct}% / {gw.memPct}%</div>
                    </div>
                    <div>
                      <div className="text-slate-500">Cert Expiry</div>
                      <div className={`font-mono tabular-nums ${gw.certExpiresDays < 30 ? 'text-amber-400 font-semibold' : 'text-slate-200'}`}>
                        {gw.certExpiresDays}d
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">NLA / Rec</div>
                      <div className="font-mono text-emerald-400">
                        {gw.nlaEnforced ? 'ON' : 'OFF'} / {gw.recordingReady ? 'ON' : 'OFF'}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-[#1c2a44]">
                    <button
                      type="button"
                      disabled={isPinging}
                      onClick={() => void runPingSingle(gw.id)}
                      className="px-2.5 py-1.5 text-[11px] font-medium bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-40 border border-cyan-500/50 text-cyan-200 rounded-md inline-flex items-center gap-1 cursor-pointer"
                    >
                      <Wifi size={12} className={isPinging ? 'animate-pulse' : ''} />
                      {isPinging ? 'Pinging...' : 'Live Ping'}
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleProbeGateway(gw)}
                      className="px-2.5 py-1.5 text-[11px] font-medium bg-[#16243d] hover:bg-[#1f3254] disabled:opacity-40 border border-[#2c446e] text-slate-200 rounded-md inline-flex items-center gap-1 cursor-pointer"
                    >
                      <Radar size={12} /> Probe
                    </button>
                    <button
                      type="button"
                      disabled={!canManageAssets || busy}
                      title={canManageAssets ? 'Toggle maintenance drain / active mode' : permissionDeniedReason(currentOperator, 'assets:manage')}
                      onClick={() => void handleSetGatewayMode(gw, gw.status === 'Healthy' ? 'Degraded' : 'Healthy')}
                      className="px-2.5 py-1.5 text-[11px] font-medium bg-[#16243d] hover:bg-[#1f3254] disabled:opacity-40 border border-[#2c446e] text-slate-200 rounded-md inline-flex items-center gap-1 cursor-pointer"
                    >
                      <Power size={12} /> {gw.status === 'Healthy' ? 'Drain' : 'Activate'}
                    </button>
                    {gw.status !== 'Failover' && canManageAssets && (
                      <button
                        type="button"
                        disabled={busy}
                        title="Place node in Failover mode (blocks new proxy launches)"
                        onClick={() => void handleSetGatewayMode(gw, 'Failover')}
                        className="px-2 py-1.5 text-[11px] font-medium bg-rose-950/40 hover:bg-rose-900/50 disabled:opacity-40 border border-rose-800/60 text-rose-300 rounded-md cursor-pointer"
                      >
                        Failover
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={!canRotateVault || busy}
                      title={canRotateVault ? 'Rotate mTLS broker certificate (365d)' : permissionDeniedReason(currentOperator, 'vault:rotate')}
                      onClick={() => void handleRotateGatewayCert(gw)}
                      className="px-2.5 py-1.5 text-[11px] font-medium bg-emerald-950/50 hover:bg-emerald-900/60 disabled:opacity-40 border border-emerald-700/70 text-emerald-300 rounded-md inline-flex items-center gap-1 cursor-pointer"
                    >
                      <KeyRound size={12} /> Rotate TLS
                    </button>
                  </div>
                </Panel>
              );
            })}
          </div>

          <Panel>
            <PanelHeader title="Mandatory Connection Security Controls" subtitle="Enforced uniformly across all isolated gateway subnets" />
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 p-5 text-sm">
              {[
                { icon: Terminal, title: 'SSH Certificates', desc: 'Short-lived user certs signed per approved JIT ticket.' },
                { icon: Globe, title: 'Browser Remote Access', desc: 'Agentless HTML5/Guacamole brokered sessions.' },
                { icon: Network, title: 'Source IP & Allowlist', desc: 'Strict target allowlisting and subnet restrictions.' },
                { icon: Server, title: 'Clipboard & File Block', desc: 'Drive redirection disabled; transfer blocked on critical tiers.' },
              ].map((ctrl) => (
                <div key={ctrl.title} className="bg-[#0a101d] border border-[#1c2a44] rounded-lg p-4">
                  <ctrl.icon size={16} className="text-cyan-400 mb-2" />
                  <div className="font-semibold text-white">{ctrl.title}</div>
                  <div className="text-xs text-slate-400 mt-1">{ctrl.desc}</div>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      )}

      {tab === 'logs' && (
        <Panel className="overflow-hidden">
          <PanelHeader
            title="Gateway Connection Logs & Jump Activity"
            subtitle="Export filtered broker telemetry, ping verifications, certificate rotations, and jump session records as CSV or JSON."
            action={
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={logsLoading}
                  onClick={() => void loadGatewayLogs()}
                  className="px-2.5 py-1.5 text-xs font-medium bg-[#16243d] hover:bg-[#1f3254] disabled:opacity-40 border border-[#2c446e] text-slate-200 rounded-lg inline-flex items-center gap-1 cursor-pointer"
                >
                  <RefreshCw size={12} className={logsLoading ? 'animate-spin' : ''} /> Refresh
                </button>
                <button
                  type="button"
                  disabled={exportBusy !== null}
                  onClick={() => void handleExportGatewayLogs('csv')}
                  className="px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Download size={13} /> {exportBusy === 'csv' ? 'Exporting...' : 'Download CSV'}
                </button>
                <button
                  type="button"
                  disabled={exportBusy !== null}
                  onClick={() => void handleExportGatewayLogs('json')}
                  className="px-3 py-1.5 text-xs font-medium bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <FileJson size={13} /> {exportBusy === 'json' ? 'Exporting...' : 'Download JSON'}
                </button>
              </div>
            }
          />
          <div className="p-4 border-b border-[#1c2a44] flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={logGatewayFilter}
                onChange={(e) => setLogGatewayFilter(e.target.value)}
                className="px-3 py-1.5 bg-[#0a101d] border border-[#243657] rounded-lg text-slate-100 font-mono"
              >
                <option value="all">All Gateways</option>
                {gateways.map((g) => (
                  <option key={g.id} value={g.id}>{g.name}</option>
                ))}
              </select>
              <select
                value={logCategoryFilter}
                onChange={(e) => setLogCategoryFilter(e.target.value as typeof logCategoryFilter)}
                className="px-3 py-1.5 bg-[#0a101d] border border-[#243657] rounded-lg text-slate-100"
              >
                <option value="all">All Categories</option>
                <option value="session">Jump Sessions</option>
                <option value="connection">Gateway Lifecycle</option>
                <option value="telemetry">Ping & Probes</option>
                <option value="security">Security & Certs</option>
              </select>
            </div>
            <div className="relative min-w-[220px]">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
                placeholder="Search event, actor, host..."
                className="w-full pl-9 pr-3 py-1.5 text-xs bg-[#0a101d] border border-[#243657] rounded-lg text-white placeholder:text-slate-500"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] text-slate-400 border-b border-[#1c2a44] bg-[#0b1222]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Timestamp (UTC)</th>
                  <th className="py-2.5 px-4 font-medium">Event / Category</th>
                  <th className="py-2.5 px-4 font-medium">Gateway</th>
                  <th className="py-2.5 px-4 font-medium">Actor</th>
                  <th className="py-2.5 px-4 font-medium">Details</th>
                  <th className="py-2.5 px-4 font-medium">Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2740]">
                {logsLoading && !logsData ? (
                  <tr>
                    <td colSpan={6} className="py-10 px-4 text-center text-slate-400">
                      Loading gateway connection logs...
                    </td>
                  </tr>
                ) : (logsData?.connectionLogs.length ?? 0) === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-10 px-4 text-center text-slate-400">
                      No gateway connection logs match the active filters. Run a live ping or connect via Jump Server to populate activity.
                    </td>
                  </tr>
                ) : (
                  logsData!.connectionLogs.map((row) => (
                    <tr key={row.eventId} className="hover:bg-[#131e33]">
                      <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                        {row.timestamp.slice(0, 19).replace('T', ' ')}
                      </td>
                      <td className="py-2.5 px-4">
                        <div className="font-mono text-slate-100 font-medium">{row.eventType}</div>
                        <div className="text-[11px] text-cyan-300/80 uppercase">{row.category}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-300 whitespace-nowrap">{row.gatewayName}</td>
                      <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">{row.actor}</td>
                      <td className="py-2.5 px-4 text-slate-300 max-w-md">{row.summary}</td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-emerald-400/90 whitespace-nowrap" title={row.eventHash}>
                        {row.eventHash.slice(0, 10)}…
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {(logsData?.jumpSessions.length ?? 0) > 0 && (
            <div className="border-t border-[#1c2a44]">
              <div className="px-4 py-2.5 bg-[#0b1222] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Included Jump Server Sessions ({logsData!.jumpSessions.length})
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-[11px] text-slate-400 border-b border-[#1c2a44]">
                    <tr>
                      <th className="py-2 px-4 font-medium">Session ID</th>
                      <th className="py-2 px-4 font-medium">User</th>
                      <th className="py-2 px-4 font-medium">Target</th>
                      <th className="py-2 px-4 font-medium">Gateway</th>
                      <th className="py-2 px-4 font-medium">Protocol</th>
                      <th className="py-2 px-4 font-medium">Commands</th>
                      <th className="py-2 px-4 font-medium">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1a2740]">
                    {logsData!.jumpSessions.map((ses) => (
                      <tr key={ses.sessionId} className="hover:bg-[#131e33]">
                        <td className="py-2 px-4 font-mono text-white">{ses.sessionId}</td>
                        <td className="py-2 px-4 text-slate-200">{ses.user}</td>
                        <td className="py-2 px-4 font-mono text-slate-300">{ses.target}</td>
                        <td className="py-2 px-4 font-mono text-slate-400">{ses.gatewayNode}</td>
                        <td className="py-2 px-4 font-mono text-cyan-300">{ses.protocol}</td>
                        <td className="py-2 px-4 font-mono text-slate-300">
                          {ses.commandCount} ({ses.flaggedCommands} flagged)
                        </td>
                        <td className="py-2 px-4"><StatusText status={ses.status} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </Panel>
      )}

      {tab === 'protocols' && (
        <Panel>
          <PanelHeader title="Supported Banking Gateway Protocols" subtitle="Protocol-specific access controls and recording pipelines" />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-slate-400 border-b border-[#1c2a44] bg-[#0b1222]">
                <tr>
                  <th className="py-3 px-5 font-medium">Protocol</th>
                  <th className="py-3 px-4 font-medium">Banking Functionality</th>
                  <th className="py-3 px-4 font-medium">Enforced Gateway Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2740]">
                {PROTOCOL_MATRIX.map((p) => (
                  <tr key={p.protocol} className="hover:bg-[#131e33]">
                    <td className="py-3.5 px-5 font-mono font-semibold text-cyan-300">{p.protocol}</td>
                    <td className="py-3.5 px-4 text-white">{p.target}</td>
                    <td className="py-3.5 px-4 text-slate-300">{p.control}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {tab === 'architecture' && (
        <div className="space-y-5">
          {ARCH_DIAGRAMS.map((diagram) => (
            <Panel key={diagram.title} className="overflow-hidden">
              <PanelHeader title={diagram.title} subtitle={diagram.subtitle} />
              <div className="p-4 bg-[#f8fafc]">
                <img
                  src={diagram.src}
                  alt={diagram.title}
                  referrerPolicy="no-referrer"
                  className="w-full max-h-[560px] object-contain mx-auto rounded-lg"
                />
              </div>
            </Panel>
          ))}
        </div>
      )}

      {/* Quick Remote Connect Modal */}
      <ModalShell
        open={quickOpen}
        title="Quick Remote Connect via Jump Server"
        subtitle="Verifies gateway connectivity via live ping before establishing an isolated zero-credential proxy session."
        onClose={() => setQuickOpen(false)}
      >
        <form onSubmit={handleQuickConnectSubmit} className="space-y-3.5 text-sm">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-300 block mb-1 text-xs font-medium">Target Display Name</span>
              <input
                value={qName}
                onChange={(e) => setQName(e.target.value)}
                placeholder="e.g. Core Linux Bastion"
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white text-xs"
              />
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 text-xs font-medium">Change / Ticket Ref</span>
              <input
                value={qTicket}
                onChange={(e) => setQTicket(e.target.value)}
                placeholder="CHG-2027-0012"
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono text-xs"
              />
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="block sm:col-span-2">
              <span className="text-slate-300 block mb-1 text-xs font-medium">Remote Hostname / FQDN *</span>
              <input
                required
                value={qHost}
                onChange={(e) => setQHost(e.target.value)}
                placeholder="e.g. server01.bank.local or 10.10.20.11"
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 text-xs font-medium">IP Address</span>
              <input
                value={qIp}
                onChange={(e) => setQIp(e.target.value)}
                placeholder="10.10.20.11"
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono text-xs"
              />
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="block sm:col-span-2">
              <span className="text-slate-300 block mb-1 text-xs font-medium">Protocol</span>
              <select
                value={qProtocol}
                onChange={(e) => {
                  const val = e.target.value;
                  setQProtocol(val);
                  setQPort(defaultPortForProtocol(val));
                }}
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white text-xs"
              >
                {REMOTE_PROTOCOLS.map((p) => (
                  <option key={p.value} value={p.value}>{p.label}</option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 text-xs font-medium">Port</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={qPort}
                onChange={(e) => setQPort(Number(e.target.value))}
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono text-xs"
              />
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-300 block mb-1 text-xs font-medium">Jump Gateway Node</span>
              <select
                value={qGateway}
                onChange={(e) => {
                  const val = e.target.value;
                  setQGateway(val);
                  void runPingSingle(val, true);
                }}
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono text-xs"
              >
                {gateways.map((gw) => (
                  <option key={gw.id} value={gw.id}>{gw.name} ({gw.status})</option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 text-xs font-medium">Vault Credential Ref (optional)</span>
              <select
                value={qCredRef}
                onChange={(e) => setQCredRef(e.target.value)}
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono text-xs"
              >
                <option value="">Ephemeral Gateway Cert (No Secret)</option>
                {vaultItems.map((v) => (
                  <option key={v.id} value={v.secretRef}>{v.accountName} ({v.targetHost})</option>
                ))}
              </select>
            </label>
          </div>

          {/* Pre-Launch Live Ping Verification Banner */}
          <div
            className={`rounded-lg border px-3 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs ${
              selectedQuickPing
                ? !selectedQuickPing.reachable
                  ? 'bg-rose-950/50 border-rose-700/70 text-rose-200'
                  : selectedQuickPing.latencyMs >= 25
                  ? 'bg-amber-950/40 border-amber-700/60 text-amber-200'
                  : 'bg-emerald-950/40 border-emerald-700/60 text-emerald-200'
                : 'bg-[#0a101d] border-[#1f3152] text-slate-300'
            }`}
          >
            <div className="inline-flex items-center gap-2 min-w-0">
              {selectedQuickPing ? (
                selectedQuickPing.reachable ? (
                  selectedQuickPing.latencyMs >= 25 ? (
                    <AlertTriangle size={14} className="shrink-0 text-amber-400" />
                  ) : (
                    <CheckCircle2 size={14} className="shrink-0 text-emerald-400" />
                  )
                ) : (
                  <WifiOff size={14} className="shrink-0 text-rose-400" />
                )
              ) : (
                <Wifi size={14} className="shrink-0 text-cyan-400" />
              )}
              <span className="truncate font-mono text-[11px]">
                {pingingId === qGateway
                  ? 'Pinging selected gateway node...'
                  : selectedQuickPing
                  ? selectedQuickPing.reachable
                    ? `Verified: ${selectedQuickPing.latencyMs}ms RTT · ${selectedQuickPing.jitterMs}ms jitter · ${selectedQuickPing.packetLossPct}% loss · mTLS OK`
                    : `Unreachable (${selectedQuickPing.status}) — switch to a healthy gateway`
                  : 'Connectivity check runs automatically before proxy launch'}
              </span>
            </div>
            <button
              type="button"
              disabled={pingingId === qGateway || !qGateway}
              onClick={() => void runPingSingle(qGateway)}
              className="px-2 py-1 text-[11px] bg-[#16243d] hover:bg-[#1f3254] disabled:opacity-40 border border-[#2c446e] text-slate-100 rounded inline-flex items-center gap-1 shrink-0 cursor-pointer"
            >
              <Wifi size={11} /> Re-Ping
            </button>
          </div>

          {/* Production Session Policy Controls */}
          <div className="bg-[#0a101d] border border-[#1f3152] rounded-lg p-3 space-y-2.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-cyan-300">
              Enforced Session Policy
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
              <label className="block">
                <span className="text-slate-400 block mb-1 text-[11px]">Max Duration</span>
                <select
                  value={qMaxDuration}
                  onChange={(e) => setQMaxDuration(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 bg-[#0e1628] border border-[#243657] rounded text-white"
                >
                  {[15, 30, 60, 120, 240].map((m) => (
                    <option key={m} value={m}>{m} min</option>
                  ))}
                </select>
              </label>
              <label className="block">
                <span className="text-slate-400 block mb-1 text-[11px]">Idle Timeout</span>
                <select
                  value={qIdleTimeout}
                  onChange={(e) => setQIdleTimeout(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 bg-[#0e1628] border border-[#243657] rounded text-white"
                >
                  {[5, 10, 15, 30].map((m) => (
                    <option key={m} value={m}>{m} min</option>
                  ))}
                </select>
              </label>
              <label className="block">
                <span className="text-slate-400 block mb-1 text-[11px]">Clipboard</span>
                <select
                  value={qClipboardPolicy}
                  onChange={(e) => setQClipboardPolicy(e.target.value as 'BLOCKED' | 'READ_ONLY')}
                  className="w-full px-2.5 py-1.5 bg-[#0e1628] border border-[#243657] rounded text-white"
                >
                  <option value="BLOCKED">Blocked</option>
                  <option value="READ_ONLY">Read-Only</option>
                </select>
              </label>
              <label className="block">
                <span className="text-slate-400 block mb-1 text-[11px]">File Transfer</span>
                <select
                  value={qFileTransferPolicy}
                  onChange={(e) => setQFileTransferPolicy(e.target.value as 'BLOCKED' | 'MONITORED_SFTP')}
                  className="w-full px-2.5 py-1.5 bg-[#0e1628] border border-[#243657] rounded text-white"
                >
                  <option value="BLOCKED">Blocked</option>
                  <option value="MONITORED_SFTP">Monitored SFTP</option>
                </select>
              </label>
            </div>
          </div>

          {/* Native CLI Jump Command Preview */}
          <div className="bg-[#0a101d] border border-[#1f3152] rounded-lg px-3 py-2.5 flex items-center justify-between gap-2">
            <code className="text-[11px] font-mono text-emerald-300 truncate">{quickCliPreview}</code>
            <button
              type="button"
              onClick={() => void copyText(quickCliPreview, 'CLI jump command')}
              className="px-2 py-1 text-[11px] bg-[#16243d] hover:bg-[#1f3254] border border-[#2c446e] text-slate-200 rounded inline-flex items-center gap-1 shrink-0 cursor-pointer"
            >
              <Copy size={11} /> Copy
            </button>
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer pt-0.5">
            <input
              type="checkbox"
              checked={qSaveTarget}
              onChange={(e) => setQSaveTarget(e.target.checked)}
              className="accent-cyan-400"
            />
            Save this remote target to Jump Inventory for future one-click connections
          </label>
          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => setQuickOpen(false)}
              className="px-4 py-2 text-xs text-slate-300 border border-[#243657] rounded-lg cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={qBusy || !qHost.trim() || (selectedQuickPing ? !selectedQuickPing.reachable : false)}
              className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Terminal size={13} />
              {qBusy
                ? qStage === 'ping'
                  ? 'Verifying Gateway...'
                  : 'Connecting...'
                : 'Connect via Jump Proxy'}
            </button>
          </div>
        </form>
      </ModalShell>

      {/* Add Remote Target Modal */}
      <ModalShell
        open={addOpen}
        title="Register Remote Jump Target"
        subtitle="Adds a managed system to your isolated Jump Inventory with protocol enforcement."
        onClose={() => setAddOpen(false)}
      >
        <form onSubmit={handleAddTargetSubmit} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">System Name *</span>
              <input required value={tName} onChange={(e) => setTName(e.target.value)} placeholder="e.g. Core Banking App 01" className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white" />
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">Owner Team</span>
              <input value={tOwner} onChange={(e) => setTOwner(e.target.value)} className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white" />
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">Hostname / FQDN *</span>
              <input required value={tHost} onChange={(e) => setTHost(e.target.value)} placeholder="cbs-app-01.bank.local" className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono" />
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">IP Address *</span>
              <input required value={tIp} onChange={(e) => setTIp(e.target.value)} placeholder="10.10.20.11" className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono" />
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">Protocol</span>
              <select value={tProtocol} onChange={(e) => setTProtocol(e.target.value)} className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white">
                {REMOTE_PROTOCOLS.map((p) => (
                  <option key={p.value} value={p.value}>{p.value}</option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">Category</span>
              <select value={tCategory} onChange={(e) => setTCategory(e.target.value as Asset['category'])} className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white">
                {['Core Banking', 'Digital Banking', 'Payment Systems', 'SWIFT', 'Database', 'Application', 'Infrastructure', 'Network', 'Security', 'Identity', 'Container', 'Third-Party'].map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">OS / Platform</span>
              <input value={tOs} onChange={(e) => setTOs(e.target.value)} className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">Environment</span>
              <select value={tEnv} onChange={(e) => setTEnv(e.target.value as Asset['environment'])} className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white">
                <option value="PROD">PROD</option>
                <option value="UAT">UAT</option>
                <option value="DR">DR</option>
              </select>
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">Criticality</span>
              <select value={tCrit} onChange={(e) => setTCrit(e.target.value as Asset['criticality'])} className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white">
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </label>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setAddOpen(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#243657] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" disabled={tBusy} className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 rounded-lg cursor-pointer">
              {tBusy ? 'Saving...' : 'Save Remote Target'}
            </button>
          </div>
        </form>
      </ModalShell>

      {/* Add Gateway Node Modal */}
      <ModalShell
        open={addGwOpen}
        title="Register Production Jump Gateway Node"
        subtitle="Adds a new isolated protocol broker node to the HA gateway cluster with mTLS certificate enrollment."
        onClose={() => setAddGwOpen(false)}
      >
        <form onSubmit={handleAddGatewaySubmit} className="space-y-3.5 text-xs">
          <label className="block">
            <span className="text-slate-300 block mb-1 font-medium">Gateway Hostname / Node Name *</span>
            <input
              required
              value={gwName}
              onChange={(e) => setGwName(e.target.value)}
              placeholder="e.g. gw-dc2-03.bank.local"
              className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono"
            />
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">Region / Zone</span>
              <input
                value={gwRegion}
                onChange={(e) => setGwRegion(e.target.value)}
                placeholder="DC1 — Production"
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white"
              />
            </label>
            <label className="block">
              <span className="text-slate-300 block mb-1 font-medium">Max Concurrent Sessions</span>
              <input
                type="number"
                min={5}
                max={500}
                value={gwMaxSessions}
                onChange={(e) => setGwMaxSessions(Number(e.target.value))}
                className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono"
              />
            </label>
          </div>
          <label className="block">
            <span className="text-slate-300 block mb-1 font-medium">Brokered Protocols (comma-separated)</span>
            <input
              value={gwProtocols}
              onChange={(e) => setGwProtocols(e.target.value)}
              placeholder="SSH, RDP, HTTPS, ORACLE"
              className="w-full px-3 py-2 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono"
            />
          </label>
          <div className="flex flex-wrap items-center gap-5 pt-1">
            <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
              <input type="checkbox" checked={gwNla} onChange={(e) => setGwNla(e.target.checked)} className="accent-cyan-400" />
              Enforce NLA on RDP
            </label>
            <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
              <input type="checkbox" checked={gwRecording} onChange={(e) => setGwRecording(e.target.checked)} className="accent-cyan-400" />
              WORM Recording Ready
            </label>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setAddGwOpen(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#243657] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" disabled={gwBusy || !gwName.trim()} className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 rounded-lg cursor-pointer">
              {gwBusy ? 'Registering...' : 'Add Gateway Node'}
            </button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
