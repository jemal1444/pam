import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  ComposedChart,
  Line,
  ReferenceLine,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from 'recharts';
import {
  AlertTriangle,
  ArrowUpRight,
  ClipboardCheck,
  DatabaseBackup,
  FileBarChart2,
  KeyRound,
  Lock,
  MonitorPlay,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  StopCircle,
  Terminal,
  Trash2,
  Users,
  Zap,
} from 'lucide-react';
import { KpiTile, ModalShell, Panel, PanelHeader, StatusText } from '../components/ui';
import { ExecutiveReportModal } from '../components/ExecutiveReportModal';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import type {
  ModuleId,
  OverviewSnapshot,
  PamUser,
  RecordedSession,
  VaultItem,
} from '../types';

function TooltipStyle() {
  return {
    backgroundColor: '#072456',
    border: '1px solid #2b68c9',
    borderRadius: '10px',
    fontSize: '13px',
    color: '#f8fafc',
  };
}

function AnimatedRiskGauge({
  postureScore,
  aiRiskScore,
  telemetryTick,
  onRefreshTelemetry,
}: {
  postureScore: number;
  aiRiskScore: number;
  telemetryTick: number;
  onRefreshTelemetry?: () => Promise<void>;
}) {
  const target = Math.max(0, Math.min(100, Math.round(postureScore)));
  const riskTarget = Math.max(0, Math.min(100, Math.round(aiRiskScore)));
  const [displayScore, setDisplayScore] = useState(target);
  const [arcScore, setArcScore] = useState(0);
  const [riskArcScore, setRiskArcScore] = useState(0);
  const [delta, setDelta] = useState<number>(0);
  const [pulseKey, setPulseKey] = useState(0);
  const [refreshing, setRefreshing] = useState(false);
  const prevTargetRef = useRef<number>(target);
  const isFirstMountRef = useRef<boolean>(true);

  useEffect(() => {
    const raf = window.requestAnimationFrame(() => {
      setArcScore(target);
      setRiskArcScore(riskTarget);
    });
    return () => window.cancelAnimationFrame(raf);
  }, [target, riskTarget]);

  useEffect(() => {
    if (isFirstMountRef.current) {
      isFirstMountRef.current = false;
      prevTargetRef.current = target;
      return;
    }
    const diff = target - prevTargetRef.current;
    if (diff !== 0) {
      setDelta(diff);
      prevTargetRef.current = target;
    }
    setPulseKey((k) => k + 1);
  }, [target, telemetryTick]);

  useEffect(() => {
    const startVal = displayScore;
    if (startVal === target) return;
    const durationMs = 780;
    const startTime = performance.now();
    let frameId = 0;

    const tick = (now: number) => {
      const progress = Math.min(1, (now - startTime) / durationMs);
      const eased = 1 - Math.pow(1 - progress, 4);
      setDisplayScore(Math.round(startVal + (target - startVal) * eased));
      if (progress < 1) {
        frameId = window.requestAnimationFrame(tick);
      }
    };
    frameId = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(frameId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target]);

  const tier = target >= 85 ? 'Optimal' : target >= 70 ? 'Elevated' : 'Critical';
  const primaryColor = target >= 85 ? '#10b981' : target >= 70 ? '#f59e0b' : '#ef4444';
  const gradEndColor = target >= 85 ? '#06b6d4' : target >= 70 ? '#fbbf24' : '#f43f5e';
  const riskArcColor = target >= 85 ? '#38bdf8' : target >= 70 ? '#fb923c' : '#f87171';
  const glow =
    target >= 85
      ? 'drop-shadow(0 0 8px rgba(16, 185, 129, 0.48))'
      : target >= 70
      ? 'drop-shadow(0 0 8px rgba(245, 158, 11, 0.5))'
      : 'drop-shadow(0 0 9px rgba(239, 68, 68, 0.58))';

  const size = 90;
  const outerStroke = 8;
  const innerStroke = 4;
  const outerRadius = (size - outerStroke) / 2 - 2;
  const innerRadius = outerRadius - 10;
  const outerCirc = 2 * Math.PI * outerRadius;
  const innerCirc = 2 * Math.PI * innerRadius;
  const outerOffset = outerCirc - (arcScore / 100) * outerCirc;
  const innerOffset = innerCirc - (riskArcScore / 100) * innerCirc;

  const gradId = `ai-risk-grad-${tier.toLowerCase()}`;
  const ticks = [0, 1, 2, 3, 4, 5, 6, 7];

  async function handleRefreshClick() {
    if (!onRefreshTelemetry || refreshing) return;
    setRefreshing(true);
    setPulseKey((k) => k + 1);
    try {
      await onRefreshTelemetry();
    } finally {
      window.setTimeout(() => setRefreshing(false), 450);
    }
  }

  return (
    <div className="relative bg-[#0b2e6b]/90 border border-[#2258ad]/70 rounded-xl p-4 sm:p-5 flex items-center justify-between gap-2 min-h-[126px] transition-colors duration-500 overflow-hidden shadow-lg shadow-blue-950/20">
      <div className="min-w-0 flex flex-col justify-between h-full">
        <div className="text-sm font-medium text-sky-100 leading-snug flex items-center gap-1.5">
          <span className="truncate">AI Risk Gauge</span>
          {onRefreshTelemetry && (
            <button
              type="button"
              onClick={() => void handleRefreshClick()}
              title="Refresh telemetry & animate gauge"
              aria-label="Refresh AI risk telemetry"
              className="p-1 rounded-md text-sky-200 hover:text-white hover:bg-[#154696] transition-colors cursor-pointer shrink-0"
            >
              <RefreshCw size={12} className={refreshing ? 'animate-spin text-sky-300' : ''} />
            </button>
          )}
        </div>
        <div className="flex items-baseline gap-1.5 mt-1.5">
          <span className="text-3xl font-bold font-mono tabular-nums text-white transition-colors duration-300">
            {displayScore}
          </span>
          <span className="text-xs text-sky-200/80 font-mono">/100</span>
        </div>
        <div className="text-xs text-sky-100 mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5">
          <span className="font-semibold transition-colors duration-500" style={{ color: primaryColor }}>
            {tier}
          </span>
          <span className="text-sky-300/50">·</span>
          <span className="font-mono text-sky-100/85">
            Risk <strong style={{ color: riskArcColor }}>{aiRiskScore}</strong>
          </span>
          {delta !== 0 && (
            <span
              className={`font-mono font-semibold text-[11px] ${
                delta > 0 ? 'text-emerald-300' : 'text-rose-300'
              }`}
            >
              {delta > 0 ? `+${delta}` : delta}
            </span>
          )}
        </div>
      </div>

      <div
        className="relative w-[90px] h-[90px] shrink-0 flex items-center justify-center"
        role="img"
        aria-label={`AI security posture score ${target} out of 100 (${tier}), risk index ${aiRiskScore}`}
      >
        {pulseKey > 0 && (
          <div
            key={pulseKey}
            className="gauge-refresh-ring absolute inset-0 rounded-full border-2"
            style={{ borderColor: primaryColor }}
            aria-hidden="true"
          />
        )}
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90 overflow-visible">
          <defs>
            <linearGradient id={gradId} x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor={primaryColor} />
              <stop offset="100%" stopColor={gradEndColor} />
            </linearGradient>
          </defs>

          {/* Subtle calibrated radial ticks */}
          {ticks.map((i) => {
            const angle = (i * 45 * Math.PI) / 180;
            const x1 = size / 2 + (outerRadius + 5) * Math.cos(angle);
            const y1 = size / 2 + (outerRadius + 5) * Math.sin(angle);
            const x2 = size / 2 + (outerRadius + 8) * Math.cos(angle);
            const y2 = size / 2 + (outerRadius + 8) * Math.sin(angle);
            return (
              <line
                key={i}
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
                stroke="#2c436b"
                strokeWidth={1.25}
                strokeLinecap="round"
              />
            );
          })}

          {/* Outer posture track */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={outerRadius}
            fill="none"
            stroke="#1b2c48"
            strokeWidth={outerStroke}
          />
          {/* Outer smooth animated posture arc */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={outerRadius}
            fill="none"
            stroke={`url(#${gradId})`}
            strokeWidth={outerStroke}
            strokeLinecap="round"
            strokeDasharray={outerCirc}
            strokeDashoffset={outerOffset}
            className="gauge-arc-smooth"
            style={{ filter: glow }}
          />

          {/* Inner AI risk index track */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={innerRadius}
            fill="none"
            stroke="#152238"
            strokeWidth={innerStroke}
          />
          {/* Inner counter-rotating risk index arc */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={innerRadius}
            fill="none"
            stroke={riskArcColor}
            strokeWidth={innerStroke}
            strokeLinecap="round"
            strokeOpacity={0.85}
            strokeDasharray={innerCirc}
            strokeDashoffset={innerOffset}
            className="gauge-arc-inner"
            transform={`rotate(180 ${size / 2} ${size / 2})`}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
          <span className="text-sm font-mono font-bold text-white tabular-nums leading-none">
            {displayScore}%
          </span>
          <span className="text-[9px] font-mono text-slate-400 uppercase tracking-wider mt-0.5 leading-none">
            Safe
          </span>
        </div>
      </div>
    </div>
  );
}

type RiskTrendPoint = {
  date: string;
  label: string;
  riskScore: number;
  anomalies: number;
  criticalAnomalies: number;
  flaggedSessions: number;
  blockedEvents: number;
  accessCount: number;
};

type RiskTrendResponse = {
  days: number;
  rangeStart: string;
  rangeEnd: string;
  summary: {
    peakRisk: number;
    avgRisk: number;
    totalAnomalies: number;
    totalFlaggedSessions: number;
    totalBlocked: number;
  };
  points: RiskTrendPoint[];
};

function RiskTrendTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload: RiskTrendPoint }>;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const p = payload[0].payload;
  return (
    <div className="bg-[#072456] border border-[#2b68c9] rounded-xl px-3.5 py-2.5 text-xs shadow-xl space-y-1">
      <div className="font-semibold text-white font-mono">{p.date}</div>
      <div className="flex justify-between gap-4 text-slate-300">
        <span>Risk Score</span>
        <span className={`font-mono font-semibold ${p.riskScore >= 80 ? 'text-rose-400' : p.riskScore >= 60 ? 'text-amber-400' : 'text-cyan-300'}`}>
          {p.riskScore} / 100
        </span>
      </div>
      <div className="flex justify-between gap-4 text-slate-300">
        <span>Anomalies</span>
        <span className="font-mono text-amber-300">{p.anomalies}</span>
      </div>
      <div className="flex justify-between gap-4 text-slate-300">
        <span>Flagged Sessions</span>
        <span className="font-mono text-rose-300">{p.flaggedSessions}</span>
      </div>
      <div className="flex justify-between gap-4 text-slate-400">
        <span>Blocked / Access</span>
        <span className="font-mono">{p.blockedEvents} / {p.accessCount}</span>
      </div>
    </div>
  );
}

export function OverviewModule({
  data,
  users,
  vaultItems,
  currentOperator,
  requireMfa,
  onNavigate,
  onOpenNewJit,
  onOpenBreakGlass,
  onViewLiveSession,
  onRefresh,
  onNotify,
  onClearWorkspace,
  onLoadSampleData,
}: {
  data: OverviewSnapshot | null;
  users: PamUser[];
  vaultItems: VaultItem[];
  currentOperator: string;
  requireMfa?: (actionLabel: string, callback: () => Promise<void>) => void;
  onNavigate: (module: ModuleId) => void;
  onOpenNewJit: () => void;
  onOpenBreakGlass: () => void;
  onViewLiveSession: (session: RecordedSession) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
  onClearWorkspace: () => Promise<void>;
  onLoadSampleData: () => Promise<void>;
}) {
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [vaultQuickOpen, setVaultQuickOpen] = useState(false);
  const [execReportOpen, setExecReportOpen] = useState(false);
  const [selectedVaultId, setSelectedVaultId] = useState('');
  const [busyAction, setBusyAction] = useState<'clear' | 'reset' | 'checkout' | null>(null);
  const [trendRange, setTrendRange] = useState<7 | 14 | 30>(30);
  const [trendData, setTrendData] = useState<RiskTrendResponse | null>(null);
  const [telemetryTick, setTelemetryTick] = useState(0);
  const [showRiskSeries, setShowRiskSeries] = useState(true);
  const [showAnomaliesSeries, setShowAnomaliesSeries] = useState(true);
  const [showFlaggedSeries, setShowFlaggedSeries] = useState(true);

  useEffect(() => {
    if (data) {
      setTelemetryTick((t) => t + 1);
    }
  }, [data]);

  useEffect(() => {
    let active = true;
    apiFetch<RiskTrendResponse>(`/api/v1/intelligence/risk-trend?days=${trendRange}`)
      .then((res) => {
        if (active) setTrendData(res);
      })
      .catch(() => {
        // leave previous trend state intact on transient errors
      });
    return () => {
      active = false;
    };
  }, [trendRange, data]);

  const canManageWorkspace = canPerform(currentOperator, 'assets:manage');
  const canCheckout = canPerform(currentOperator, 'vault:checkout');
  const canRotateVault = canPerform(currentOperator, 'vault:rotate');
  const canTerminate = canPerform(currentOperator, 'session:terminate');

  // Derive real risk scores per asset category directly from live API records
  const riskByTier = useMemo(() => {
    if (!data) return [];
    const map = new Map<string, { score: number; count: number }>();

    for (const a of data.assets) {
      const base =
        a.criticality === 'CRITICAL' ? 70 : a.criticality === 'HIGH' ? 50 : a.criticality === 'MEDIUM' ? 30 : 15;
      const penalty = a.compliance === 'Non-Compliant' ? 25 : a.compliance === 'Attention' ? 12 : 0;
      const entry = map.get(a.category) ?? { score: 0, count: 0 };
      entry.score = Math.max(entry.score, Math.min(100, base + penalty));
      entry.count += 1;
      map.set(a.category, entry);
    }

    for (const b of data.topAnomalies) {
      if (b.disposition === 'MITIGATED') continue;
      const key = b.category === 'DB' ? 'Database' : b.category === 'IAM' ? 'Identity' : b.category;
      const entry = map.get(key) ?? { score: 0, count: 0 };
      entry.score = Math.max(entry.score, b.anomalyScore);
      entry.count += 1;
      map.set(key, entry);
    }

    return Array.from(map.entries())
      .map(([tier, val]) => ({
        tier,
        score: val.score,
        fill: val.score >= 80 ? '#ef4444' : val.score >= 60 ? '#f59e0b' : val.score >= 40 ? '#06b6d4' : '#10b981',
      }))
      .sort((a, b) => b.score - a.score)
      .slice(0, 6);
  }, [data]);

  // Derive time-series Area Chart (Privileged Access vs. Anomalies) strictly from live session/behavior timestamps
  const timeSeriesData = useMemo(() => {
    if (!data) return [];
    if (data.recentSessions.length === 0 && data.topAnomalies.length === 0) return [];

    const buckets = new Map<string, { hour: string; access: number; anomalies: number }>();
    const touch = (label: string) => {
      const existing = buckets.get(label);
      if (existing) return existing;
      const created = { hour: label, access: 0, anomalies: 0 };
      buckets.set(label, created);
      return created;
    };

    for (const s of data.recentSessions) {
      const match = s.startedAt.match(/(\d{2}):\d{2}/);
      const label = match ? `${match[1]}:00` : 'Live';
      const b = touch(label);
      b.access += Math.max(1, s.commands.length);
      b.anomalies += s.commands.filter((c) => c.flagged).length;
    }

    for (const a of data.topAnomalies) {
      const match = a.timeUtc.match(/(\d{2}):\d{2}/);
      const label = match ? `${match[1]}:00` : 'Live';
      const b = touch(label);
      if (a.anomalyScore >= 40) b.anomalies += 1;
    }

    return Array.from(buckets.values()).sort((a, b) => a.hour.localeCompare(b.hour));
  }, [data]);

  // Derive real high-risk alerts feed from live backend records
  const liveAlerts = useMemo(() => {
    if (!data) return [];
    const items: Array<{
      id: string;
      severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
      title: string;
      detail: string;
      target: ModuleId;
    }> = [];

    for (const b of data.topAnomalies) {
      if (b.disposition === 'MITIGATED') continue;
      items.push({
        id: `ueba-${b.id}`,
        severity: b.severity === 'CRITICAL' ? 'CRITICAL' : b.severity === 'HIGH' ? 'HIGH' : 'MEDIUM',
        title: b.eventName,
        detail: `${b.user} on ${b.resource} · Score ${b.anomalyScore}/100`,
        target: 'intelligence',
      });
    }

    for (const v of vaultItems) {
      if (v.exposureDetected || v.rotationStatus === 'Failed') {
        items.push({
          id: `vault-${v.id}`,
          severity: 'CRITICAL',
          title: `Vault risk: ${v.accountName}`,
          detail: `${v.targetHost} · Rotation ${v.rotationStatus}`,
          target: 'vault',
        });
      }
    }

    for (const r of data.pendingRequests) {
      if (r.isBreakGlass || r.riskLevel === 'CRITICAL') {
        items.push({
          id: `jit-${r.id}`,
          severity: r.isBreakGlass ? 'CRITICAL' : 'HIGH',
          title: `${r.isBreakGlass ? 'Break-Glass' : 'Critical'} approval needed`,
          detail: `${r.requester} → ${r.assetName} (${r.ticketReference})`,
          target: 'jit',
        });
      }
    }

    return items.slice(0, 6);
  }, [data, vaultItems]);

  if (!data) {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5">
        {[1, 2, 3, 4, 5, 6].map((i) => (
          <div
            key={i}
            className="h-32 bg-[#0b2e6b] border border-[#2258ad] rounded-xl animate-pulse"
          />
        ))}
      </div>
    );
  }

  const { kpis } = data;
  const isWorkspaceEmpty =
    kpis.totalAssets === 0 &&
    users.length <= 1 &&
    vaultItems.length === 0 &&
    data.recentSessions.length === 0 &&
    data.pendingRequests.length === 0 &&
    data.topAnomalies.length === 0;

  const aiRiskScore = Math.max(0, 100 - Math.round(kpis.postureScore));

  const chosenVaultId = selectedVaultId || vaultItems.find((v) => !v.checkedOutBy)?.id || vaultItems[0]?.id || '';
  const chosenVault = vaultItems.find((v) => v.id === chosenVaultId) ?? null;
  const lockedByOther = Boolean(
    chosenVault?.checkedOutBy && chosenVault.checkedOutBy !== currentOperator && !canRotateVault,
  );

  async function handleConfirmClear() {
    setBusyAction('clear');
    try {
      await onClearWorkspace();
      setConfirmClearOpen(false);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleLoadSample() {
    setBusyAction('reset');
    try {
      await onLoadSampleData();
    } finally {
      setBusyAction(null);
    }
  }

  async function handleInstantCheckout() {
    if (!chosenVault) return;
    setBusyAction('checkout');
    try {
      await apiFetch(`/api/v1/vault/${chosenVault.id}/checkout`, { method: 'POST' });
      await onRefresh();
      setVaultQuickOpen(false);
      onNotify(
        chosenVault.checkedOutBy
          ? `Checked in ${chosenVault.accountName}; gateway lease released.`
          : `Issued instant Vault checkout for ${chosenVault.accountName} (secret stays sealed).`,
        'success',
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Checkout denied', 'error');
    } finally {
      setBusyAction(null);
    }
  }

  function handleTerminateSession(ses: RecordedSession) {
    const execute = async () => {
      try {
        await apiFetch(`/api/v1/sessions/${ses.id}/terminate`, { method: 'POST' });
        await onRefresh();
        onNotify(`Terminated live session ${ses.id} (${ses.target}).`, 'success');
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Termination denied', 'error');
      }
    };
    if (requireMfa) {
      requireMfa(`Terminate live session ${ses.id} (${ses.target})`, execute);
    } else {
      void execute();
    }
  }

  return (
    <div className="space-y-6">
      {/* Quick Action Toolbar */}
      <Panel className="p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 mr-1 flex items-center gap-1.5">
            <Zap size={14} className="text-cyan-400" /> Quick Actions
          </span>
          <button
            type="button"
            disabled={!canCheckout || vaultItems.length === 0}
            title={
              !canCheckout
                ? permissionDeniedReason(currentOperator, 'vault:checkout')
                : vaultItems.length === 0
                ? 'Add a Vault credential first'
                : 'Instant zero-exposure Vault checkout'
            }
            onClick={() => setVaultQuickOpen(true)}
            className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 text-sm font-semibold inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
          >
            <KeyRound size={15} /> Instant Vault Checkout
          </button>
          <button
            type="button"
            onClick={onOpenBreakGlass}
            className="px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-sm font-semibold inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
          >
            <ShieldAlert size={15} /> Emergency Break-Glass
          </button>
          <button
            type="button"
            onClick={() => onNavigate('gateways')}
            className="px-3.5 py-2 rounded-lg bg-[#0d357a] hover:bg-[#144599] border border-[#2a67c9] text-white text-sm font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
          >
            <Terminal size={15} /> Jump Server
          </button>
          <button
            type="button"
            onClick={onOpenNewJit}
            className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
          >
            <Plus size={15} /> New JIT Request
          </button>
          <button
            type="button"
            onClick={() => setExecReportOpen(true)}
            className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
          >
            <FileBarChart2 size={15} /> Executive Report
          </button>
        </div>

        <div className="flex items-center gap-2.5">
          {isWorkspaceEmpty ? (
            <button
              type="button"
              disabled={!canManageWorkspace || busyAction === 'reset'}
              title={canManageWorkspace ? 'Load starter enterprise dataset' : permissionDeniedReason(currentOperator, 'assets:manage')}
              onClick={() => void handleLoadSample()}
              className="px-3.5 py-2 rounded-lg bg-[#152238] hover:bg-[#1e3152] border border-[#2c446e] disabled:opacity-40 text-slate-100 text-sm font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
            >
              <DatabaseBackup size={15} /> Load Sample Data
            </button>
          ) : (
            <button
              type="button"
              disabled={!canManageWorkspace}
              title={canManageWorkspace ? 'Clear all mock users and operational records' : permissionDeniedReason(currentOperator, 'assets:manage')}
              onClick={() => setConfirmClearOpen(true)}
              className="px-3.5 py-2 rounded-lg bg-rose-950/50 hover:bg-rose-900/60 border border-rose-700/70 disabled:opacity-40 text-rose-200 text-sm font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
            >
              <Trash2 size={15} /> Clear Mock Data
            </button>
          )}
        </div>
      </Panel>

      {/* Empty State Onboarding Banner when Mock Data is Cleared */}
      {isWorkspaceEmpty && (
        <Panel className="p-8 text-center space-y-4">
          <div className="mx-auto w-14 h-14 rounded-2xl bg-[#103c87] border border-sky-300/45 flex items-center justify-center text-sky-300">
            <Server size={26} />
          </div>
          <div className="max-w-xl mx-auto">
            <h2 className="text-xl font-semibold text-white">Production Banking PAM Ready</h2>
            <p className="text-sm text-sky-100/85 mt-2 leading-relaxed">
              Workspace is clean with zero mock users or sample records. Only the bootstrap <span className="font-mono text-sky-300 font-semibold">admin</span> account is active, and your SHA-256 audit ledger is anchored. Start onboarding RBAC users, remote Jump Server targets, and sealed Vault credentials.
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
            <button
              type="button"
              onClick={() => onNavigate('identity')}
              className="px-4 py-2.5 rounded-lg bg-sky-400 hover:bg-sky-300 text-[#041d46] text-sm font-semibold inline-flex items-center gap-2 cursor-pointer"
            >
              <Users size={16} /> Create RBAC Users
            </button>
            <button
              type="button"
              onClick={() => onNavigate('gateways')}
              className="px-4 py-2.5 rounded-lg bg-[#1550b8] hover:bg-[#1c60d6] border border-sky-300/40 text-white text-sm font-semibold inline-flex items-center gap-2 cursor-pointer"
            >
              <Terminal size={16} /> Connect via Jump Server
            </button>
            <button
              type="button"
              onClick={() => onNavigate('vault')}
              className="px-4 py-2.5 rounded-lg bg-[#0d357a] hover:bg-[#144599] border border-[#2a67c9] text-white text-sm font-medium inline-flex items-center gap-2 cursor-pointer"
            >
              <KeyRound size={16} /> Add Vault Credential
            </button>
          </div>
        </Panel>
      )}

      {/* Primary KPI Row (5 KPIs + Radial AI Security Risk Gauge) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <KpiTile
          label="Live Sessions"
          value={kpis.activeSessions}
          meta={`${kpis.recordedCoveragePct}% recorded`}
          tone="accent"
          icon={<MonitorPlay size={18} />}
        />
        <KpiTile
          label="Pending Approvals"
          value={kpis.pendingApprovals}
          meta="Maker-checker queue"
          tone={kpis.pendingApprovals > 0 ? 'warn' : 'good'}
          icon={<ClipboardCheck size={18} />}
        />
        <KpiTile
          label="Open Critical Alerts"
          value={kpis.criticalAlerts}
          meta={`${kpis.highAlerts} high severity`}
          tone={kpis.criticalAlerts > 0 ? 'critical' : 'good'}
          icon={<ShieldAlert size={18} />}
        />
        <KpiTile
          label="Banking Assets"
          value={kpis.totalAssets}
          meta={`${kpis.criticalAssets} critical tier`}
          icon={<Server size={18} />}
        />
        <KpiTile
          label="Vault Compliance"
          value={vaultItems.length === 0 ? '—' : `${kpis.rotationCompliance}%`}
          meta={`${vaultItems.length} vaulted refs`}
          tone={vaultItems.length === 0 ? 'default' : kpis.rotationCompliance >= 90 ? 'good' : 'warn'}
          icon={<KeyRound size={18} />}
        />

        {/* Animated Dual-Arc SVG AI Security Risk Gauge */}
        <AnimatedRiskGauge
          postureScore={kpis.postureScore}
          aiRiskScore={aiRiskScore}
          telemetryTick={telemetryTick}
          onRefreshTelemetry={onRefresh}
        />
      </div>

      {/* Interactive 30-Day Risk Score Trend Chart */}
      <Panel className="overflow-hidden">
        <PanelHeader
          title={`Interactive Risk Score Trend (${trendRange} Days)`}
          subtitle="Daily privileged access anomaly telemetry computed strictly from live sessions, UEBA events, and audit logs"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex items-center bg-[#072354] border border-[#2258ad] rounded-lg p-0.5">
                {([7, 14, 30] as const).map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => setTrendRange(d)}
                    className={`px-2.5 py-1 text-xs font-mono font-medium rounded-md cursor-pointer transition-colors ${
                      trendRange === d
                        ? 'bg-sky-400 text-[#041d46] font-semibold'
                        : 'text-sky-100/80 hover:text-white'
                    }`}
                  >
                    {d}D
                  </button>
                ))}
              </div>
            </div>
          }
        />
        <div className="p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 flex-1 min-w-[280px]">
              <div className="bg-[#072354] border border-[#1f55ad] rounded-lg px-3.5 py-2.5">
                <div className="text-[11px] text-sky-200/80">Peak Risk</div>
                <div className={`text-lg font-mono font-bold tabular-nums ${(trendData?.summary.peakRisk ?? 0) >= 80 ? 'text-rose-300' : (trendData?.summary.peakRisk ?? 0) >= 60 ? 'text-amber-300' : 'text-emerald-300'}`}>
                  {trendData?.summary.peakRisk ?? 0}<span className="text-xs text-sky-200/60 font-normal">/100</span>
                </div>
              </div>
              <div className="bg-[#072354] border border-[#1f55ad] rounded-lg px-3.5 py-2.5">
                <div className="text-[11px] text-sky-200/80">Avg Risk</div>
                <div className="text-lg font-mono font-bold tabular-nums text-white">
                  {trendData?.summary.avgRisk ?? 0}<span className="text-xs text-sky-200/60 font-normal">/100</span>
                </div>
              </div>
              <div className="bg-[#072354] border border-[#1f55ad] rounded-lg px-3.5 py-2.5">
                <div className="text-[11px] text-sky-200/80">Total Anomalies</div>
                <div className="text-lg font-mono font-bold tabular-nums text-amber-300">
                  {trendData?.summary.totalAnomalies ?? 0}
                </div>
              </div>
              <div className="bg-[#072354] border border-[#1f55ad] rounded-lg px-3.5 py-2.5">
                <div className="text-[11px] text-sky-200/80">Flagged Sessions</div>
                <div className="text-lg font-mono font-bold tabular-nums text-rose-300">
                  {trendData?.summary.totalFlaggedSessions ?? 0}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <button
                type="button"
                onClick={() => setShowRiskSeries((v) => !v)}
                className={`px-2.5 py-1.5 rounded-md border font-medium cursor-pointer transition-colors ${
                  showRiskSeries
                    ? 'bg-sky-400/20 border-sky-300/60 text-sky-100'
                    : 'bg-[#072354] border-[#1f55ad] text-sky-200/50'
                }`}
              >
                Risk Score
              </button>
              <button
                type="button"
                onClick={() => setShowAnomaliesSeries((v) => !v)}
                className={`px-2.5 py-1.5 rounded-md border font-medium cursor-pointer transition-colors ${
                  showAnomaliesSeries
                    ? 'bg-amber-400/20 border-amber-300/60 text-amber-100'
                    : 'bg-[#072354] border-[#1f55ad] text-sky-200/50'
                }`}
              >
                Anomalies
              </button>
              <button
                type="button"
                onClick={() => setShowFlaggedSeries((v) => !v)}
                className={`px-2.5 py-1.5 rounded-md border font-medium cursor-pointer transition-colors ${
                  showFlaggedSeries
                    ? 'bg-rose-400/20 border-rose-300/60 text-rose-100'
                    : 'bg-[#072354] border-[#1f55ad] text-sky-200/50'
                }`}
              >
                Flagged Sessions
              </button>
            </div>
          </div>

          <div className="h-[280px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={trendData?.points ?? []} margin={{ top: 10, right: 18, left: -12, bottom: 4 }}>
                <defs>
                  <linearGradient id="riskTrendGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.03} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e4b96" vertical={false} />
                <XAxis
                  dataKey="label"
                  stroke="#94a3b8"
                  fontSize={12}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={16}
                />
                <YAxis
                  yAxisId="risk"
                  domain={[0, 100]}
                  stroke="#94a3b8"
                  fontSize={12}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  yAxisId="count"
                  orientation="right"
                  allowDecimals={false}
                  stroke="#64748b"
                  fontSize={12}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip content={<RiskTrendTooltip />} />
                <ReferenceLine yAxisId="risk" y={60} stroke="#f59e0b" strokeDasharray="4 4" label={{ value: 'High (60)', fill: '#f59e0b', fontSize: 11, position: 'insideTopRight' }} />
                <ReferenceLine yAxisId="risk" y={80} stroke="#ef4444" strokeDasharray="4 4" label={{ value: 'Critical (80)', fill: '#ef4444', fontSize: 11, position: 'insideTopRight' }} />
                {showRiskSeries && (
                  <Area
                    yAxisId="risk"
                    type="monotone"
                    dataKey="riskScore"
                    name="Risk Score"
                    stroke="#06b6d4"
                    strokeWidth={2.5}
                    fill="url(#riskTrendGrad)"
                  />
                )}
                {showAnomaliesSeries && (
                  <Bar
                    yAxisId="count"
                    dataKey="anomalies"
                    name="Anomalies"
                    fill="#f59e0b"
                    radius={[4, 4, 0, 0]}
                    barSize={trendRange === 7 ? 24 : 12}
                  />
                )}
                {showFlaggedSeries && (
                  <Line
                    yAxisId="count"
                    type="monotone"
                    dataKey="flaggedSessions"
                    name="Flagged Sessions"
                    stroke="#f43f5e"
                    strokeWidth={2}
                    dot={{ r: 2.5, fill: '#f43f5e' }}
                    activeDot={{ r: 5 }}
                  />
                )}
              </ComposedChart>
            </ResponsiveContainer>
          </div>
          {(trendData?.summary.peakRisk ?? 0) === 0 && (
            <div className="text-xs text-slate-400 text-center">
              Baseline healthy state: zero privileged access anomalies recorded across the last {trendRange} days.
            </div>
          )}
        </div>
      </Panel>

      {/* Live Charts Row: Time-Series Area Chart + Risk by Infrastructure Tier */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Panel className="flex flex-col">
          <PanelHeader
            title="Privileged Access vs. Anomalies"
            subtitle="Time-series command & anomaly activity computed from live session timestamps"
          />
          <div className="p-5 flex-1 min-h-[280px] flex items-center justify-center">
            {timeSeriesData.length === 0 ? (
              <div className="text-sm text-slate-400 text-center">
                No session or anomaly telemetry yet. Launch a session to populate the time-series trend.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height={260}>
                <AreaChart data={timeSeriesData} margin={{ top: 8, right: 16, left: -12, bottom: 4 }}>
                  <defs>
                    <linearGradient id="accessGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="anomGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e4b96" vertical={false} />
                  <XAxis dataKey="hour" stroke="#bfdbfe" fontSize={13} tickLine={false} axisLine={false} />
                  <YAxis stroke="#bfdbfe" fontSize={13} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={TooltipStyle()} />
                  <Area type="monotone" dataKey="access" name="Privileged Actions" stroke="#38bdf8" strokeWidth={2.5} fill="url(#accessGrad)" />
                  <Area type="monotone" dataKey="anomalies" name="Detected Anomalies" stroke="#fb7185" strokeWidth={2.5} fill="url(#anomGrad)" />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>

        <Panel className="flex flex-col">
          <PanelHeader
            title="Risk Score by Infrastructure Tier"
            subtitle="Peak risk score calculated from live asset criticality and open alerts"
          />
          <div className="p-5 flex-1 min-h-[280px] flex items-center justify-center">
            {riskByTier.length === 0 ? (
              <div className="text-sm text-sky-100/75 text-center">
                No active infrastructure risk tiers to display yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height={260}>
                <BarChart data={riskByTier} layout="vertical" margin={{ top: 4, right: 20, left: 12, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e4b96" horizontal={false} />
                  <XAxis type="number" domain={[0, 100]} stroke="#bfdbfe" fontSize={13} tickLine={false} axisLine={false} />
                  <YAxis dataKey="tier" type="category" stroke="#e0f2fe" fontSize={13} width={118} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={TooltipStyle()} />
                  <Bar dataKey="score" name="Peak Risk Score" radius={[0, 6, 6, 0]} barSize={22}>
                    {riskByTier.map((entry) => (
                      <Cell key={entry.tier} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>
      </div>

      {/* Live Privileged Sessions Table + High-Risk Alerts Feed */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <Panel className="xl:col-span-2 overflow-hidden flex flex-col">
          <PanelHeader
            title="Live Privileged Sessions"
            subtitle="Active and recorded sessions proxied through isolated jump gateways"
            action={
              <button
                type="button"
                onClick={() => onNavigate('sessions')}
                className="px-3.5 py-2 text-sm font-medium bg-[#0d357a] hover:bg-[#144599] text-white border border-[#2a67c9] rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                Session Intelligence <ArrowUpRight size={15} />
              </button>
            }
          />
          <div className="overflow-x-auto flex-1">
            {data.recentSessions.length === 0 ? (
              <div className="px-6 py-12 text-center text-sm text-sky-100/75">
                No privileged sessions recorded yet. Launch a Jump Server proxy or JIT session to monitor it here.
              </div>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="text-xs font-medium text-sky-100 border-b border-[#1f55ad] bg-[#072354]">
                  <tr>
                    <th className="py-3.5 px-5">User</th>
                    <th className="py-3.5 px-4">Target Asset</th>
                    <th className="py-3.5 px-4">Protocol</th>
                    <th className="py-3.5 px-4">Status</th>
                    <th className="py-3.5 px-4">Risk</th>
                    <th className="py-3.5 px-5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1a4994]">
                  {data.recentSessions.slice(0, 6).map((ses) => {
                    const active = ses.status === 'Live' || ses.status === 'Flagged';
                    return (
                      <tr key={ses.id} className="hover:bg-[#10397d] transition-colors">
                        <td className="py-3.5 px-5">
                          <div className="font-medium text-white">{ses.user}</div>
                          <div className="text-xs text-slate-400 font-mono">{ses.ticketRef}</div>
                        </td>
                        <td className="py-3.5 px-4 font-mono text-slate-200">{ses.target}</td>
                        <td className="py-3.5 px-4 font-mono text-cyan-300">{ses.protocol}</td>
                        <td className="py-3.5 px-4"><StatusText status={ses.status} /></td>
                        <td className="py-3.5 px-4"><StatusText status={ses.riskLevel} /></td>
                        <td className="py-3.5 px-5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => onViewLiveSession(ses)}
                              className="px-3 py-1.5 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 text-xs font-medium cursor-pointer"
                            >
                              View Live
                            </button>
                            {active && (
                              <button
                                type="button"
                                disabled={!canTerminate}
                                title={canTerminate ? 'Force-terminate session' : permissionDeniedReason(currentOperator, 'session:terminate')}
                                onClick={() => handleTerminateSession(ses)}
                                className="px-2.5 py-1.5 rounded-md bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 text-xs font-medium inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
                              >
                                <StopCircle size={12} /> Terminate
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

        <Panel className="overflow-hidden flex flex-col">
          <PanelHeader
            title="High-Risk Alerts"
            subtitle="Live signals from UEBA, Vault & JIT"
            action={
              <button
                type="button"
                onClick={() => onNavigate('intelligence')}
                className="text-sm text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
              >
                Review <ArrowUpRight size={15} />
              </button>
            }
          />
          <div className="divide-y divide-[#1a4994] flex-1">
            {liveAlerts.length === 0 ? (
              <div className="px-6 py-12 text-center text-sm text-sky-100/75">
                No active high-risk alerts. All monitored systems are clear.
              </div>
            ) : (
              liveAlerts.map((alert) => {
                const color =
                  alert.severity === 'CRITICAL'
                    ? 'text-rose-300'
                    : alert.severity === 'HIGH'
                    ? 'text-orange-300'
                    : 'text-amber-300';
                return (
                  <button
                    key={alert.id}
                    type="button"
                    onClick={() => onNavigate(alert.target)}
                    className="w-full text-left px-5 py-4 hover:bg-[#10397d] transition-colors cursor-pointer"
                  >
                    <div className={`text-sm font-semibold flex items-center gap-2 ${color}`}>
                      <AlertTriangle size={15} className="shrink-0" />
                      <span className="truncate">{alert.title}</span>
                    </div>
                    <div className="text-[13px] text-slate-300 mt-1 leading-snug">{alert.detail}</div>
                  </button>
                );
              })
            )}
          </div>
        </Panel>
      </div>

      {/* Instant Vault Checkout Modal */}
      <ModalShell
        open={vaultQuickOpen}
        title="Instant Vault Checkout"
        subtitle="Zero-exposure lease issuance. Plaintext secrets remain sealed inside AES-256-GCM vault storage."
        onClose={() => setVaultQuickOpen(false)}
      >
        <div className="space-y-4 text-sm">
          <label className="block">
            <span className="text-slate-300 block mb-1.5 font-medium">Select Sealed Credential</span>
            <select
              value={chosenVaultId}
              onChange={(e) => setSelectedVaultId(e.target.value)}
              className="w-full px-3.5 py-2.5 bg-[#072354] border border-[#2660bd] rounded-lg text-white font-mono"
            >
              {vaultItems.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.accountName} ({v.targetHost}){v.checkedOutBy ? ` — Locked by ${v.checkedOutBy}` : ' — Available'}
                </option>
              ))}
            </select>
          </label>
          {chosenVault && (
            <div className="bg-[#072354] border border-[#1f55ad] rounded-lg p-3.5 space-y-2 text-xs">
              <div className="flex justify-between">
                <span className="text-sky-200/80">Vault Reference</span>
                <span className="font-mono text-sky-300">{chosenVault.secretRef}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-sky-200/80">Masked Value</span>
                <span className="font-mono text-emerald-300 inline-flex items-center gap-1">
                  <Lock size={12} /> ••••••••••••
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-sky-200/80">Exclusive Lock</span>
                <span className="font-mono text-white">
                  {chosenVault.checkedOutBy ? `${chosenVault.checkedOutBy} (${chosenVault.checkoutExpires})` : 'Unlocked'}
                </span>
              </div>
            </div>
          )}
          {lockedByOther && chosenVault && (
            <div className="bg-amber-950/60 border border-amber-500/70 text-amber-100 rounded-lg px-3.5 py-2.5 text-xs flex items-center gap-2">
              <AlertTriangle size={14} className="shrink-0 text-amber-300" />
              <span>
                Checkout prevented: exclusively locked by <strong className="font-mono">{chosenVault.checkedOutBy}</strong>. Select another credential or wait until the lease expires.
              </span>
            </div>
          )}
          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => setVaultQuickOpen(false)}
              className="px-4 py-2 text-sm text-sky-100 border border-[#2660bd] rounded-lg cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={!chosenVault || lockedByOther || busyAction === 'checkout'}
              onClick={() => void handleInstantCheckout()}
              className="px-4 py-2 text-sm font-semibold bg-sky-400 hover:bg-sky-300 disabled:opacity-40 text-[#041d46] rounded-lg cursor-pointer"
            >
              {busyAction === 'checkout'
                ? 'Processing...'
                : lockedByOther
                ? 'Locked by Other'
                : chosenVault?.checkedOutBy
                ? 'Check In Lease'
                : 'Issue Exclusive Lease'}
            </button>
          </div>
        </div>
      </ModalShell>

      {/* Confirm Clear Mock Data Modal */}
      <ModalShell
        open={confirmClearOpen}
        title="Clear All Mock Users & Data?"
        subtitle="Removes all sample users, assets, credentials, requests, sessions, alerts, and vendors."
        onClose={() => setConfirmClearOpen(false)}
      >
        <div className="space-y-4 text-sm text-sky-100 leading-relaxed">
          <p>
            This clears the current dataset so you can start with a clean banking environment. Your tamper-evident SHA-256 audit ledger is preserved, and you can reload the sample dataset at any time.
          </p>
          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => setConfirmClearOpen(false)}
              className="px-4 py-2 text-sm text-sky-100 border border-[#2660bd] rounded-lg hover:text-white cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={busyAction === 'clear'}
              onClick={() => void handleConfirmClear()}
              className="px-4 py-2 text-sm font-semibold bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white rounded-lg cursor-pointer"
            >
              {busyAction === 'clear' ? 'Clearing...' : 'Clear Mock Data'}
            </button>
          </div>
        </div>
      </ModalShell>
      {/* Executive Summary Report Modal (PDF & Excel Export) */}
      <ExecutiveReportModal
        open={execReportOpen}
        initialDays={trendRange}
        onClose={() => setExecReportOpen(false)}
        onNotify={onNotify}
      />
    </div>
  );
}
