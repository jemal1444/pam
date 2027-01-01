import { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  RadialBarChart,
  RadialBar,
  PolarAngleAxis,
} from 'recharts';
import {
  AlertTriangle,
  ArrowUpRight,
  ClipboardCheck,
  DatabaseBackup,
  KeyRound,
  Lock,
  MonitorPlay,
  Plus,
  Server,
  ShieldAlert,
  StopCircle,
  Terminal,
  Trash2,
  Users,
  Zap,
} from 'lucide-react';
import { KpiTile, ModalShell, Panel, PanelHeader, StatusText } from '../components/ui';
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
    backgroundColor: '#0c1426',
    border: '1px solid #2b426a',
    borderRadius: '10px',
    fontSize: '13px',
    color: '#f8fafc',
  };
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
  const [selectedVaultId, setSelectedVaultId] = useState('');
  const [busyAction, setBusyAction] = useState<'clear' | 'reset' | 'checkout' | null>(null);

  const canManageWorkspace = canPerform(currentOperator, 'assets:manage');
  const canCheckout = canPerform(currentOperator, 'vault:checkout');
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
            className="h-32 bg-[#0e1628] border border-[#22324f] rounded-xl animate-pulse"
          />
        ))}
      </div>
    );
  }

  const { kpis } = data;
  const isWorkspaceEmpty =
    kpis.totalAssets === 0 &&
    users.length === 0 &&
    vaultItems.length === 0 &&
    data.recentSessions.length === 0 &&
    data.pendingRequests.length === 0 &&
    data.topAnomalies.length === 0;

  const postureColor =
    kpis.postureScore >= 85 ? '#10b981' : kpis.postureScore >= 70 ? '#f59e0b' : '#ef4444';
  const aiRiskScore = Math.max(0, 100 - Math.round(kpis.postureScore));
  const radialScoreData = [{ name: 'Posture', value: Math.round(kpis.postureScore), fill: postureColor }];

  const chosenVaultId = selectedVaultId || vaultItems.find((v) => !v.checkedOutBy)?.id || vaultItems[0]?.id || '';
  const chosenVault = vaultItems.find((v) => v.id === chosenVaultId) ?? null;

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
            className="px-3.5 py-2 rounded-lg bg-[#16243d] hover:bg-[#1f3254] border border-[#2c446e] text-slate-100 text-sm font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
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
          <div className="mx-auto w-14 h-14 rounded-2xl bg-[#16243d] border border-[#2a3f63] flex items-center justify-center text-cyan-400">
            <Server size={26} />
          </div>
          <div className="max-w-xl mx-auto">
            <h2 className="text-xl font-semibold text-white">Clean Workspace Ready</h2>
            <p className="text-sm text-slate-400 mt-2 leading-relaxed">
              All sample users, mock assets, vault items, and demo alerts have been cleared. Your SHA-256 audit ledger remains intact. Add your own real banking assets, users, and credentials to begin, or reload the sample dataset at any time.
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
            <button
              type="button"
              onClick={() => onNavigate('assets')}
              className="px-4 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold inline-flex items-center gap-2 cursor-pointer"
            >
              <Server size={16} /> Add Banking Asset
            </button>
            <button
              type="button"
              onClick={() => onNavigate('vault')}
              className="px-4 py-2.5 rounded-lg bg-[#16243d] hover:bg-[#1f3254] border border-[#2c446e] text-slate-100 text-sm font-medium inline-flex items-center gap-2 cursor-pointer"
            >
              <KeyRound size={16} /> Add Vault Credential
            </button>
            <button
              type="button"
              onClick={() => onNavigate('identity')}
              className="px-4 py-2.5 rounded-lg bg-[#16243d] hover:bg-[#1f3254] border border-[#2c446e] text-slate-100 text-sm font-medium inline-flex items-center gap-2 cursor-pointer"
            >
              <Users size={16} /> Manage Identities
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

        {/* Radial AI Security Risk Gauge */}
        <div className="bg-[#0e1628] border border-[#22324f] rounded-xl p-5 flex items-center justify-between gap-2 min-h-[126px]">
          <div className="min-w-0">
            <div className="text-sm font-medium text-slate-300 leading-snug">AI Risk Gauge</div>
            <div className="text-3xl font-bold font-mono tabular-nums text-white mt-2">
              {Math.round(kpis.postureScore)}
              <span className="text-sm text-slate-400 font-normal">/100</span>
            </div>
            <div className="text-[13px] text-slate-400 mt-1">
              Risk idx: {aiRiskScore}
            </div>
          </div>
          <div className="w-[74px] h-[74px] shrink-0">
            <ResponsiveContainer width="100%" height="100%">
              <RadialBarChart
                innerRadius="68%"
                outerRadius="100%"
                data={radialScoreData}
                startAngle={90}
                endAngle={-270}
              >
                <PolarAngleAxis type="number" domain={[0, 100]} angleAxisId={0} tick={false} />
                <RadialBar background={{ fill: '#1e2f4c' }} dataKey="value" cornerRadius={8} />
              </RadialBarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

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
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2f4c" vertical={false} />
                  <XAxis dataKey="hour" stroke="#94a3b8" fontSize={13} tickLine={false} axisLine={false} />
                  <YAxis stroke="#94a3b8" fontSize={13} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={TooltipStyle()} />
                  <Area type="monotone" dataKey="access" name="Privileged Actions" stroke="#06b6d4" strokeWidth={2.5} fill="url(#accessGrad)" />
                  <Area type="monotone" dataKey="anomalies" name="Detected Anomalies" stroke="#ef4444" strokeWidth={2.5} fill="url(#anomGrad)" />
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
              <div className="text-sm text-slate-400 text-center">
                No active infrastructure risk tiers to display yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height={260}>
                <BarChart data={riskByTier} layout="vertical" margin={{ top: 4, right: 20, left: 12, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2f4c" horizontal={false} />
                  <XAxis type="number" domain={[0, 100]} stroke="#94a3b8" fontSize={13} tickLine={false} axisLine={false} />
                  <YAxis dataKey="tier" type="category" stroke="#cbd5e1" fontSize={13} width={118} tickLine={false} axisLine={false} />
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
                className="px-3.5 py-2 text-sm font-medium bg-[#16243d] hover:bg-[#1f3254] text-slate-100 border border-[#2b426a] rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                Session Intelligence <ArrowUpRight size={15} />
              </button>
            }
          />
          <div className="overflow-x-auto flex-1">
            {data.recentSessions.length === 0 ? (
              <div className="px-6 py-12 text-center text-sm text-slate-400">
                No privileged sessions recorded yet. Launch a Jump Server proxy or JIT session to monitor it here.
              </div>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="text-xs font-medium text-slate-400 border-b border-[#1c2a44] bg-[#0b1222]">
                  <tr>
                    <th className="py-3.5 px-5">User</th>
                    <th className="py-3.5 px-4">Target Asset</th>
                    <th className="py-3.5 px-4">Protocol</th>
                    <th className="py-3.5 px-4">Status</th>
                    <th className="py-3.5 px-4">Risk</th>
                    <th className="py-3.5 px-5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1a2740]">
                  {data.recentSessions.slice(0, 6).map((ses) => {
                    const active = ses.status === 'Live' || ses.status === 'Flagged';
                    return (
                      <tr key={ses.id} className="hover:bg-[#131e33] transition-colors">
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
          <div className="divide-y divide-[#1a2740] flex-1">
            {liveAlerts.length === 0 ? (
              <div className="px-6 py-12 text-center text-sm text-slate-400">
                No active high-risk alerts. All monitored systems are clear.
              </div>
            ) : (
              liveAlerts.map((alert) => {
                const color =
                  alert.severity === 'CRITICAL'
                    ? 'text-rose-400'
                    : alert.severity === 'HIGH'
                    ? 'text-orange-400'
                    : 'text-amber-400';
                return (
                  <button
                    key={alert.id}
                    type="button"
                    onClick={() => onNavigate(alert.target)}
                    className="w-full text-left px-5 py-4 hover:bg-[#131e33] transition-colors cursor-pointer"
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
              className="w-full px-3.5 py-2.5 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono"
            >
              {vaultItems.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.accountName} ({v.targetHost}){v.checkedOutBy ? ` — Locked by ${v.checkedOutBy}` : ' — Available'}
                </option>
              ))}
            </select>
          </label>
          {chosenVault && (
            <div className="bg-[#0a101d] border border-[#1f3152] rounded-lg p-3.5 space-y-2 text-xs">
              <div className="flex justify-between">
                <span className="text-slate-400">Vault Reference</span>
                <span className="font-mono text-cyan-300">{chosenVault.secretRef}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Masked Value</span>
                <span className="font-mono text-emerald-400 inline-flex items-center gap-1">
                  <Lock size={12} /> ••••••••••••
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Exclusive Lock</span>
                <span className="font-mono text-slate-200">
                  {chosenVault.checkedOutBy ? `${chosenVault.checkedOutBy} (${chosenVault.checkoutExpires})` : 'Unlocked'}
                </span>
              </div>
            </div>
          )}
          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => setVaultQuickOpen(false)}
              className="px-4 py-2 text-sm text-slate-300 border border-[#243657] rounded-lg cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={!chosenVault || busyAction === 'checkout'}
              onClick={() => void handleInstantCheckout()}
              className="px-4 py-2 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 rounded-lg cursor-pointer"
            >
              {busyAction === 'checkout'
                ? 'Processing...'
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
        <div className="space-y-4 text-sm text-slate-300 leading-relaxed">
          <p>
            This clears the current dataset so you can start with a clean banking environment. Your tamper-evident SHA-256 audit ledger is preserved, and you can reload the sample dataset at any time.
          </p>
          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => setConfirmClearOpen(false)}
              className="px-4 py-2 text-sm text-slate-300 border border-[#243657] rounded-lg hover:text-white cursor-pointer"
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
    </div>
  );
}
