import { useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from 'recharts';
import {
  Activity,
  ArrowUpRight,
  BrainCircuit,
  ClipboardCheck,
  KeyRound,
  MonitorPlay,
  Server,
  ShieldAlert,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { KpiTile, Panel, PanelHeader, StatusText, TabStrip } from '../components/ui';
import type { ModuleId, OverviewSnapshot } from '../types';

type Perspective = 'executive' | 'is-security' | 'infrastructure' | 'soc' | 'audit';

const TREND_7D = [
  { label: 'Mon', ssh: 28, rdp: 14, db: 19, alerts: 3 },
  { label: 'Tue', ssh: 34, rdp: 19, db: 22, alerts: 5 },
  { label: 'Wed', ssh: 31, rdp: 16, db: 18, alerts: 2 },
  { label: 'Thu', ssh: 46, rdp: 24, db: 29, alerts: 7 },
  { label: 'Fri', ssh: 42, rdp: 21, db: 25, alerts: 4 },
  { label: 'Sat', ssh: 16, rdp: 7, db: 11, alerts: 2 },
  { label: 'Sun', ssh: 22, rdp: 9, db: 14, alerts: 3 },
];

const BRANCH_ACCESS = [
  { branch: 'HQ Core', sessions: 64 },
  { branch: 'Treasury', sessions: 22 },
  { branch: 'DR Site', sessions: 14 },
  { branch: 'Dire Dawa', sessions: 11 },
  { branch: 'Hawassa', sessions: 9 },
  { branch: 'Vendor DMZ', sessions: 8 },
];

const AUTH_DONUT = [
  { name: 'FIDO2 / WebAuthn', value: 52, color: '#3b82f6' },
  { name: 'TOTP MFA', value: 38, color: '#10b981' },
  { name: 'Bypass Risk', value: 10, color: '#ef4444' },
];

const RISK_MATRIX = [
  { level: 'L5 Critical', L: 0, M: 1, H: 1, C: 2 },
  { level: 'L4 High', L: 2, M: 2, H: 1, C: 0 },
  { level: 'L3 Prod', L: 4, M: 3, H: 0, C: 0 },
  { level: 'L2 UAT', L: 6, M: 1, H: 0, C: 0 },
];

const FRAMEWORKS = [
  { name: 'NBE / INSA Guidelines', pct: 94, open: 2 },
  { name: 'SWIFT CSP Controls', pct: 97, open: 1 },
  { name: 'ISO 27001 (A.9 / A.12)', pct: 91, open: 4 },
  { name: 'PCI DSS v4.0 Req 7–10', pct: 89, open: 5 },
];

function TooltipStyle() {
  return {
    backgroundColor: '#0c1220',
    border: '1px solid #243657',
    borderRadius: '8px',
    fontSize: '12px',
    color: '#e2e8f0',
  };
}

export function OverviewModule({
  data,
  onNavigate,
}: {
  data: OverviewSnapshot | null;
  onNavigate: (module: ModuleId) => void;
}) {
  const [perspective, setPerspective] = useState<Perspective>('executive');

  if (!data) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {[1, 2, 3, 4].map((i) => (
          <div
            key={i}
            className="h-28 bg-[#0f1625] border border-[#1e2d48] rounded-xl animate-pulse"
          />
        ))}
      </div>
    );
  }

  const { kpis } = data;
  const donutCards = [
    {
      title: 'MFA Bypass Exposure',
      value: kpis.mfaBypassRisk,
      pct: Math.round((kpis.mfaBypassRisk / Math.max(kpis.totalUsers, 1)) * 100),
      color: '#ef4444',
      breakdown: ['Branch IT (1)', 'Active Directory (0)', 'Keycloak SSO (0)'],
    },
    {
      title: 'Privileged Identities',
      value: kpis.totalUsers,
      pct: 100,
      color: '#3b82f6',
      breakdown: ['AD / LDAPS (4)', 'Keycloak SSO (4)', 'Vendor & BG (2)'],
    },
    {
      title: 'Dormant Accounts',
      value: kpis.dormantAccounts,
      pct: Math.round((kpis.dormantAccounts / Math.max(kpis.totalUsers, 1)) * 100),
      color: '#f59e0b',
      breakdown: ['90+ days inactive (1)', 'Recertification due (1)'],
    },
    {
      title: 'Rotation Compliance',
      value: `${kpis.rotationCompliance}%`,
      pct: kpis.rotationCompliance,
      color: '#10b981',
      breakdown: ['Auto-rotated (8)', 'Due soon (1)', 'Failed (1)'],
    },
  ];

  return (
    <div className="space-y-5">
      {/* Perspective selector + quick summary */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabStrip
          active={perspective}
          onChange={setPerspective}
          tabs={[
            { id: 'executive', label: 'Executive' },
            { id: 'is-security', label: 'IS Security' },
            { id: 'infrastructure', label: 'Infrastructure' },
            { id: 'soc', label: 'SOC' },
            { id: 'audit', label: 'Audit' },
          ]}
        />
        <div className="text-xs text-slate-400 tabular-nums">
          Posture score <span className="text-emerald-400 font-semibold font-mono">{kpis.postureScore.toFixed(0)}/100</span>
          <span className="mx-2 text-slate-600">·</span>
          Recording coverage <span className="text-slate-200 font-mono">{kpis.recordedCoveragePct}%</span>
          <span className="mx-2 text-slate-600">·</span>
          Ledger events <span className="text-slate-200 font-mono">{data.auditCount}</span>
        </div>
      </div>

      {/* EXECUTIVE PERSPECTIVE (Hyperport-inspired dense command center) */}
      {perspective === 'executive' && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-6 gap-3.5">
            <KpiTile
              label="Active Sessions"
              value={kpis.activeSessions}
              meta="SSH, Oracle & Vendor"
              tone="accent"
              icon={<MonitorPlay size={15} />}
            />
            <KpiTile
              label="Pending Approvals"
              value={kpis.pendingApprovals}
              meta="Maker-checker queue"
              tone={kpis.pendingApprovals > 0 ? 'warn' : 'good'}
              icon={<ClipboardCheck size={15} />}
            />
            <KpiTile
              label="Critical Alerts"
              value={kpis.criticalAlerts}
              meta="Open UEBA findings"
              tone={kpis.criticalAlerts > 0 ? 'critical' : 'good'}
              icon={<ShieldAlert size={15} />}
            />
            <KpiTile
              label="Managed Assets"
              value={kpis.totalAssets}
              meta={`${kpis.criticalAssets} critical tier`}
              icon={<Server size={15} />}
            />
            <KpiTile
              label="Vault Compliance"
              value={`${kpis.rotationCompliance}%`}
              meta="Zero plaintext exposure"
              tone={kpis.rotationCompliance >= 90 ? 'good' : 'warn'}
              icon={<KeyRound size={15} />}
            />
            <KpiTile
              label="Blocked Violations"
              value={kpis.blockedViolations24h}
              meta="Exports & SCP denied"
              tone="critical"
              icon={<Activity size={15} />}
            />
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
            {/* Left Favorites / Critical Assets */}
            <Panel className="xl:col-span-3 flex flex-col">
              <PanelHeader
                title="Critical Infrastructure"
                subtitle="High-tier targets"
                action={
                  <button
                    type="button"
                    onClick={() => onNavigate('assets')}
                    className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer flex items-center gap-0.5"
                  >
                    All <ArrowUpRight size={12} />
                  </button>
                }
              />
              <div className="divide-y divide-[#172338] flex-1">
                {data.assets
                  .filter((a) => a.criticality === 'CRITICAL')
                  .slice(0, 6)
                  .map((asset) => (
                    <div
                      key={asset.id}
                      className="px-4 py-3 flex items-center justify-between gap-2 hover:bg-[#131d30] transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-slate-200 truncate">
                          {asset.name}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 truncate mt-0.5">
                          {asset.protocol} · {asset.environment}
                        </div>
                      </div>
                      <StatusText status={asset.compliance} />
                    </div>
                  ))}
              </div>
            </Panel>

            {/* Center Time-Series Charts */}
            <Panel className="xl:col-span-6 flex flex-col">
              <PanelHeader
                title="Privileged Session Activity (7 Days)"
                subtitle="SSH, RDP, and Database proxy sessions vs. risk alerts"
              />
              <div className="p-4 flex-1 min-h-[260px]">
                <ResponsiveContainer width="100%" height={240}>
                  <AreaChart data={TREND_7D}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1b2942" vertical={false} />
                    <XAxis dataKey="label" stroke="#64748b" fontSize={11} tickLine={false} axisLine={false} />
                    <YAxis stroke="#64748b" fontSize={11} tickLine={false} axisLine={false} />
                    <Tooltip contentStyle={TooltipStyle()} />
                    <Area type="monotone" dataKey="ssh" name="SSH" stackId="1" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.22} />
                    <Area type="monotone" dataKey="db" name="Database" stackId="1" stroke="#10b981" fill="#10b981" fillOpacity={0.18} />
                    <Area type="monotone" dataKey="rdp" name="RDP" stackId="1" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.14} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            {/* Right MFA Auth Donut */}
            <Panel className="xl:col-span-3 flex flex-col">
              <PanelHeader title="Administrator MFA" subtitle="Strong authentication coverage" />
              <div className="p-4 flex-1 flex flex-col justify-between">
                <div className="h-[168px] relative">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={AUTH_DONUT}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={52}
                        outerRadius={72}
                        paddingAngle={2}
                        stroke="none"
                      >
                        {AUTH_DONUT.map((d) => (
                          <Cell key={d.name} fill={d.color} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={TooltipStyle()} />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                    <span className="text-2xl font-semibold text-white font-mono tabular-nums">90%</span>
                    <span className="text-[11px] text-slate-400">MFA Active</span>
                  </div>
                </div>
                <div className="space-y-1.5 mt-2">
                  {AUTH_DONUT.map((item) => (
                    <div key={item.name} className="flex items-center justify-between text-xs">
                      <span className="text-slate-300 flex items-center gap-2">
                        <span className="w-2 h-2 rounded-xs shrink-0" style={{ backgroundColor: item.color }} />
                        {item.name}
                      </span>
                      <span className="font-mono tabular-nums text-slate-200">{item.value}%</span>
                    </div>
                  ))}
                </div>
              </div>
            </Panel>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            {/* Risk Matrix */}
            <Panel className="xl:col-span-4">
              <PanelHeader title="Session Trust / Risk Matrix" subtitle="Active & recent sessions by asset tier" />
              <div className="p-4">
                <div className="grid grid-cols-5 gap-1.5 text-[11px] text-slate-400 mb-2">
                  <span />
                  <span className="text-center">Low</span>
                  <span className="text-center">Med</span>
                  <span className="text-center">High</span>
                  <span className="text-center">Crit</span>
                </div>
                <div className="space-y-1.5">
                  {RISK_MATRIX.map((row) => (
                    <div key={row.level} className="grid grid-cols-5 gap-1.5 items-center text-xs">
                      <span className="text-slate-400 text-[11px] truncate">{row.level}</span>
                      {[
                        { v: row.L, cls: row.L > 0 ? 'bg-emerald-950/80 text-emerald-300 border-emerald-900' : 'bg-[#131d30] text-slate-600 border-[#1a2740]' },
                        { v: row.M, cls: row.M > 0 ? 'bg-amber-950/70 text-amber-300 border-amber-900' : 'bg-[#131d30] text-slate-600 border-[#1a2740]' },
                        { v: row.H, cls: row.H > 0 ? 'bg-orange-950/75 text-orange-300 border-orange-900' : 'bg-[#131d30] text-slate-600 border-[#1a2740]' },
                        { v: row.C, cls: row.C > 0 ? 'bg-rose-950/85 text-rose-300 border-rose-900' : 'bg-[#131d30] text-slate-600 border-[#1a2740]' },
                      ].map((cell, idx) => (
                        <div
                          key={idx}
                          className={`h-9 rounded-md border flex items-center justify-center font-mono tabular-nums font-medium ${cell.cls}`}
                        >
                          {cell.v}
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              </div>
            </Panel>

            {/* Branch & Department Access */}
            <Panel className="xl:col-span-4">
              <PanelHeader title="Branch & Zone Access" subtitle="Privileged sessions last 7 days" />
              <div className="p-4 h-[215px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={BRANCH_ACCESS} layout="vertical" margin={{ left: 10, right: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1b2942" horizontal={false} />
                    <XAxis type="number" stroke="#64748b" fontSize={11} tickLine={false} axisLine={false} />
                    <YAxis type="category" dataKey="branch" stroke="#94a3b8" fontSize={11} width={78} tickLine={false} axisLine={false} />
                    <Tooltip contentStyle={TooltipStyle()} />
                    <Bar dataKey="sessions" fill="#3b82f6" radius={[0, 4, 4, 0]} barSize={16} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            {/* AI Advisory Insights */}
            <Panel className="xl:col-span-4 flex flex-col">
              <PanelHeader
                title="AI Security Insights"
                subtitle="Advisory only · requires human review"
                action={
                  <button
                    type="button"
                    onClick={() => onNavigate('intelligence')}
                    className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer flex items-center gap-0.5"
                  >
                    Open UEBA <ArrowUpRight size={12} />
                  </button>
                }
              />
              <div className="divide-y divide-[#172338] flex-1">
                {data.topAnomalies.slice(0, 3).map((item) => (
                  <div key={item.id} className="px-4 py-3 flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
                        <BrainCircuit size={13} className="text-blue-400 shrink-0" />
                        <span className="truncate">{item.user} — {item.eventName}</span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-1 line-clamp-2">
                        {item.reasons[0]}
                      </p>
                    </div>
                    <span
                      className={`font-mono text-sm font-semibold tabular-nums shrink-0 ${
                        item.anomalyScore >= 80
                          ? 'text-rose-400'
                          : item.anomalyScore >= 60
                          ? 'text-orange-400'
                          : 'text-amber-400'
                      }`}
                    >
                      {item.anomalyScore}
                    </span>
                  </div>
                ))}
              </div>
            </Panel>
          </div>

          {/* Pending Approvals & Live Sessions Table */}
          <Panel>
            <PanelHeader
              title="Active & Flagged Privileged Sessions"
              subtitle="Recorded via isolated jump gateways and stored in immutable WORM archive"
              action={
                <button
                  type="button"
                  onClick={() => onNavigate('sessions')}
                  className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] text-slate-100 border border-[#283d63] rounded-lg cursor-pointer"
                >
                  Open Playback Console
                </button>
              }
            />
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">User</th>
                    <th className="py-2.5 px-4 font-medium">Target Asset</th>
                    <th className="py-2.5 px-4 font-medium">Protocol</th>
                    <th className="py-2.5 px-4 font-medium">Gateway</th>
                    <th className="py-2.5 px-4 font-medium">Ticket</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#172338]">
                  {data.recentSessions.map((ses) => (
                    <tr key={ses.id} className="hover:bg-[#131d30] transition-colors">
                      <td className="py-3 px-4 font-medium text-slate-200">{ses.user}</td>
                      <td className="py-3 px-4 font-mono text-slate-300">{ses.target}</td>
                      <td className="py-3 px-4 font-mono text-slate-400">{ses.protocol}</td>
                      <td className="py-3 px-4 font-mono text-slate-400">{ses.gatewayNode}</td>
                      <td className="py-3 px-4 font-mono text-slate-300">{ses.ticketRef}</td>
                      <td className="py-3 px-4"><StatusText status={ses.status} /></td>
                      <td className="py-3 px-4"><StatusText status={ses.riskLevel} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {/* IS SECURITY PERSPECTIVE (Veza-inspired Donut Ring Grid) */}
      {perspective === 'is-security' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
            {donutCards.map((card) => (
              <Panel key={card.title} className="p-5 flex flex-col">
                <div className="text-xs font-semibold text-slate-200">{card.title}</div>
                <div className="flex items-center gap-4 mt-4">
                  <div className="w-24 h-24 relative shrink-0">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={[
                            { name: 'Value', value: Math.max(card.pct, 4) },
                            { name: 'Rem', value: Math.max(100 - Math.max(card.pct, 4), 0) },
                          ]}
                          dataKey="value"
                          innerRadius={30}
                          outerRadius={42}
                          startAngle={90}
                          endAngle={-270}
                          stroke="none"
                        >
                          <Cell fill={card.color} />
                          <Cell fill="#1a2740" />
                        </Pie>
                      </PieChart>
                    </ResponsiveContainer>
                    <div className="absolute inset-0 flex items-center justify-center font-mono text-lg font-semibold text-white tabular-nums">
                      {card.value}
                    </div>
                  </div>
                  <div className="space-y-1.5 text-[11px] text-slate-400 min-w-0">
                    {card.breakdown.map((b) => (
                      <div key={b} className="truncate">{b}</div>
                    ))}
                  </div>
                </div>
              </Panel>
            ))}
          </div>

          <Panel>
            <PanelHeader
              title="Open Privileged Access Violations & High-Risk Events"
              subtitle="Prioritized by asset criticality and separation-of-duties impact"
              action={
                <button
                  type="button"
                  onClick={() => onNavigate('jit')}
                  className="px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer"
                >
                  Review Pending Queue
                </button>
              }
            />
            <div className="divide-y divide-[#172338]">
              {data.topAnomalies.map((item) => (
                <div key={item.id} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold text-slate-100">
                      {item.eventName} · <span className="font-mono text-blue-300">{item.user}</span>
                    </div>
                    <div className="text-xs text-slate-400 mt-0.5">{item.reasons.join(' · ')}</div>
                  </div>
                  <div className="flex items-center gap-6 shrink-0">
                    <div className="text-right">
                      <div className="text-[11px] text-slate-400">Risk Score</div>
                      <div className="font-mono text-sm font-semibold tabular-nums text-rose-400">{item.anomalyScore}</div>
                    </div>
                    <StatusText status={item.severity} />
                    <StatusText status={item.disposition} />
                  </div>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      )}

      {/* INFRASTRUCTURE PERSPECTIVE */}
      {perspective === 'infrastructure' && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
            <KpiTile label="Gateway Nodes" value={data.gateways.length} meta="5 active · 1 DR failover" tone="good" icon={<Server size={15} />} />
            <KpiTile label="Active Brokered" value={data.gateways.reduce((s, g) => s + g.activeSessions, 0)} meta="SSH, RDP, DB, SWIFT" tone="accent" icon={<MonitorPlay size={15} />} />
            <KpiTile label="Unmanaged Accounts" value={kpis.unmanagedAccounts} meta="Discovered pending onboarding" tone="warn" icon={<Users size={15} />} />
            <KpiTile label="EOL / Unsupported OS" value={data.assets.filter((a) => a.eolStatus !== 'Supported').length} meta="Partner API Gateway flagged" tone="critical" icon={<ShieldAlert size={15} />} />
          </div>
          <Panel>
            <PanelHeader title="Jump Gateway Cluster Telemetry" subtitle="Real-time load, latency, and recording readiness" />
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Gateway Node</th>
                    <th className="py-2.5 px-4 font-medium">Region</th>
                    <th className="py-2.5 px-4 font-medium">Protocols</th>
                    <th className="py-2.5 px-4 font-medium text-right">Sessions</th>
                    <th className="py-2.5 px-4 font-medium text-right">CPU / Mem</th>
                    <th className="py-2.5 px-4 font-medium text-right">Cert Days</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#172338]">
                  {data.gateways.map((gw) => (
                    <tr key={gw.id} className="hover:bg-[#131d30]">
                      <td className="py-3 px-4 font-mono text-slate-200">{gw.name}</td>
                      <td className="py-3 px-4 text-slate-300">{gw.region}</td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-400">{gw.protocols.join(', ')}</td>
                      <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-200">{gw.activeSessions} / {gw.maxSessions}</td>
                      <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-300">{gw.cpuPct}% / {gw.memPct}%</td>
                      <td className={`py-3 px-4 font-mono tabular-nums text-right ${gw.certExpiresDays < 30 ? 'text-amber-400 font-semibold' : 'text-slate-300'}`}>{gw.certExpiresDays}d</td>
                      <td className="py-3 px-4"><StatusText status={gw.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {/* SOC PERSPECTIVE */}
      {perspective === 'soc' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <Panel>
            <PanelHeader
              title="Security Events & Alert Volume"
              subtitle="Correlated privileged actions across 7 days"
              action={
                <button
                  type="button"
                  onClick={() => onNavigate('siem')}
                  className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
                >
                  Open SIEM & Response
                </button>
              }
            />
            <div className="p-4 h-[260px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={TREND_7D}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1b2942" vertical={false} />
                  <XAxis dataKey="label" stroke="#64748b" fontSize={11} tickLine={false} axisLine={false} />
                  <YAxis stroke="#64748b" fontSize={11} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={TooltipStyle()} />
                  <Bar dataKey="alerts" name="Risk Alerts" fill="#ef4444" radius={[4, 4, 0, 0]} barSize={28} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Panel>
          <Panel>
            <PanelHeader title="Live Pending Break-Glass & High-Risk Queue" subtitle="Immediate SOC visibility" />
            <div className="divide-y divide-[#172338]">
              {data.pendingRequests.length === 0 ? (
                <div className="p-6 text-xs text-slate-400">No pending requests awaiting review.</div>
              ) : (
                data.pendingRequests.map((req) => (
                  <div key={req.id} className="px-5 py-3.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-100 truncate">
                        {req.assetName} · {req.accessLevel}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5 truncate">
                        {req.requester} · {req.ticketReference} · SLA {req.slaRemainingMins}m
                      </div>
                    </div>
                    <StatusText status={req.riskLevel} />
                  </div>
                ))
              )}
            </div>
          </Panel>
        </div>
      )}

      {/* AUDIT PERSPECTIVE */}
      {perspective === 'audit' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <Panel>
            <PanelHeader
              title="Regulatory Control Readiness"
              subtitle="Mapped framework coverage based on active PAM controls"
              action={
                <button
                  type="button"
                  onClick={() => onNavigate('compliance')}
                  className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer flex items-center gap-1"
                >
                  Verify Hash Chain <ArrowUpRight size={12} />
                </button>
              }
            />
            <div className="p-5 space-y-4">
              {FRAMEWORKS.map((fw) => (
                <div key={fw.name}>
                  <div className="flex items-center justify-between text-xs mb-1.5">
                    <span className="text-slate-200 font-medium">{fw.name}</span>
                    <span className="font-mono tabular-nums text-slate-300">
                      {fw.pct}% · <span className="text-amber-400">{fw.open} open</span>
                    </span>
                  </div>
                  <div className="h-2 bg-[#172338] rounded-full overflow-hidden">
                    <div className="h-full bg-blue-500 rounded-full" style={{ width: `${fw.pct}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </Panel>
          <Panel>
            <PanelHeader title="Evidence Assurance Summary" subtitle="Immutable logging & recording guarantees" />
            <div className="p-5 space-y-3 text-xs">
              {[
                { label: 'Tamper-evident SHA-256 ledger events', value: data.auditCount },
                { label: 'Mandatory recording coverage', value: '100%' },
                { label: 'Maker-checker enforcement', value: 'Fail-closed' },
                { label: 'Plaintext secret browser exposure', value: '0 (Disabled)' },
                { label: 'DR Vault standby sync status', value: 'In sync' },
              ].map((row) => (
                <div key={row.label} className="flex items-center justify-between py-2 border-b border-[#172338] last:border-0">
                  <span className="text-slate-300 flex items-center gap-2">
                    <ShieldCheck size={14} className="text-emerald-400 shrink-0" />
                    {row.label}
                  </span>
                  <span className="font-mono tabular-nums text-slate-100 font-medium">{row.value}</span>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}
