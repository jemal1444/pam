import { useState } from 'react';
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip } from 'recharts';
import { BrainCircuit, CheckCircle2, Play, ShieldAlert } from 'lucide-react';
import { Panel, PanelHeader, StatusText, TabStrip } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import type { RiskBehaviorRecord, ScoreResult } from '../types';

type AiTab = 'ueba' | 'insider' | 'scorer';

const INSIDER_RINGS = [
  { title: 'Data Exfiltration', data: [{ name: 'DB Export', value: 45, color: '#ef4444' }, { name: 'SCP/File', value: 30, color: '#f59e0b' }, { name: 'Clipboard', value: 25, color: '#3b82f6' }] },
  { title: 'Account Compromise', data: [{ name: 'Dormant', value: 40, color: '#f97316' }, { name: 'MFA Risk', value: 35, color: '#ef4444' }, { name: 'Brute Force', value: 25, color: '#f59e0b' }] },
  { title: 'Policy Violations', data: [{ name: 'Off-Hours', value: 50, color: '#f59e0b' }, { name: 'No Ticket', value: 30, color: '#ef4444' }, { name: 'Rare Cmd', value: 20, color: '#3b82f6' }] },
];

export function AiIntelligenceModule({
  behaviors,
  currentOperator,
  onRefresh,
  onNotify,
}: {
  behaviors: RiskBehaviorRecord[];
  currentOperator: string;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const canTriage = canPerform(currentOperator, 'ueba:triage');
  const [tab, setTab] = useState<AiTab>('ueba');
  const [selectedId, setSelectedId] = useState(behaviors[0]?.id ?? '');
  const selected = behaviors.find((b) => b.id === selectedId) ?? behaviors[0] ?? null;

  // Live Risk Scorer inputs wired to POST /api/v1/intelligence/score
  const [failedLogins, setFailedLogins] = useState(6);
  const [distinctAssets, setDistinctAssets] = useState(4);
  const [privilegedCmds, setPrivilegedCmds] = useState(45);
  const [offHours, setOffHours] = useState(true);
  const [newIp, setNewIp] = useState(true);
  const [approvedTicket, setApprovedTicket] = useState(false);
  const [assetCriticality, setAssetCriticality] = useState('CRITICAL');
  const [scoreResult, setScoreResult] = useState<ScoreResult | null>(null);
  const [scoring, setScoring] = useState(false);

  async function handleRunScore(e: React.FormEvent) {
    e.preventDefault();
    setScoring(true);
    try {
      const result = await apiFetch<ScoreResult>('/api/v1/intelligence/score', {
        method: 'POST',
        body: JSON.stringify({
          failed_logins_1h: Number(failedLogins),
          distinct_assets_24h: Number(distinctAssets),
          off_hours: offHours,
          privileged_command_count: Number(privilegedCmds),
          new_source_ip: newIp,
          approved_ticket: approvedTicket,
          asset_criticality: assetCriticality,
        }),
      });
      setScoreResult(result);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Risk scoring failed', 'error');
    } finally {
      setScoring(false);
    }
  }

  async function handleDisposition(record: RiskBehaviorRecord, disposition: RiskBehaviorRecord['disposition']) {
    try {
      await apiFetch(`/api/v1/intelligence/behaviors/${record.id}/disposition`, {
        method: 'POST',
        body: JSON.stringify({ disposition }),
      });
      await onRefresh();
      onNotify(`Marked ${record.user} anomaly as ${disposition}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Disposition update failed', 'error');
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabStrip
          active={tab}
          onChange={setTab}
          tabs={[
            { id: 'ueba', label: 'UEBA Matrix', count: behaviors.length },
            { id: 'insider', label: 'Insider Risk Board' },
            { id: 'scorer', label: 'Live Risk Scorer' },
          ]}
        />
        <span className="text-xs text-slate-400 inline-flex items-center gap-1.5">
          <BrainCircuit size={14} className="text-blue-400" />
          Advisory engine · AI never grants autonomous privileged access
        </span>
      </div>

      {/* SENTINEL UEBA MATRIX */}
      {tab === 'ueba' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            {/* Behavior Flags Matrix */}
            <Panel className="xl:col-span-8 overflow-hidden">
              <PanelHeader title="Behavior Analytics & Binary Indicators (0/1)" subtitle="Click any event row to inspect enriched user, device, and activity telemetry" />
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
                    <tr>
                      <th className="py-2.5 px-3 font-medium">User / Event</th>
                      <th className="py-2.5 px-2 text-center font-medium" title="Impossible Travel">Travel</th>
                      <th className="py-2.5 px-2 text-center font-medium" title="Unusual ISP">ISP</th>
                      <th className="py-2.5 px-2 text-center font-medium" title="Unusual Time">Time</th>
                      <th className="py-2.5 px-2 text-center font-medium" title="Rare Action">Rare</th>
                      <th className="py-2.5 px-2 text-center font-medium" title="Privilege Escalation">Esc</th>
                      <th className="py-2.5 px-2 text-center font-medium" title="New Device">Dev</th>
                      <th className="py-2.5 px-2 text-center font-medium" title="Burst Activity">Burst</th>
                      <th className="py-2.5 px-3 text-right font-medium">Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#172338]">
                    {behaviors.map((b) => {
                      const flagCells = [
                        b.flags.impossibleTravel,
                        b.flags.unusualIsp,
                        b.flags.unusualTime,
                        b.flags.rareAction,
                        b.flags.privEscalation,
                        b.flags.newDevice,
                        b.flags.burstActivity,
                      ];
                      return (
                        <tr
                          key={b.id}
                          onClick={() => setSelectedId(b.id)}
                          className={`cursor-pointer transition-colors ${selected?.id === b.id ? 'bg-[#192842]' : 'hover:bg-[#131d30]'}`}
                        >
                          <td className="py-3 px-3">
                            <div className="font-mono text-slate-100 font-medium">{b.user}</div>
                            <div className="text-[11px] text-slate-400">{b.eventName} · {b.resource}</div>
                          </td>
                          {flagCells.map((v, i) => (
                            <td key={i} className="py-3 px-2 text-center font-mono tabular-nums">
                              <span
                                className={`inline-flex items-center justify-center w-6 h-6 rounded text-[11px] font-semibold ${
                                  v === 1 ? 'bg-rose-950/90 text-rose-300 border border-rose-800/80' : 'text-slate-600'
                                }`}
                              >
                                {v}
                              </span>
                            </td>
                          ))}
                          <td className={`py-3 px-3 text-right font-mono tabular-nums font-semibold ${b.anomalyScore >= 80 ? 'text-rose-400' : b.anomalyScore >= 60 ? 'text-orange-400' : 'text-amber-400'}`}>
                            {b.anomalyScore}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Panel>

            {/* Right Anomaly Alert Detail Card */}
            <Panel className="xl:col-span-4 p-5 flex flex-col justify-between gap-4">
              {selected ? (
                <>
                  <div className="space-y-3">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="text-xs text-slate-400">Anomaly Alert</div>
                        <div className="text-lg font-semibold text-white mt-0.5">{selected.user}</div>
                      </div>
                      <StatusText status={selected.severity} />
                    </div>
                    <div className="flex items-baseline gap-2 py-2 border-y border-[#172338]">
                      <span className={`font-mono text-4xl font-semibold tabular-nums ${selected.anomalyScore >= 80 ? 'text-rose-400' : 'text-orange-400'}`}>
                        {selected.anomalyScore}
                      </span>
                      <span className="text-xs text-slate-400">/ 100 risk score</span>
                    </div>
                    <ul className="space-y-1.5 text-xs text-slate-300">
                      {selected.reasons.map((r) => (
                        <li key={r} className="flex items-start gap-2">
                          <ShieldAlert size={13} className="text-amber-400 shrink-0 mt-0.5" />
                          <span>{r}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                  <div className="space-y-2 pt-3 border-t border-[#172338]">
                    <div className="text-[11px] text-slate-400">Current disposition: <span className="text-slate-200 font-medium">{selected.disposition}</span></div>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        disabled={!canTriage}
                        title={canTriage ? 'Mark as investigating' : permissionDeniedReason(currentOperator, 'ueba:triage')}
                        onClick={() => handleDisposition(selected, 'INVESTIGATING')}
                        className="flex-1 px-3 py-1.5 text-xs bg-amber-600/20 hover:bg-amber-600/35 border border-amber-700 text-amber-300 rounded-md cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                      >
                        Investigate
                      </button>
                      <button
                        type="button"
                        disabled={!canTriage}
                        title={canTriage ? 'Mark anomaly mitigated' : permissionDeniedReason(currentOperator, 'ueba:triage')}
                        onClick={() => handleDisposition(selected, 'MITIGATED')}
                        className="flex-1 px-3 py-1.5 text-xs bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-md cursor-pointer inline-flex items-center justify-center gap-1 disabled:opacity-40 disabled:cursor-not-allowed"
                      >
                        <CheckCircle2 size={13} /> Mitigate
                      </button>
                    </div>
                  </div>
                </>
              ) : (
                <div className="text-xs text-slate-400">No anomalies available.</div>
              )}
            </Panel>
          </div>

          {/* JSON Enrichment Panels (Sentinel-inspired) */}
          {selected && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {[
                {
                  title: 'User Insights',
                  json: {
                    user: selected.user,
                    department: selected.department,
                    role: selected.role,
                    category: selected.category,
                    disposition: selected.disposition,
                  },
                },
                {
                  title: 'Device & Network Insights',
                  json: {
                    sourceIp: selected.sourceIp,
                    isp: selected.isp,
                    device: selected.device,
                    newDevice: Boolean(selected.flags.newDevice),
                    unusualIsp: Boolean(selected.flags.unusualIsp),
                  },
                },
                {
                  title: 'Activity Insights',
                  json: {
                    event: selected.eventName,
                    resource: selected.resource,
                    timeUtc: selected.timeUtc,
                    anomalyScore: selected.anomalyScore,
                    autonomousAccessGrant: false,
                  },
                },
              ].map((box) => (
                <Panel key={box.title} className="p-4">
                  <div className="text-xs font-semibold text-slate-200 mb-2">{box.title}</div>
                  <pre className="font-mono text-[11px] text-slate-300 bg-[#080d18] border border-[#172338] rounded-lg p-3 overflow-x-auto leading-relaxed">
                    {JSON.stringify(box.json, null, 2)}
                  </pre>
                </Panel>
              ))}
            </div>
          )}
        </div>
      )}

      {/* GURUCUL INSIDER RISK BOARD */}
      {tab === 'insider' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
            {[
              { title: 'Privileged Access Abuse', users: behaviors.slice(0, 3) },
              { title: 'Dormant & Compromised', users: [behaviors[1], behaviors[2]].filter(Boolean) },
              { title: 'Off-Hours Operations', users: behaviors.filter((b) => b.flags.unusualTime === 1) },
              { title: 'Vendor / External Risk', users: behaviors.filter((b) => b.role.includes('Vendor') || b.category === 'CBS') },
            ].map((col) => (
              <Panel key={col.title} className="p-4 space-y-3">
                <div className="text-xs font-semibold text-slate-100 border-b border-[#172338] pb-2">{col.title}</div>
                <div className="space-y-2.5">
                  {col.users.map((u) => (
                    <div key={u.id} className="flex items-center justify-between gap-2 bg-[#0b111e] border border-[#172338] rounded-lg px-3 py-2.5">
                      <div className="min-w-0">
                        <div className="text-xs font-mono text-slate-100 truncate">{u.user}</div>
                        <div className="text-[11px] text-slate-400 truncate">{u.department}</div>
                      </div>
                      <div className="text-right shrink-0">
                        <div className={`font-mono text-lg font-semibold tabular-nums leading-none ${u.anomalyScore >= 80 ? 'text-rose-400' : u.anomalyScore >= 60 ? 'text-orange-400' : 'text-emerald-400'}`}>
                          {u.anomalyScore}
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5">risk</div>
                      </div>
                    </div>
                  ))}
                </div>
              </Panel>
            ))}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {INSIDER_RINGS.map((ring) => (
              <Panel key={ring.title} className="p-4">
                <div className="text-xs font-semibold text-slate-200 mb-3">{ring.title}</div>
                <div className="h-[170px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={ring.data} dataKey="value" nameKey="name" innerRadius={48} outerRadius={68} paddingAngle={2} stroke="none">
                        {ring.data.map((d) => (
                          <Cell key={d.name} fill={d.color} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={{ backgroundColor: '#0c1220', border: '1px solid #243657', borderRadius: '8px', fontSize: '12px' }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="flex flex-wrap justify-center gap-3 text-[11px] text-slate-400 mt-1">
                  {ring.data.map((d) => (
                    <span key={d.name} className="flex items-center gap-1.5">
                      <span className="w-2 h-2 rounded-xs" style={{ backgroundColor: d.color }} />
                      {d.name}
                    </span>
                  ))}
                </div>
              </Panel>
            ))}
          </div>
        </div>
      )}

      {/* LIVE RISK SCORER (wired to POST /api/v1/intelligence/score) */}
      {tab === 'scorer' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <Panel className="lg:col-span-7 p-5">
            <h3 className="text-sm font-semibold text-white">Interactive Risk-Based Access Evaluator</h3>
            <p className="text-xs text-slate-400 mt-1 mb-4">
              Executes the explainable baseline heuristic via <code className="font-mono text-slate-300">POST /api/v1/intelligence/score</code>.
            </p>
            <form onSubmit={handleRunScore} className="space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="block">
                  <span className="text-slate-400 block mb-1">Failed Logins (1h)</span>
                  <input type="number" min={0} max={10000} value={failedLogins} onChange={(e) => setFailedLogins(Number(e.target.value))} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
                </label>
                <label className="block">
                  <span className="text-slate-400 block mb-1">Distinct Assets (24h)</span>
                  <input type="number" min={0} max={10000} value={distinctAssets} onChange={(e) => setDistinctAssets(Number(e.target.value))} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
                </label>
                <label className="block">
                  <span className="text-slate-400 block mb-1">Privileged Cmd Count</span>
                  <input type="number" min={0} max={100000} value={privilegedCmds} onChange={(e) => setPrivilegedCmds(Number(e.target.value))} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
                </label>
              </div>
              <label className="block">
                <span className="text-slate-400 block mb-1">Asset Criticality</span>
                <select value={assetCriticality} onChange={(e) => setAssetCriticality(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                  <option value="CRITICAL">CRITICAL (SWIFT / CBS / Core DB / Firewall)</option>
                  <option value="HIGH">HIGH (Digital Banking / Middleware)</option>
                  <option value="MEDIUM">MEDIUM (UAT / Internal Reporting)</option>
                  <option value="LOW">LOW (Sandbox)</option>
                </select>
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-slate-300">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={offHours} onChange={(e) => setOffHours(e.target.checked)} className="accent-blue-500" />
                  Off-hours access
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={newIp} onChange={(e) => setNewIp(e.target.checked)} className="accent-blue-500" />
                  New source IP
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={approvedTicket} onChange={(e) => setApprovedTicket(e.target.checked)} className="accent-blue-500" />
                  Approved ticket present
                </label>
              </div>
              <button
                type="submit"
                disabled={scoring}
                className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                <Play size={13} /> Evaluate Risk Score
              </button>
            </form>
          </Panel>

          <Panel className="lg:col-span-5 p-5 flex flex-col justify-between">
            {scoreResult ? (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-slate-400">Evaluation Result</span>
                  <StatusText status={scoreResult.severity} />
                </div>
                <div className="flex items-baseline gap-2">
                  <span className={`font-mono text-5xl font-semibold tabular-nums ${scoreResult.risk_score >= 80 ? 'text-rose-400' : scoreResult.risk_score >= 60 ? 'text-orange-400' : scoreResult.risk_score >= 30 ? 'text-amber-400' : 'text-emerald-400'}`}>
                    {scoreResult.risk_score}
                  </span>
                  <span className="text-sm text-slate-400">/ 100</span>
                </div>
                <div className="text-xs text-slate-300">
                  Policy Decision: <span className="font-mono font-semibold text-white">{scoreResult.decision}</span>
                </div>
                <div className="space-y-1.5 pt-2 border-t border-[#172338]">
                  <div className="text-[11px] font-medium text-slate-400">Contributing Factors</div>
                  {scoreResult.reasons.length === 0 ? (
                    <div className="text-xs text-emerald-400">No elevated anomaly factors triggered.</div>
                  ) : (
                    scoreResult.reasons.map((r) => (
                      <div key={r} className="text-xs text-slate-200 flex items-start gap-2">
                        <ShieldAlert size={13} className="text-amber-400 shrink-0 mt-0.5" />
                        {r}
                      </div>
                    ))
                  )}
                </div>
                <div className="text-[11px] text-slate-500 pt-2 border-t border-[#172338]">
                  autonomous_access_grant: <span className="font-mono text-slate-300">false</span> (Human review mandatory)
                </div>
              </div>
            ) : (
              <div className="text-xs text-slate-400 my-auto text-center py-8">
                Adjust access attributes and click <span className="text-slate-200 font-medium">Evaluate Risk Score</span> to execute live heuristic scoring.
              </div>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
