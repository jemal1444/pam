import { useState } from 'react';
import { CheckCircle2, Download, ShieldCheck, Zap } from 'lucide-react';
import { KpiTile, Panel, PanelHeader, StatusText } from '../components/ui';
import { apiFetch } from '../api';
import { R1_R7_ROADMAP } from '../types';
import type { AuditEvent, ContainmentAction, SiemConnector } from '../types';

export function ComplianceAuditView({
  events,
  onNotify,
}: {
  events: AuditEvent[];
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [verification, setVerification] = useState<{ valid: boolean; totalEvents: number; checkedAt: string } | null>(null);

  async function handleVerifyChain() {
    try {
      const res = await apiFetch<{ valid: boolean; totalEvents: number; checkedAt: string }>('/api/v1/audit/verify');
      setVerification(res);
      onNotify(
        res.valid
          ? `SHA-256 hash chain verified intact across ${res.totalEvents} audit events.`
          : 'Hash chain verification detected a mismatch!',
        res.valid ? 'success' : 'error',
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Verification failed', 'error');
    }
  }

  function handleExportCsv() {
    const header = 'ID,Timestamp,Actor,EventType,Resource,Framework,Summary,EventHash\n';
    const rows = events
      .map(
        (e) =>
          `${e.id},"${e.createdAt}","${e.actor}","${e.eventType}","${e.resourceType}:${e.resourceId}","${e.framework}","${e.summary.replace(/"/g, '""')}","${e.eventHash}"`,
      )
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `bank-pam-audit-ledger-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(url);
    onNotify('Exported tamper-evident audit ledger CSV report.', 'success');
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs text-slate-400">
          Frameworks supported: NBE &amp; INSA · SWIFT CSP · ISO 27001 · PCI DSS v4.0
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleVerifyChain}
            className="px-3.5 py-2 text-xs font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <ShieldCheck size={14} /> Verify Hash Chain
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Download size={14} /> Export CSV
          </button>
        </div>
      </div>

      {verification && (
        <div className="bg-emerald-950/40 border border-emerald-800/70 rounded-lg px-4 py-2.5 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 size={14} className="text-emerald-400 shrink-0" />
          Chain integrity: {verification.valid ? 'VERIFIED INTACT' : 'BROKEN'} · {verification.totalEvents} sequential SHA-256 links validated at {verification.checkedAt.slice(11, 19)} UTC.
        </div>
      )}

      <Panel>
        <PanelHeader title="Tamper-Evident Hash-Chained Audit Ledger" subtitle="Every identity, vault, JIT, session, and containment action is cryptographically linked." />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
              <tr>
                <th className="py-2.5 px-4 font-medium">#</th>
                <th className="py-2.5 px-4 font-medium">Event / Actor</th>
                <th className="py-2.5 px-4 font-medium">Summary</th>
                <th className="py-2.5 px-4 font-medium">Framework</th>
                <th className="py-2.5 px-4 font-medium">SHA-256 Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#172338]">
              {events.map((ev) => (
                <tr key={ev.eventId} className="hover:bg-[#131d30]">
                  <td className="py-3 px-4 font-mono tabular-nums text-slate-500">{ev.id}</td>
                  <td className="py-3 px-4">
                    <div className="font-mono text-slate-100 font-medium">{ev.eventType}</div>
                    <div className="text-[11px] text-slate-400">{ev.actor}</div>
                  </td>
                  <td className="py-3 px-4 text-slate-300 max-w-md">{ev.summary}</td>
                  <td className="py-3 px-4 text-slate-400 whitespace-nowrap">{ev.framework}</td>
                  <td className="py-3 px-4 font-mono text-[11px] text-emerald-400/90" title={ev.eventHash}>
                    {ev.eventHash.slice(0, 14)}...{ev.eventHash.slice(-6)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

export function SiemResponseView({
  connectors,
  containmentLog,
  onRefresh,
  onNotify,
}: {
  connectors: SiemConnector[];
  containmentLog: ContainmentAction[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [action, setAction] = useState('Trigger Credential Rotation');
  const [target, setTarget] = useState('fg_super_admin (fg-dc-prd-01)');

  async function runPlaybook(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiFetch('/api/v1/siem/contain', {
        method: 'POST',
        body: JSON.stringify({ action, target }),
      });
      await onRefresh();
      onNotify(`Containment workflow executed: ${action} on ${target}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Playbook execution failed', 'error');
    }
  }

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3.5">
        {connectors.map((c) => (
          <Panel key={c.id} className="p-4 space-y-2">
            <div className="flex items-start justify-between gap-2">
              <div className="text-xs font-semibold text-white">{c.name}</div>
              <StatusText status={c.status} />
            </div>
            <div className="text-[11px] text-slate-400">{c.description}</div>
            <div className="pt-2 border-t border-[#172338] flex justify-between text-[11px] font-mono text-slate-400">
              <span>{c.events24h.toLocaleString()} ev/24h</span>
              <span>{c.lastSync}</span>
            </div>
          </Panel>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <Panel className="lg:col-span-5 p-5">
          <h3 className="text-sm font-semibold text-white">Automated Containment Workflow</h3>
          <p className="text-xs text-slate-400 mt-1 mb-4">Consequential identity disable actions require human approval.</p>
          <form onSubmit={runPlaybook} className="space-y-3 text-xs">
            <label className="block">
              <span className="text-slate-400 block mb-1">Response Action</span>
              <select value={action} onChange={(e) => setAction(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                <option>Suspend Active PAM Grant</option>
                <option>Terminate Compromised Session</option>
                <option>Trigger Credential Rotation</option>
                <option>Disable Compromised Identity</option>
                <option>Open BESPM Security Incident</option>
              </select>
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Target Account / Session / Asset</span>
              <input required value={target} onChange={(e) => setTarget(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
            <button type="submit" className="w-full px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg inline-flex items-center justify-center gap-1.5 cursor-pointer">
              <Zap size={13} /> Execute Playbook
            </button>
          </form>
        </Panel>

        <Panel className="lg:col-span-7 overflow-hidden">
          <PanelHeader title="Recent Containment Execution Log" subtitle="Synced to Elastic SIEM & immutable audit trail" />
          <div className="divide-y divide-[#172338]">
            {containmentLog.map((item) => (
              <div key={item.id} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <div className="font-medium text-slate-100">{item.action}</div>
                  <div className="text-[11px] font-mono text-slate-400">{item.target} · {item.incidentRef} · {item.operator}</div>
                </div>
                <StatusText status={item.status} />
              </div>
            ))}
          </div>
        </Panel>
      </div>
    </div>
  );
}

export function OperationsHaView() {
  const haClusters = [
    { service: 'Bank PAM API Cluster', topology: 'Active-Active (3 Nodes)', rpo: '0s', rto: '< 30s', status: 'Healthy' },
    { service: 'PostgreSQL HA (Patroni)', topology: 'Primary + 2 Sync Replicas', rpo: '0s', rto: '< 60s', status: 'Healthy' },
    { service: 'HashiCorp Vault HA + DR', topology: 'Integrated Raft (3 + DR)', rpo: '< 5s', rto: '< 90s', status: 'Healthy' },
    { service: 'Keycloak SSO Cluster', topology: 'Active-Active (2 Nodes)', rpo: '0s', rto: '< 45s', status: 'Healthy' },
    { service: 'Jump Gateway Cluster', topology: '5 Active + 1 DR Failover', rpo: '0s', rto: '< 15s', status: 'Healthy' },
    { service: 'WORM Recording Storage', topology: 'Object Lock Replication', rpo: '< 10s', rto: '< 5m', status: 'Healthy' },
  ];

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <KpiTile label="Platform Availability" value="99.98%" meta="Last 90 days rolling" tone="good" />
        <KpiTile label="Recording Storage" value="62%" meta="18.6 TB / 30 TB WORM" />
        <KpiTile label="Certs Expiring < 30d" value="1" meta="gw-sec-01 (19 days left)" tone="warn" />
        <KpiTile label="Release Coverage" value="R1–R7" meta="15 enterprise modules" tone="accent" />
      </div>

      <Panel>
        <PanelHeader title="High Availability & Disaster Recovery Topology" subtitle="Stateless multi-node deployment without mandatory Docker dependency (systemd + Nginx)" />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
              <tr>
                <th className="py-2.5 px-4 font-medium">Component</th>
                <th className="py-2.5 px-4 font-medium">HA Topology</th>
                <th className="py-2.5 px-4 font-medium text-right">RPO</th>
                <th className="py-2.5 px-4 font-medium text-right">RTO</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#172338]">
              {haClusters.map((row) => (
                <tr key={row.service} className="hover:bg-[#131d30]">
                  <td className="py-3 px-4 font-medium text-slate-100">{row.service}</td>
                  <td className="py-3 px-4 text-slate-300">{row.topology}</td>
                  <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-300">{row.rpo}</td>
                  <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-300">{row.rto}</td>
                  <td className="py-3 px-4"><StatusText status={row.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="R1–R7 Enterprise Release Mapping" subtitle="Phased implementation deliverables across all 15 modules" />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
              <tr>
                <th className="py-2.5 px-4 font-medium">Release</th>
                <th className="py-2.5 px-4 font-medium">Modules</th>
                <th className="py-2.5 px-4 font-medium">Deliverable</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#172338]">
              {R1_R7_ROADMAP.map((r) => (
                <tr key={r.release} className="hover:bg-[#131d30]">
                  <td className="py-3 px-4 font-mono font-semibold text-blue-400">{r.release}</td>
                  <td className="py-3 px-4 text-slate-200">{r.modules}</td>
                  <td className="py-3 px-4 text-slate-400">{r.deliverable}</td>
                  <td className="py-3 px-4"><StatusText status={r.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
