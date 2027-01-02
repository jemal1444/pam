import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Cpu,
  Download,
  FileDown,
  FileSpreadsheet,
  Printer,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { KpiTile, Panel, PanelHeader, StatusText } from '../components/ui';
import { downloadAuditCsv, downloadAuditPdf, downloadComplianceExcel } from '../components/complianceExport';
import { apiDownloadBlob, apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import { R1_R7_ROADMAP } from '../types';
import type {
  Asset,
  AuditEvent,
  ContainmentAction,
  RequestRecord,
  SiemConnector,
  VaultItem,
} from '../types';

const FRAMEWORKS = ['All Frameworks', 'NBE', 'INSA', 'SWIFT CSP', 'ISO 27001', 'PCI DSS'] as const;

export function ComplianceAuditView({
  events,
  assets,
  requests,
  vaultItems,
  openPdfSignal,
  onClearPdfSignal,
  onInspectEvent,
  onNotify,
}: {
  events: AuditEvent[];
  assets: Asset[];
  requests: RequestRecord[];
  vaultItems: VaultItem[];
  openPdfSignal?: boolean;
  onClearPdfSignal?: () => void;
  onInspectEvent: (ev: AuditEvent) => void;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [framework, setFramework] = useState<string>('All Frameworks');
  const [verification, setVerification] = useState<{ valid: boolean; totalEvents: number; checkedAt: string } | null>(null);
  const [showPdfPreview, setShowPdfPreview] = useState(false);
  const [csvBusy, setCsvBusy] = useState(false);

  const pdfOpen = showPdfSignal(showPdfPreview, openPdfSignal);

  function closePdf() {
    setShowPdfPreview(false);
    onClearPdfSignal?.();
  }

  const filteredEvents = useMemo(() => {
    if (framework === 'All Frameworks') return events;
    return events.filter((e) => e.framework.toUpperCase().includes(framework.toUpperCase()));
  }, [events, framework]);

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

  async function handleExportCsv() {
    setCsvBusy(true);
    try {
      const param = framework === 'All Frameworks' ? '' : `?framework=${encodeURIComponent(framework)}`;
      const { blob, headers, filename } = await apiDownloadBlob(`/api/v1/audit/export.csv${param}`);
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = objectUrl;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(objectUrl);

      const chainValid = headers.get('X-Audit-Chain-Valid') === 'true';
      const eventCount = headers.get('X-Audit-Event-Count') ?? String(filteredEvents.length);
      onNotify(
        `Downloaded hash-chained CSV (${eventCount} events · Chain ${chainValid ? 'VERIFIED INTACT' : 'CHECK REQUIRED'} · ${framework}).`,
        chainValid ? 'success' : 'error',
      );
    } catch (err) {
      downloadAuditCsv(filteredEvents, framework);
      onNotify(
        `${err instanceof Error ? err.message : 'Server CSV export unavailable'} — downloaded local hash-chained CSV (${filteredEvents.length} events).`,
        'info',
      );
    } finally {
      setCsvBusy(false);
    }
  }

  function handleExportPdf() {
    downloadAuditPdf({
      frameworkLabel: framework,
      events: filteredEvents,
      chainValid: verification?.valid ?? null,
    });
    onNotify(`Downloaded hash-chained PDF audit report (${filteredEvents.length} events · ${framework}).`, 'success');
  }

  function handleExportExcel() {
    downloadComplianceExcel({
      frameworkLabel: framework,
      events: filteredEvents,
      assets,
      requests,
      vaultItems,
      chainValid: verification?.valid ?? null,
    });
    onNotify(`Exported multi-sheet Excel compliance workbook (.xls).`, 'success');
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <span className="text-slate-400">Framework scope:</span>
          <select
            value={framework}
            onChange={(e) => setFramework(e.target.value)}
            className="px-3 py-1.5 bg-[#0f1625] border border-[#1e2d48] rounded-lg text-slate-100 text-xs"
          >
            {FRAMEWORKS.map((f) => (
              <option key={f} value={f}>{f}</option>
            ))}
          </select>
          <span className="text-slate-500 font-mono tabular-nums">
            {filteredEvents.length} events
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleVerifyChain}
            className="px-3 py-2 text-xs font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <ShieldCheck size={14} /> Verify Chain
          </button>
          <button
            type="button"
            onClick={() => setShowPdfPreview(true)}
            className="px-3 py-2 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-100 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Printer size={14} /> Print Preview
          </button>
          <button
            type="button"
            onClick={handleExportExcel}
            className="px-3 py-2 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-emerald-300 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <FileSpreadsheet size={14} /> Excel (.xls)
          </button>
          <button
            type="button"
            onClick={handleExportPdf}
            className="px-3 py-2 text-xs font-medium bg-rose-600/25 hover:bg-rose-600/40 border border-rose-600/70 text-rose-200 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <FileDown size={14} /> Download PDF
          </button>
          <button
            type="button"
            disabled={csvBusy}
            onClick={() => void handleExportCsv()}
            className="px-3 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Download size={14} /> {csvBusy ? 'Exporting CSV...' : 'Download CSV'}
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
        <PanelHeader
          title="Tamper-Evident Hash-Chained Audit Ledger"
          subtitle="Every identity, vault, JIT, session, and containment action is cryptographically linked. Click any row for full proof details."
          action={
            <button
              type="button"
              disabled={csvBusy}
              onClick={() => void handleExportCsv()}
              className="px-3 py-1.5 text-xs font-medium bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-50 border border-cyan-500/50 text-cyan-200 rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Download size={13} /> {csvBusy ? 'Exporting...' : 'Export Hash-Chained CSV'}
            </button>
          }
        />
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
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 px-4 text-center text-slate-400 text-xs">
                    No audit ledger events match the selected framework scope ({framework}).
                  </td>
                </tr>
              ) : (
                filteredEvents.map((ev) => (
                  <tr
                    key={ev.eventId}
                    onClick={() => onInspectEvent(ev)}
                    className="hover:bg-[#131d30] cursor-pointer"
                  >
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
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Printable PDF Compliance Report Overlay */}
      {pdfOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-[2px] flex items-center justify-center p-4">
          <div className="print-report-sheet w-full max-w-4xl max-h-[90vh] bg-white text-slate-900 rounded-xl shadow-2xl overflow-y-auto flex flex-col">
            <div className="no-print px-6 py-3.5 bg-slate-100 border-b border-slate-200 flex items-center justify-between gap-3 sticky top-0">
              <div className="text-xs font-medium text-slate-700">
                Print Preview · {framework} ({filteredEvents.length} audit events)
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleExportPdf}
                  className="px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <FileDown size={13} /> Download PDF
                </button>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="px-3.5 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Printer size={13} /> Print
                </button>
                <button
                  type="button"
                  onClick={closePdf}
                  className="px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-lg cursor-pointer"
                >
                  Close
                </button>
              </div>
            </div>

            <div className="p-8 space-y-6 text-xs">
              <div className="flex items-start justify-between border-b border-slate-300 pb-4">
                <div>
                  <div className="text-lg font-bold text-slate-900">Bank PAM — Regulatory Compliance Report</div>
                  <div className="text-slate-600 mt-0.5">Framework Scope: {framework}</div>
                </div>
                <div className="text-right font-mono text-[11px] text-slate-600">
                  <div>Generated: {new Date().toISOString().slice(0, 19).replace('T', ' ')} UTC</div>
                  <div>Chain Status: {verification ? (verification.valid ? 'VERIFIED INTACT' : 'BROKEN') : 'PENDING VERIFY'}</div>
                </div>
              </div>

              <div className="grid grid-cols-4 gap-3">
                <div className="border border-slate-200 rounded p-3">
                  <div className="text-slate-500 text-[11px]">Registered Assets</div>
                  <div className="text-lg font-semibold tabular-nums">{assets.length}</div>
                </div>
                <div className="border border-slate-200 rounded p-3">
                  <div className="text-slate-500 text-[11px]">Critical Tier</div>
                  <div className="text-lg font-semibold tabular-nums">{assets.filter((a) => a.criticality === 'CRITICAL').length}</div>
                </div>
                <div className="border border-slate-200 rounded p-3">
                  <div className="text-slate-500 text-[11px]">Vault Compliant</div>
                  <div className="text-lg font-semibold tabular-nums">
                    {vaultItems.filter((v) => v.rotationStatus === 'Compliant').length}/{vaultItems.length}
                  </div>
                </div>
                <div className="border border-slate-200 rounded p-3">
                  <div className="text-slate-500 text-[11px]">Audit Events</div>
                  <div className="text-lg font-semibold tabular-nums">{filteredEvents.length}</div>
                </div>
              </div>

              <div>
                <h4 className="font-semibold text-sm mb-2 text-slate-900">Hash-Chained Audit Ledger</h4>
                <table className="w-full text-left border-collapse text-[10px]">
                  <thead>
                    <tr className="border-b border-slate-300 text-slate-600">
                      <th className="py-1.5 pr-2">#</th>
                      <th className="py-1.5 pr-2">Timestamp</th>
                      <th className="py-1.5 pr-2">Actor</th>
                      <th className="py-1.5 pr-2">Event</th>
                      <th className="py-1.5 pr-2">Framework</th>
                      <th className="py-1.5 pr-2">Summary</th>
                      <th className="py-1.5">Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {filteredEvents.map((e) => (
                      <tr key={e.eventId}>
                        <td className="py-1.5 pr-2 font-mono">{e.id}</td>
                        <td className="py-1.5 pr-2 font-mono whitespace-nowrap">{e.createdAt.slice(0, 19).replace('T', ' ')}</td>
                        <td className="py-1.5 pr-2 font-mono">{e.actor}</td>
                        <td className="py-1.5 pr-2 font-mono">{e.eventType}</td>
                        <td className="py-1.5 pr-2 whitespace-nowrap">{e.framework}</td>
                        <td className="py-1.5 pr-2">{e.summary}</td>
                        <td className="py-1.5 font-mono">{e.eventHash.slice(0, 10)}…</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function showPdfSignal(local: boolean, external?: boolean): boolean {
  return Boolean(local || external);
}

export function SiemResponseView({
  connectors,
  containmentLog,
  currentOperator,
  onRefresh,
  onNotify,
  requireMfa,
}: {
  connectors: SiemConnector[];
  containmentLog: ContainmentAction[];
  currentOperator: string;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
  requireMfa?: (actionLabel: string, callback: () => Promise<void>) => void;
}) {
  const [action, setAction] = useState('Trigger Credential Rotation');
  const [target, setTarget] = useState('fg_super_admin (fg-dc-prd-01)');
  const canContain = canPerform(currentOperator, 'siem:contain');

  function runPlaybook(e: React.FormEvent) {
    e.preventDefault();
    const execute = async () => {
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
    };
    if (requireMfa) {
      requireMfa(`Execute containment playbook: ${action} on ${target}`, execute);
    } else {
      void execute();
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
            <button
              type="submit"
              disabled={!canContain}
              title={canContain ? 'Execute containment playbook' : permissionDeniedReason(currentOperator, 'siem:contain')}
              className="w-full px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center justify-center gap-1.5 cursor-pointer"
            >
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

type MicroserviceHealth = {
  id: string;
  name: string;
  category: string;
  latencyMs: number;
  status: 'Healthy' | 'Degraded' | 'Down';
  detail: string;
  history: Array<{ timestamp: string; latencyMs: number; status: 'Healthy' | 'Degraded' | 'Down' }>;
};

type HealthTelemetryResponse = {
  checkedAt: string;
  uptimeSec: number;
  memory: { heapUsedMb: number; heapTotalMb: number; rssMb: number };
  summary: { healthyCount: number; totalServices: number; avgLatencyMs: number; expiringCerts: number };
  services: MicroserviceHealth[];
};

function formatUptime(sec: number): string {
  const hrs = Math.floor(sec / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  const rem = sec % 60;
  if (hrs > 0) return `${hrs}h ${mins}m ${rem}s`;
  if (mins > 0) return `${mins}m ${rem}s`;
  return `${rem}s`;
}

export function OperationsHaView({
  currentOperator,
  backupUpdatedAt,
  onResetWorkspace,
}: {
  currentOperator: string;
  backupUpdatedAt: string | null;
  onResetWorkspace: () => Promise<void>;
}) {
  const canReset = canPerform(currentOperator, 'assets:manage');
  const [telemetry, setTelemetry] = useState<HealthTelemetryResponse | null>(null);
  const [rttMs, setRttMs] = useState<number | null>(null);
  const [polling, setPolling] = useState(false);
  const [autoPoll, setAutoPoll] = useState(true);

  const fetchTelemetry = useCallback(async (silent = false) => {
    if (!silent) setPolling(true);
    const t0 = performance.now();
    try {
      const res = await apiFetch<HealthTelemetryResponse>('/api/v1/operations/health-telemetry');
      setRttMs(Math.round(performance.now() - t0));
      setTelemetry(res);
    } catch {
      // keep last known telemetry on transient network glitches
    } finally {
      if (!silent) setPolling(false);
    }
  }, []);

  useEffect(() => {
    void fetchTelemetry();
  }, [fetchTelemetry]);

  useEffect(() => {
    if (!autoPoll) return;
    const id = window.setInterval(() => {
      void fetchTelemetry(true);
    }, 10_000);
    return () => window.clearInterval(id);
  }, [autoPoll, fetchTelemetry]);

  const haClusters = [
    { service: 'Bank PAM API Cluster', topology: 'Active-Active (3 Nodes)', rpo: '0s', rto: '< 30s', status: 'Healthy' },
    { service: 'PostgreSQL HA (Patroni)', topology: 'Primary + 2 Sync Replicas', rpo: '0s', rto: '< 60s', status: 'Healthy' },
    { service: 'HashiCorp Vault HA + DR', topology: 'Integrated Raft (3 + DR)', rpo: '< 5s', rto: '< 90s', status: 'Healthy' },
    { service: 'Keycloak SSO Cluster', topology: 'Active-Active (2 Nodes)', rpo: '0s', rto: '< 45s', status: 'Healthy' },
    { service: 'Jump Gateway Cluster', topology: '5 Active + 1 DR Failover', rpo: '0s', rto: '< 15s', status: 'Healthy' },
    { service: 'WORM Recording Storage', topology: 'Object Lock Replication', rpo: '< 10s', rto: '< 5m', status: 'Healthy' },
  ];

  const healthyCount = telemetry?.summary.healthyCount ?? 0;
  const totalServices = telemetry?.summary.totalServices ?? 8;

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <KpiTile
          label="Microservices Healthy"
          value={telemetry ? `${healthyCount} / ${totalServices}` : '—'}
          meta={rttMs !== null ? `API RTT: ${rttMs}ms` : 'Checking telemetry...'}
          tone={telemetry && healthyCount === totalServices ? 'good' : 'warn'}
        />
        <KpiTile
          label="Avg Service Latency"
          value={telemetry ? `${telemetry.summary.avgLatencyMs}ms` : '—'}
          meta={telemetry ? `Uptime ${formatUptime(telemetry.uptimeSec)}` : 'Rolling check'}
          tone="accent"
        />
        <KpiTile
          label="Certs Expiring < 30d"
          value={telemetry ? String(telemetry.summary.expiringCerts) : '—'}
          meta="Across active jump gateways"
          tone={telemetry && telemetry.summary.expiringCerts > 0 ? 'warn' : 'good'}
        />
        <KpiTile
          label="Process Heap"
          value={telemetry ? `${telemetry.memory.heapUsedMb} MB` : '—'}
          meta={telemetry ? `RSS ${telemetry.memory.rssMb} MB · R1–R7` : 'Release coverage R1–R7'}
        />
      </div>

      {/* Real-Time API Latency & Microservice Health Monitor */}
      <Panel className="overflow-hidden">
        <PanelHeader
          title="Real-Time API Latency & Microservice Health Monitor"
          subtitle={
            telemetry
              ? `Live backend subsystem probes · Last checked ${telemetry.checkedAt.slice(11, 19)} UTC · Client RTT ${rttMs ?? 0}ms`
              : 'Connecting to live backend microservice telemetry...'
          }
          action={
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setAutoPoll((v) => !v)}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg border inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                  autoPoll
                    ? 'bg-emerald-950/60 border-emerald-600/80 text-emerald-300'
                    : 'bg-[#0b111e] border-[#243657] text-slate-300 hover:text-white'
                }`}
              >
                <Activity size={13} className={autoPoll ? 'animate-pulse' : ''} />
                Auto-Poll 10s: {autoPoll ? 'ON' : 'OFF'}
              </button>
              <button
                type="button"
                disabled={polling}
                onClick={() => void fetchTelemetry()}
                className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] disabled:opacity-40 border border-[#283d63] text-slate-100 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
              >
                <RefreshCw size={13} className={polling ? 'animate-spin' : ''} />
                {polling ? 'Probing...' : 'Refresh Now'}
              </button>
            </div>
          }
        />
        <div className="p-5">
          {!telemetry ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
              {[1, 2, 3, 4].map((i) => (
                <div key={i} className="h-28 rounded-lg bg-[#0b111e] border border-[#1a2842] animate-pulse" />
              ))}
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5">
              {telemetry.services.map((svc) => {
                const maxBar = Math.max(20, ...svc.history.map((h) => h.latencyMs));
                const toneColor =
                  svc.status === 'Healthy'
                    ? svc.latencyMs >= 18
                      ? 'text-amber-400'
                      : 'text-emerald-400'
                    : svc.status === 'Degraded'
                    ? 'text-amber-400'
                    : 'text-rose-400';
                const barBg =
                  svc.status === 'Healthy'
                    ? svc.latencyMs >= 18
                      ? 'bg-amber-400'
                      : 'bg-emerald-400'
                    : svc.status === 'Degraded'
                    ? 'bg-amber-400'
                    : 'bg-rose-500';
                return (
                  <div
                    key={svc.id}
                    className="bg-[#0b111e] border border-[#1d2d4a] rounded-xl p-4 flex flex-col gap-2.5 transition-colors duration-300 hover:border-[#2c446e]"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-white truncate flex items-center gap-1.5">
                          <Cpu size={13} className="text-cyan-400 shrink-0" />
                          <span className="truncate">{svc.name}</span>
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5">{svc.category}</div>
                      </div>
                      <StatusText status={svc.status} />
                    </div>

                    <div className="flex items-baseline justify-between">
                      <span className={`text-xl font-mono font-bold tabular-nums transition-colors duration-300 ${toneColor}`}>
                        {svc.latencyMs}<span className="text-xs font-normal text-slate-500 ml-0.5">ms</span>
                      </span>
                      <span className="text-[11px] text-slate-400 truncate max-w-[65%]" title={svc.detail}>
                        {svc.detail}
                      </span>
                    </div>

                    <div className="flex items-end gap-1 h-7 pt-1" title="Recent microservice latency samples">
                      {svc.history.map((sample, idx) => {
                        const pct = Math.min(100, Math.max(18, Math.round((sample.latencyMs / maxBar) * 100)));
                        return (
                          <div
                            key={`${sample.timestamp}-${idx}`}
                            className={`flex-1 rounded-t transition-all duration-500 ${barBg}`}
                            style={{ height: `${pct}%` }}
                            title={`${sample.latencyMs}ms · ${sample.status} · ${sample.timestamp.slice(11, 19)} UTC`}
                          />
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </Panel>

      <Panel className="p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="text-sm font-semibold text-white">Local Browser Backup (In-Memory Persistence)</div>
          <div className="text-xs text-slate-400 mt-1">
            All workspace edits are automatically mirrored to <code className="font-mono text-slate-300">localStorage</code> and restored if the server restarts.
            {backupUpdatedAt && (
              <span className="ml-2 font-mono text-emerald-400">
                Last saved {backupUpdatedAt.slice(11, 19)} UTC
              </span>
            )}
          </div>
        </div>
        <button
          type="button"
          disabled={!canReset}
          title={canReset ? 'Reset all data to initial seed records' : permissionDeniedReason(currentOperator, 'assets:manage')}
          onClick={onResetWorkspace}
          className="px-3.5 py-2 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] disabled:opacity-40 disabled:cursor-not-allowed text-slate-100 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
        >
          <RotateCcw size={13} /> Reset Demo Data
        </button>
      </Panel>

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
