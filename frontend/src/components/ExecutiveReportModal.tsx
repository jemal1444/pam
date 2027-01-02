import { useEffect, useState } from 'react';
import {
  FileSpreadsheet,
  FileText,
  Printer,
  ShieldCheck,
  X,
} from 'lucide-react';
import { apiDownloadBlob, apiFetch } from '../api';

export interface ExecutiveReportData {
  generatedAt: string;
  generatedBy: string;
  days: number;
  rangeStart: string;
  rangeEnd: string;
  auditChainValid: boolean;
  auditLatestHash: string;
  auditTotalEvents: number;
  kpis: {
    postureScore: number;
    aiRiskScore: number;
    riskTier: 'Optimal' | 'Elevated' | 'Critical';
    activeSessions: number;
    totalSessions: number;
    recordedCoveragePct: number;
    pendingApprovals: number;
    criticalAlerts: number;
    highAlerts: number;
    totalAssets: number;
    criticalAssets: number;
    totalUsers: number;
    vaultCount: number;
    rotationCompliance: number;
    blockedViolations24h: number;
  };
  trendSummary: {
    peakRisk: number;
    avgRisk: number;
    totalAnomalies: number;
    totalFlaggedSessions: number;
    totalBlocked: number;
  };
  riskByTier: Array<{
    tier: string;
    assetCount: number;
    criticalCount: number;
    peakRiskScore: number;
  }>;
  sessions: Array<{
    id: string;
    user: string;
    target: string;
    protocol: string;
    status: string;
    riskLevel: string;
    ticketRef: string;
    commandCount: number;
    flaggedCommands: number;
  }>;
  alerts: Array<{
    id: string;
    severity: string;
    title: string;
    source: string;
    detail: string;
    score: number;
  }>;
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ExecutiveReportModal({
  open,
  initialDays,
  onClose,
  onNotify,
}: {
  open: boolean;
  initialDays: 7 | 14 | 30;
  onClose: () => void;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [days, setDays] = useState<7 | 14 | 30>(initialDays);
  const [report, setReport] = useState<ExecutiveReportData | null>(null);
  const [loading, setLoading] = useState(false);
  const [downloading, setDownloading] = useState<'pdf' | 'xlsx' | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setDays(initialDays);
  }, [open, initialDays]);

  useEffect(() => {
    if (!open) return;
    let active = true;
    setLoading(true);
    setError(null);
    apiFetch<ExecutiveReportData>(`/api/v1/reports/executive-summary?days=${days}`)
      .then((res) => {
        if (active) setReport(res);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load executive summary');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [open, days]);

  if (!open) return null;

  async function handleExport(format: 'pdf' | 'xlsx') {
    setDownloading(format);
    try {
      const endpoint =
        format === 'pdf'
          ? `/api/v1/reports/executive-summary/export.pdf?days=${days}`
          : `/api/v1/reports/executive-summary/export.xlsx?days=${days}`;
      const { blob, filename, headers } = await apiDownloadBlob(endpoint);
      triggerBlobDownload(blob, filename);
      const valid = headers.get('X-Audit-Chain-Valid') !== 'false';
      onNotify(
        `Exported ${format === 'pdf' ? 'PDF' : 'Excel'} executive report (${filename})${valid ? ' · Audit chain valid.' : '.'}`,
        'success',
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : `Failed to export ${format.toUpperCase()} report`, 'error');
    } finally {
      setDownloading(null);
    }
  }

  const tierTone = (score: number) =>
    score >= 80 ? 'bg-rose-500' : score >= 60 ? 'bg-amber-500' : score >= 40 ? 'bg-cyan-500' : 'bg-emerald-500';

  const postureTone = (score: number) =>
    score >= 85 ? 'text-emerald-400' : score >= 70 ? 'text-amber-400' : 'text-rose-400';

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="exec-report-title"
    >
      <div className="print-report-sheet w-full max-w-4xl max-h-[90vh] bg-[#09275c] border border-[#2963bf] rounded-2xl shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-[#1f55ad] bg-[#072354] flex flex-wrap items-center justify-between gap-3 no-print">
          <div>
            <h2 id="exec-report-title" className="text-lg font-bold text-white">
              Executive Summary Report
            </h2>
            <p className="text-xs text-sky-200/80 mt-0.5">
              Live privileged access metrics with PDF &amp; multi-sheet Excel (.xlsx) export
            </p>
          </div>
          <div className="flex items-center gap-2">
            <div className="inline-flex items-center bg-[#061d47] border border-[#2963bf] rounded-lg p-0.5">
              {([7, 14, 30] as const).map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setDays(d)}
                  className={`px-2.5 py-1 text-xs font-mono font-semibold rounded-md cursor-pointer transition-colors ${
                    days === d ? 'bg-sky-500 text-[#051d47]' : 'text-sky-200/80 hover:text-white'
                  }`}
                >
                  {d}D
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={onClose}
              className="p-2 rounded-lg text-sky-200 hover:text-white hover:bg-[#134291] cursor-pointer"
              aria-label="Close executive report modal"
            >
              <X size={18} />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5 text-sm">
          {loading && !report && (
            <div className="py-16 text-center text-slate-400">
              Compiling live privileged access metrics...
            </div>
          )}

          {error && (
            <div className="rounded-xl bg-rose-950/60 border border-rose-700/70 p-4 text-rose-200 text-sm">
              {error}
            </div>
          )}

          {report && (
            <>
              {/* Report Meta Banner */}
              <div className="rounded-xl bg-[#0e3980] border border-[#2e69c7] p-4 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-xs font-mono text-sky-300 font-semibold">
                    BANK PAM ENTERPRISE · EXECUTIVE BRIEFING
                  </div>
                  <div className="text-sm text-sky-100 mt-1">
                    Window: <strong className="font-mono text-white">{report.rangeStart}</strong> to{' '}
                    <strong className="font-mono text-white">{report.rangeEnd}</strong> ({report.days} days)
                  </div>
                  <div className="text-xs text-sky-200/75 mt-0.5 font-mono">
                    Generated {report.generatedAt.slice(0, 19).replace('T', ' ')} UTC · By {report.generatedBy}
                  </div>
                </div>
                <div className="flex items-center gap-2 text-xs font-mono px-3 py-1.5 rounded-lg bg-[#072354] border border-emerald-400/40 text-emerald-300">
                  <ShieldCheck size={15} />
                  <span>{report.auditChainValid ? 'SHA-256 Chain Valid' : 'Chain Warning'}</span>
                </div>
              </div>

              {/* KPI Scorecard */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-3.5">
                  <div className="text-xs text-sky-200/75">Posture Score</div>
                  <div className={`text-2xl font-mono font-bold tabular-nums mt-1 ${postureTone(report.kpis.postureScore)}`}>
                    {report.kpis.postureScore}
                    <span className="text-xs text-sky-200/50 font-normal">/100</span>
                  </div>
                  <div className="text-xs text-sky-200/70 mt-0.5">{report.kpis.riskTier} tier</div>
                </div>
                <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-3.5">
                  <div className="text-xs text-sky-200/75">AI Risk Index</div>
                  <div className="text-2xl font-mono font-bold tabular-nums text-white mt-1">
                    {report.kpis.aiRiskScore}
                    <span className="text-xs text-sky-200/50 font-normal">/100</span>
                  </div>
                  <div className="text-xs text-sky-200/70 mt-0.5">Peak {report.trendSummary.peakRisk}/100</div>
                </div>
                <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-3.5">
                  <div className="text-xs text-sky-200/75">Live Sessions</div>
                  <div className="text-2xl font-mono font-bold tabular-nums text-cyan-300 mt-1">
                    {report.kpis.activeSessions}
                  </div>
                  <div className="text-xs text-sky-200/70 mt-0.5">{report.kpis.recordedCoveragePct}% recorded</div>
                </div>
                <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-3.5">
                  <div className="text-xs text-sky-200/75">Critical Alerts</div>
                  <div className={`text-2xl font-mono font-bold tabular-nums mt-1 ${report.kpis.criticalAlerts > 0 ? 'text-rose-400' : 'text-emerald-400'}`}>
                    {report.kpis.criticalAlerts}
                  </div>
                  <div className="text-xs text-sky-200/70 mt-0.5">{report.kpis.highAlerts} high · {report.kpis.pendingApprovals} pending JIT</div>
                </div>
              </div>

              {/* Risk by Infrastructure Tier + Quick Stats */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 space-y-3">
                  <h3 className="text-sm font-semibold text-white">Peak Risk by Infrastructure Tier</h3>
                  {report.riskByTier.length === 0 ? (
                    <p className="text-xs text-sky-200/75 py-4">No active infrastructure tier records yet.</p>
                  ) : (
                    <div className="space-y-2.5">
                      {report.riskByTier.slice(0, 6).map((t) => (
                        <div key={t.tier} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-sky-100 font-medium">{t.tier}</span>
                            <span className="font-mono text-sky-200 tabular-nums">
                              {t.peakRiskScore}/100 · {t.assetCount} assets
                            </span>
                          </div>
                          <div className="h-2 rounded-full bg-[#134291] overflow-hidden">
                            <div
                              className={`h-full rounded-full ${tierTone(t.peakRiskScore)} transition-all duration-500`}
                              style={{ width: `${Math.min(100, t.peakRiskScore)}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 space-y-3">
                  <h3 className="text-sm font-semibold text-white">Governance &amp; Telemetry Summary</h3>
                  <div className="space-y-2 text-xs">
                    <div className="flex justify-between border-b border-[#1f55ad] pb-2">
                      <span className="text-sky-200/75">Vault Compliance</span>
                      <span className="font-mono text-emerald-300 font-medium">
                        {report.kpis.vaultCount === 0 ? '—' : `${report.kpis.rotationCompliance}%`} ({report.kpis.vaultCount} refs)
                      </span>
                    </div>
                    <div className="flex justify-between border-b border-[#1f55ad] pb-2">
                      <span className="text-sky-200/75">Protected Assets</span>
                      <span className="font-mono text-white">{report.kpis.totalAssets} ({report.kpis.criticalAssets} critical)</span>
                    </div>
                    <div className="flex justify-between border-b border-[#1f55ad] pb-2">
                      <span className="text-sky-200/75">Total RBAC Accounts</span>
                      <span className="font-mono text-white">{report.kpis.totalUsers}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#1f55ad] pb-2">
                      <span className="text-sky-200/75">Anomalies / Flagged Sessions</span>
                      <span className="font-mono text-amber-300">
                        {report.trendSummary.totalAnomalies} / {report.trendSummary.totalFlaggedSessions}
                      </span>
                    </div>
                    <div className="flex justify-between border-b border-[#1f55ad] pb-2">
                      <span className="text-sky-200/75">Blocked Violations (24h)</span>
                      <span className="font-mono text-rose-300">{report.kpis.blockedViolations24h}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-sky-200/75">Hash-Chained Audit Events</span>
                      <span className="font-mono text-sky-300">{report.auditTotalEvents}</span>
                    </div>
                  </div>
                </div>
              </div>

              {/* Contents Included Note */}
              <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 flex flex-wrap items-center justify-between gap-3 text-xs text-sky-100/90">
                <div>
                  <strong className="text-white">PDF export:</strong> 2-page briefing with KPI scorecard, tier risk bars, sessions, alerts &amp; gateway health.
                </div>
                <div>
                  <strong className="text-white">Excel export (.xlsx):</strong> 5 worksheets (Summary, Risk Trend, Sessions, Risk by Tier, Alerts &amp; Infra).
                </div>
              </div>
            </>
          )}
        </div>

        {/* Footer Actions */}
        <div className="px-6 py-4 border-t border-[#1f55ad] bg-[#072354] flex flex-wrap items-center justify-between gap-3 no-print">
          <div className="text-xs text-sky-200/75 font-mono truncate max-w-sm">
            {report ? `Anchor: ${report.auditLatestHash.slice(0, 20)}...` : 'Preparing export...'}
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={!report}
              onClick={() => window.print()}
              className="px-3.5 py-2 rounded-lg bg-[#134291] hover:bg-[#1a52b0] border border-[#2e69c7] disabled:opacity-40 text-sky-100 text-sm font-medium inline-flex items-center gap-2 cursor-pointer"
            >
              <Printer size={15} /> Print
            </button>
            <button
              type="button"
              disabled={!report || downloading !== null}
              onClick={() => void handleExport('xlsx')}
              className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-sm font-semibold inline-flex items-center gap-2 cursor-pointer"
            >
              <FileSpreadsheet size={16} />
              {downloading === 'xlsx' ? 'Generating Excel...' : 'Export Excel (.xlsx)'}
            </button>
            <button
              type="button"
              disabled={!report || downloading !== null}
              onClick={() => void handleExport('pdf')}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-semibold inline-flex items-center gap-2 cursor-pointer"
            >
              <FileText size={16} />
              {downloading === 'pdf' ? 'Generating PDF...' : 'Export PDF Report'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
