import { useEffect, useMemo, useRef, useState } from 'react';
import { Bell, CheckCheck, ShieldAlert, X } from 'lucide-react';
import type {
  GatewayNode,
  NetworkChange,
  RequestRecord,
  RiskBehaviorRecord,
  SiemConnector,
  VaultItem,
} from '../types';
import type { PaletteEntity } from './CommandPalette';

export type SecurityAlert = {
  id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  source: string;
  title: string;
  detail: string;
  target: PaletteEntity;
};

export function AlertCenter({
  behaviors,
  vaultItems,
  requests,
  netChanges,
  gateways,
  connectors,
  ackedIds,
  onAcknowledge,
  onAcknowledgeAll,
  onInspect,
}: {
  behaviors: RiskBehaviorRecord[];
  vaultItems: VaultItem[];
  requests: RequestRecord[];
  netChanges: NetworkChange[];
  gateways: GatewayNode[];
  connectors: SiemConnector[];
  ackedIds: Set<string>;
  onAcknowledge: (id: string) => void;
  onAcknowledgeAll: (ids: string[]) => void;
  onInspect: (target: PaletteEntity) => void;
}) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    function onClickOutside(e: MouseEvent) {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    window.addEventListener('mousedown', onClickOutside);
    return () => window.removeEventListener('mousedown', onClickOutside);
  }, [open]);

  const alerts = useMemo<SecurityAlert[]>(() => {
    const out: SecurityAlert[] = [];

    behaviors
      .filter((b) => (b.severity === 'CRITICAL' || b.severity === 'HIGH') && b.disposition !== 'MITIGATED')
      .forEach((b) => {
        out.push({
          id: `ueba-${b.id}`,
          severity: b.severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
          source: 'AI / UEBA',
          title: `${b.user} · ${b.eventName}`,
          detail: `Score ${b.anomalyScore}/100 on ${b.resource}`,
          target: { kind: 'behavior', item: b },
        });
      });

    vaultItems
      .filter((v) => v.exposureDetected || v.rotationStatus === 'Failed')
      .forEach((v) => {
        out.push({
          id: `vault-${v.id}`,
          severity: 'CRITICAL',
          source: 'Vault',
          title: `Credential risk: ${v.accountName}`,
          detail: `${v.targetHost} · Rotation ${v.rotationStatus}`,
          target: { kind: 'vault', item: v },
        });
      });

    requests
      .filter((r) => r.status === 'PENDING' && (r.isBreakGlass || r.riskLevel === 'CRITICAL'))
      .forEach((r) => {
        out.push({
          id: `jit-${r.id}`,
          severity: r.isBreakGlass ? 'CRITICAL' : 'HIGH',
          source: 'JIT Approval',
          title: `${r.isBreakGlass ? 'Break-glass' : 'Critical'} request: ${r.assetName}`,
          detail: `${r.requester} · ${r.ticketReference}`,
          target: { kind: 'request', item: r },
        });
      });

    netChanges
      .filter((n) => n.approvalStatus === 'Unauthorized')
      .forEach((n) => {
        out.push({
          id: `net-${n.id}`,
          severity: 'HIGH',
          source: 'Network',
          title: `Unauthorized edit: ${n.device}`,
          detail: n.changeSummary,
          target: { kind: 'network', item: n },
        });
      });

    gateways
      .filter((g) => g.certExpiresDays < 30)
      .forEach((g) => {
        out.push({
          id: `gw-cert-${g.id}`,
          severity: 'MEDIUM',
          source: 'Gateway TLS',
          title: `Certificate expiring: ${g.id}`,
          detail: `${g.certExpiresDays} days left on ${g.region}`,
          target: { kind: 'module', id: 'gateways' },
        });
      });

    connectors
      .filter((c) => c.status === 'Degraded')
      .forEach((c) => {
        out.push({
          id: `siem-${c.id}`,
          severity: 'MEDIUM',
          source: 'SIEM Connector',
          title: `${c.name} degraded`,
          detail: `Last sync: ${c.lastSync}`,
          target: { kind: 'module', id: 'siem' },
        });
      });

    return out;
  }, [behaviors, vaultItems, requests, netChanges, gateways, connectors]);

  const unread = alerts.filter((a) => !ackedIds.has(a.id));

  return (
    <div ref={wrapRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-label="Open security alert center"
        className="relative px-2.5 py-1.5 rounded-lg bg-[#0f1625] hover:bg-[#17233b] border border-[#1e2d48] text-slate-300 hover:text-white inline-flex items-center gap-1.5 cursor-pointer"
      >
        <Bell size={14} />
        {unread.length > 0 && (
          <span className="font-mono text-[11px] tabular-nums text-rose-400 font-semibold">
            {unread.length}
          </span>
        )}
      </button>

      {open && (
        <div className="absolute right-0 mt-2 w-[360px] max-w-[92vw] bg-[#0d1424] border border-[#243657] rounded-xl shadow-2xl overflow-hidden z-50 no-print">
          <div className="px-4 py-3 border-b border-[#1b2a44] flex items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold text-white">Alert Center</div>
              <div className="text-[11px] text-slate-400">
                {unread.length} unacknowledged · {alerts.length} active signals
              </div>
            </div>
            {unread.length > 0 && (
              <button
                type="button"
                onClick={() => onAcknowledgeAll(unread.map((u) => u.id))}
                className="text-[11px] text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 cursor-pointer"
              >
                <CheckCheck size={12} /> Mark all read
              </button>
            )}
          </div>

          <div className="max-h-[380px] overflow-y-auto divide-y divide-[#172338]">
            {alerts.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-slate-400">
                No active security alerts.
              </div>
            ) : (
              alerts.map((alert) => {
                const isAcked = ackedIds.has(alert.id);
                const sevColor =
                  alert.severity === 'CRITICAL'
                    ? 'text-rose-400'
                    : alert.severity === 'HIGH'
                    ? 'text-orange-400'
                    : 'text-amber-400';
                return (
                  <div
                    key={alert.id}
                    className={`px-4 py-3 flex items-start justify-between gap-2.5 transition-colors ${
                      isAcked ? 'opacity-55' : 'bg-[#0f182c]/60'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        onInspect(alert.target);
                        setOpen(false);
                      }}
                      className="text-left min-w-0 flex-1 cursor-pointer"
                    >
                      <div className="flex items-center gap-1.5 text-[11px]">
                        <ShieldAlert size={12} className={`${sevColor} shrink-0`} />
                        <span className={`font-medium ${sevColor}`}>{alert.severity}</span>
                        <span className="text-slate-600">·</span>
                        <span className="text-slate-400">{alert.source}</span>
                      </div>
                      <div className="text-xs font-medium text-slate-100 mt-1 truncate">
                        {alert.title}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5 truncate">
                        {alert.detail}
                      </div>
                    </button>
                    {!isAcked && (
                      <button
                        type="button"
                        onClick={() => onAcknowledge(alert.id)}
                        title="Acknowledge alert"
                        className="text-slate-500 hover:text-slate-200 p-1 rounded cursor-pointer shrink-0"
                      >
                        <X size={13} />
                      </button>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}
