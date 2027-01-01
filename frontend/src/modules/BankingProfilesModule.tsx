import { useState } from 'react';
import { Check, Database, Globe, Lock, Shield, ShieldAlert, X } from 'lucide-react';
import { KpiTile, Panel, PanelHeader, StatusText } from '../components/ui';
import { apiFetch } from '../api';
import type { Asset, DatabaseActivity, NetworkChange, RequestRecord, VendorAccess } from '../types';

export function DatabaseAccessView({
  activities,
}: {
  activities: DatabaseActivity[];
}) {
  return (
    <div className="space-y-5">
      <div className="bg-[#111b2e] border border-[#1e2d48] rounded-lg px-4 py-2.5 text-xs text-slate-300 flex items-center gap-2">
        <Database size={14} className="text-blue-400 shrink-0" />
        Critical CBS protection: PAM controls and records DBA administrative sessions without bypassing application-level financial transaction authorization.
      </div>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <KpiTile label="Monitored Statements" value={activities.length} meta="Oracle, MySQL & PostgreSQL" />
        <KpiTile label="Sensitive Table Hits" value={activities.filter((a) => a.sensitiveTable).length} meta="KYC & financial roles" tone="warn" />
        <KpiTile label="Blocked Exports / Grants" value={activities.filter((a) => a.status === 'Blocked').length} meta="Enforced by DB proxy" tone="critical" />
        <KpiTile label="Ephemeral Lease Coverage" value="100%" meta="No shared static DBA passwords" tone="good" />
      </div>
      <Panel>
        <PanelHeader title="Privileged Database Activity Monitoring (DAM)" subtitle="Real-time DDL, DML, GRANT, and bulk export audit stream" />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
              <tr>
                <th className="py-2.5 px-4 font-medium">Time</th>
                <th className="py-2.5 px-4 font-medium">DBA / Database</th>
                <th className="py-2.5 px-4 font-medium">Statement</th>
                <th className="py-2.5 px-4 font-medium">Query Snippet</th>
                <th className="py-2.5 px-4 font-medium text-right">Rows</th>
                <th className="py-2.5 px-4 font-medium">Ticket</th>
                <th className="py-2.5 px-4 font-medium">Policy</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#172338]">
              {activities.map((act) => (
                <tr key={act.id} className="hover:bg-[#131d30]">
                  <td className="py-3 px-4 font-mono tabular-nums text-slate-400">{act.timestamp}</td>
                  <td className="py-3 px-4">
                    <div className="font-mono text-slate-100">{act.dbaUser}</div>
                    <div className="text-[11px] text-slate-400">{act.engine} · {act.dbName}</div>
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-300">{act.statementType}</td>
                  <td className="py-3 px-4 font-mono text-[11px] text-slate-300 max-w-xs truncate">{act.snippet}</td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">{act.rowsAffected.toLocaleString()}</td>
                  <td className="py-3 px-4 font-mono text-slate-400">{act.ticketRef}</td>
                  <td className="py-3 px-4"><StatusText status={act.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

export function NetworkSecurityView({
  changes,
  onRefresh,
  onNotify,
}: {
  changes: NetworkChange[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [selectedId, setSelectedId] = useState(changes[0]?.id ?? '');
  const selected = changes.find((c) => c.id === selectedId) ?? changes[0] ?? null;

  async function handleDecide(id: string, approvalStatus: 'Approved' | 'Unauthorized') {
    try {
      await apiFetch(`/api/v1/network-changes/${id}/decision`, {
        method: 'POST',
        body: JSON.stringify({ approvalStatus }),
      });
      await onRefresh();
      onNotify(`Network configuration change marked ${approvalStatus}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Decision failed', 'error');
    }
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      <Panel className="xl:col-span-7 overflow-hidden">
        <PanelHeader title="Firewall & Network Appliance Changes" subtitle="FortiGate, FortiWeb, Cisco, and IPS/IDS configuration governance" />
        <div className="divide-y divide-[#172338]">
          {changes.map((chg) => (
            <button
              key={chg.id}
              type="button"
              onClick={() => setSelectedId(chg.id)}
              className={`w-full text-left px-5 py-4 transition-colors cursor-pointer ${
                selected?.id === chg.id ? 'bg-[#192842]' : 'hover:bg-[#131d30]'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-semibold text-white font-mono">{chg.device} · {chg.vendor}</div>
                <StatusText status={chg.approvalStatus} />
              </div>
              <div className="text-xs text-slate-300 mt-1">{chg.changeSummary}</div>
              <div className="text-[11px] text-slate-400 mt-1 font-mono">
                {chg.operator} · Ticket {chg.ticketRef} · {chg.timestamp}
              </div>
            </button>
          ))}
        </div>
      </Panel>
      <Panel className="xl:col-span-5 p-5 flex flex-col justify-between gap-4">
        {selected ? (
          <>
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-xs text-slate-400">Configuration Diff Preview</div>
                  <h3 className="text-sm font-semibold font-mono text-white mt-0.5">{selected.device}</h3>
                </div>
                <StatusText status={selected.approvalStatus} />
              </div>
              <pre className="terminal-screen p-4 rounded-lg border border-[#1a2740] text-xs whitespace-pre-wrap leading-relaxed">
                {selected.diffPreview}
              </pre>
              <div className="text-[11px] font-mono text-slate-400">
                Pre-change backup SHA-256: {selected.backupHash}
              </div>
            </div>
            <div className="flex gap-2 pt-3 border-t border-[#172338]">
              <button
                type="button"
                onClick={() => handleDecide(selected.id, 'Approved')}
                className="flex-1 px-3 py-2 text-xs font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-lg inline-flex items-center justify-center gap-1 cursor-pointer"
              >
                <Check size={13} /> Approve Change
              </button>
              <button
                type="button"
                onClick={() => handleDecide(selected.id, 'Unauthorized')}
                className="flex-1 px-3 py-2 text-xs font-medium bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-lg inline-flex items-center justify-center gap-1 cursor-pointer"
              >
                <X size={13} /> Flag Unauthorized
              </button>
            </div>
          </>
        ) : (
          <div className="text-xs text-slate-400">Select a change record to inspect its configuration diff.</div>
        )}
      </Panel>
    </div>
  );
}

export function SwiftProtectionView({
  assets,
  requests,
}: {
  assets: Asset[];
  requests: RequestRecord[];
}) {
  const swiftAssets = assets.filter((a) => a.category === 'SWIFT');
  const swiftRequests = requests.filter((r) => r.assetName.toUpperCase().includes('SWIFT'));

  const cspControls = [
    { control: 'Dedicated SWIFT Gateway Subnet (gw-swift-01)', state: 'Compliant' },
    { control: 'Named-User Administration Only (No Shared Root)', state: 'Compliant' },
    { control: 'Hardware FIDO2 / Dual-Factor Enforcement', state: 'Compliant' },
    { control: 'Dual Custody: SWIFT Officer + IS Security Approval', state: 'Compliant' },
    { control: 'Time-Window Access Restriction & Auto-Revocation', state: 'Compliant' },
    { control: 'Immutable Session Recording & SIEM Stream', state: 'Compliant' },
  ];

  return (
    <div className="space-y-5">
      <div className="bg-rose-950/35 border border-rose-900/70 rounded-lg px-4 py-3 text-xs text-rose-200 flex items-center gap-2.5">
        <ShieldAlert size={15} className="text-rose-400 shrink-0" />
        Isolated SWIFT Protection Profile: operational credentials are restricted to dual-custody workflows and never exposed to general IT administrators.
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel>
          <PanelHeader title="Protected SWIFT Infrastructure" subtitle="Alliance Access & Interface Gateways" />
          <div className="divide-y divide-[#172338]">
            {swiftAssets.map((a) => (
              <div key={a.id} className="px-5 py-3.5 flex items-center justify-between gap-3">
                <div>
                  <div className="text-xs font-semibold text-white">{a.name}</div>
                  <div className="text-[11px] font-mono text-slate-400">{a.hostname} · {a.ip}</div>
                </div>
                <StatusText status={a.compliance} />
              </div>
            ))}
          </div>
        </Panel>
        <Panel>
          <PanelHeader title="SWIFT CSP Enforcement Matrix" subtitle="Mandatory architecture controls" />
          <div className="divide-y divide-[#172338]">
            {cspControls.map((c) => (
              <div key={c.control} className="px-5 py-2.5 flex items-center justify-between gap-3 text-xs">
                <span className="text-slate-200 flex items-center gap-2">
                  <Shield size={13} className="text-blue-400 shrink-0" />
                  {c.control}
                </span>
                <StatusText status={c.state} />
              </div>
            ))}
          </div>
        </Panel>
      </div>
      <Panel>
        <PanelHeader title="SWIFT Privileged Access Requests" subtitle="Requires independent SWIFT Security Officer approval" />
        <div className="divide-y divide-[#172338]">
          {swiftRequests.length === 0 ? (
            <div className="p-5 text-xs text-slate-400">No active SWIFT access requests.</div>
          ) : (
            swiftRequests.map((r) => (
              <div key={r.id} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <div className="font-medium text-slate-100">{r.assetName} · {r.ticketReference}</div>
                  <div className="text-[11px] text-slate-400">{r.requester} · {r.justification} · {r.requestedMinutes}m</div>
                </div>
                <StatusText status={r.status} />
              </div>
            ))
          )}
        </div>
      </Panel>
    </div>
  );
}

export function VendorAccessView({
  vendors,
  onRefresh,
  onNotify,
}: {
  vendors: VendorAccess[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  async function updateStatus(vendor: VendorAccess, status: VendorAccess['status']) {
    try {
      await apiFetch(`/api/v1/vendors/${vendor.id}/status`, {
        method: 'POST',
        body: JSON.stringify({ status }),
      });
      await onRefresh();
      onNotify(`Vendor ${vendor.vendorOrg} access updated to ${status}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Vendor update failed', 'error');
    }
  }

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {vendors.map((v) => (
          <Panel key={v.id} className="p-5 flex flex-col justify-between gap-4">
            <div className="space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-sm font-semibold text-white">{v.vendorOrg}</div>
                  <div className="text-xs text-slate-400">{v.contactName} · {v.contractRef}</div>
                </div>
                <StatusText status={v.status} />
              </div>
              <div className="text-xs text-slate-300 space-y-1 pt-2 border-t border-[#172338]">
                <div className="flex justify-between"><span className="text-slate-400">Sponsor</span><span className="font-mono">{v.sponsor}</span></div>
                <div className="flex justify-between"><span className="text-slate-400">Support Window</span><span>{v.supportWindow}</span></div>
                <div className="flex justify-between"><span className="text-slate-400">Expires</span><span className="font-mono">{v.expiresAt}</span></div>
                <div className="flex justify-between"><span className="text-slate-400">Allowlisted IPs</span><span className="font-mono text-[11px]">{v.allowedIps.join(', ')}</span></div>
                <div className="flex justify-between"><span className="text-slate-400">Targets</span><span className="font-mono text-[11px] truncate max-w-[160px]">{v.targetSystems.join(', ')}</span></div>
              </div>
              <div className="flex flex-wrap gap-3 text-[11px] text-slate-400 pt-1">
                <span className="inline-flex items-center gap-1"><Lock size={11} className="text-emerald-400" /> MFA</span>
                <span className="inline-flex items-center gap-1"><Globe size={11} className="text-emerald-400" /> Recorded</span>
                <span className="inline-flex items-center gap-1"><Shield size={11} className="text-emerald-400" /> No Transfer</span>
              </div>
            </div>
            <div className="flex gap-2 pt-3 border-t border-[#172338]">
              {v.status === 'Active' ? (
                <button
                  type="button"
                  onClick={() => updateStatus(v, 'Revoked')}
                  className="w-full px-3 py-1.5 text-xs font-medium bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-lg cursor-pointer"
                >
                  Emergency Revoke
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => updateStatus(v, 'Active')}
                  className="w-full px-3 py-1.5 text-xs font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-lg cursor-pointer"
                >
                  Activate Support Window
                </button>
              )}
            </div>
          </Panel>
        ))}
      </div>
    </div>
  );
}
