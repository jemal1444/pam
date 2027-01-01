import { useState } from 'react';
import { Check, Database, Globe, Lock, Pencil, Plus, Shield, ShieldAlert, X } from 'lucide-react';
import { KpiTile, ModalShell, Panel, PanelHeader, StatusText } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import type { Asset, DatabaseActivity, NetworkChange, RequestRecord, VendorAccess } from '../types';

export function DatabaseAccessView({
  activities,
  onInspectActivity,
}: {
  activities: DatabaseActivity[];
  onInspectActivity?: (act: DatabaseActivity) => void;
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
        <PanelHeader title="Privileged Database Activity Monitoring (DAM)" subtitle="Real-time DDL, DML, GRANT, and bulk export audit stream · Click any row for details" />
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
                <tr
                  key={act.id}
                  onClick={() => onInspectActivity?.(act)}
                  className="hover:bg-[#131d30] cursor-pointer"
                >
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
  currentOperator,
  onInspectChange,
  onRefresh,
  onNotify,
}: {
  changes: NetworkChange[];
  currentOperator: string;
  onInspectChange: (chg: NetworkChange) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [selectedId, setSelectedId] = useState(changes[0]?.id ?? '');
  const selected = changes.find((c) => c.id === selectedId) ?? changes[0] ?? null;

  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [device, setDevice] = useState('');
  const [vendor, setVendor] = useState<NetworkChange['vendor']>('FortiGate');
  const [ticketRef, setTicketRef] = useState('CHG-2027-0102');
  const [changeSummary, setChangeSummary] = useState('');
  const [diffPreview, setDiffPreview] = useState('');

  const canPropose = canPerform(currentOperator, 'network:propose');
  const canApprove = canPerform(currentOperator, 'network:approve');

  function openCreate() {
    setEditingId(null);
    setDevice('fg-dc-prd-01.sec.local');
    setVendor('FortiGate');
    setTicketRef(`CHG-2027-${Math.floor(1000 + Math.random() * 8999)}`);
    setChangeSummary('');
    setDiffPreview('+ set action accept\n+ set logtraffic all');
    setFormOpen(true);
  }

  function openEdit(chg: NetworkChange) {
    setEditingId(chg.id);
    setDevice(chg.device);
    setVendor(chg.vendor);
    setTicketRef(chg.ticketRef);
    setChangeSummary(chg.changeSummary);
    setDiffPreview(chg.diffPreview);
    setFormOpen(true);
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    try {
      if (editingId) {
        await apiFetch(`/api/v1/network-changes/${editingId}`, {
          method: 'PUT',
          body: JSON.stringify({ device, vendor, ticketRef, changeSummary, diffPreview }),
        });
        onNotify(`Updated network change record for ${device}.`, 'success');
      } else {
        const created = await apiFetch<NetworkChange>('/api/v1/network-changes', {
          method: 'POST',
          body: JSON.stringify({ device, vendor, ticketRef, changeSummary, diffPreview }),
        });
        setSelectedId(created.id);
        onNotify(`Proposed configuration change on ${device} (${ticketRef}).`, 'success');
      }
      setFormOpen(false);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Save failed', 'error');
    }
  }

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
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs text-slate-400">
          Pre-change configuration backups are SHA-256 hashed before firewall or switch modifications.
        </div>
        <button
          type="button"
          disabled={!canPropose}
          title={canPropose ? 'Propose a new network/firewall change' : permissionDeniedReason(currentOperator, 'network:propose')}
          onClick={openCreate}
          className="px-3.5 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
        >
          <Plus size={14} /> Propose Change
        </button>
      </div>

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
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => onInspectChange(selected)}
                      className="text-[11px] text-slate-400 hover:text-white cursor-pointer"
                    >
                      Details
                    </button>
                    <button
                      type="button"
                      disabled={!canPropose}
                      title={canPropose ? 'Edit proposed change' : permissionDeniedReason(currentOperator, 'network:propose')}
                      onClick={() => openEdit(selected)}
                      className="p-1.5 text-slate-300 hover:text-white bg-[#17233b] border border-[#243657] rounded-md cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      <Pencil size={12} />
                    </button>
                  </div>
                </div>
                <StatusText status={selected.approvalStatus} />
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
                  disabled={!canApprove}
                  title={canApprove ? 'Approve configuration change' : permissionDeniedReason(currentOperator, 'network:approve')}
                  onClick={() => handleDecide(selected.id, 'Approved')}
                  className="flex-1 px-3 py-2 text-xs font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-lg inline-flex items-center justify-center gap-1 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <Check size={13} /> Approve Change
                </button>
                <button
                  type="button"
                  disabled={!canApprove}
                  title={canApprove ? 'Flag as unauthorized change' : permissionDeniedReason(currentOperator, 'network:approve')}
                  onClick={() => handleDecide(selected.id, 'Unauthorized')}
                  className="flex-1 px-3 py-2 text-xs font-medium bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-lg inline-flex items-center justify-center gap-1 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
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

      <ModalShell
        open={formOpen}
        title={editingId ? 'Edit Network Configuration Change' : 'Propose Network / Firewall Change'}
        subtitle="Changes are recorded as Pending until independently reviewed."
        onClose={() => setFormOpen(false)}
      >
        <form onSubmit={handleSave} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Device Hostname</span>
              <input required value={device} onChange={(e) => setDevice(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Appliance Vendor</span>
              <select value={vendor} onChange={(e) => setVendor(e.target.value as NetworkChange['vendor'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                <option value="FortiGate">FortiGate</option>
                <option value="FortiWeb">FortiWeb</option>
                <option value="Cisco">Cisco</option>
                <option value="IPS/IDS">IPS/IDS</option>
              </select>
            </label>
          </div>
          <label className="block">
            <span className="text-slate-400 block mb-1">ITSM / Change Ticket</span>
            <input required value={ticketRef} onChange={(e) => setTicketRef(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
          </label>
          <label className="block">
            <span className="text-slate-400 block mb-1">Change Summary</span>
            <input required value={changeSummary} onChange={(e) => setChangeSummary(e.target.value)} placeholder="Describe firewall/ACL rule modification..." className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
          </label>
          <label className="block">
            <span className="text-slate-400 block mb-1">Configuration Diff</span>
            <textarea rows={5} value={diffPreview} onChange={(e) => setDiffPreview(e.target.value)} className="w-full px-3 py-2 bg-[#070b14] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setFormOpen(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">
              {editingId ? 'Save Changes' : 'Submit Change'}
            </button>
          </div>
        </form>
      </ModalShell>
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
        <PanelHeader title="SWIFT Privileged Access Requests" subtitle="Requires independent SWIFT Security Officer + IS Security dual custody" />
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
  currentOperator,
  onInspectVendor,
  onRefresh,
  onNotify,
}: {
  vendors: VendorAccess[];
  currentOperator: string;
  onInspectVendor: (v: VendorAccess) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [vendorOrg, setVendorOrg] = useState('');
  const [contactName, setContactName] = useState('');
  const [email, setEmail] = useState('');
  const [sponsor, setSponsor] = useState('abebe.cbs');
  const [contractRef, setContractRef] = useState('');
  const [allowedIps, setAllowedIps] = useState('');
  const [targetSystems, setTargetSystems] = useState('');
  const [supportWindow, setSupportWindow] = useState('08:00–20:00 EAT');
  const [expiresAt, setExpiresAt] = useState('2027-06-30');
  const [mfaEnforced, setMfaEnforced] = useState(true);
  const [recordingEnforced, setRecordingEnforced] = useState(true);
  const [fileTransferBlocked, setFileTransferBlocked] = useState(true);

  const canManage = canPerform(currentOperator, 'vendors:manage');

  function openCreate() {
    setEditingId(null);
    setVendorOrg('');
    setContactName('');
    setEmail('');
    setSponsor(currentOperator);
    setContractRef(`CNT-VND-2027-${Math.floor(100 + Math.random() * 899)}`);
    setAllowedIps('');
    setTargetSystems('mw-tom-prd-04.bank.local');
    setSupportWindow('Approved Window Only');
    setExpiresAt('2027-06-30');
    setMfaEnforced(true);
    setRecordingEnforced(true);
    setFileTransferBlocked(true);
    setFormOpen(true);
  }

  function openEdit(v: VendorAccess) {
    setEditingId(v.id);
    setVendorOrg(v.vendorOrg);
    setContactName(v.contactName);
    setEmail(v.email);
    setSponsor(v.sponsor);
    setContractRef(v.contractRef);
    setAllowedIps(v.allowedIps.join(', '));
    setTargetSystems(v.targetSystems.join(', '));
    setSupportWindow(v.supportWindow);
    setExpiresAt(v.expiresAt);
    setMfaEnforced(v.mfaEnforced);
    setRecordingEnforced(v.recordingEnforced);
    setFileTransferBlocked(v.fileTransferBlocked);
    setFormOpen(true);
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    try {
      const payload = {
        vendorOrg,
        contactName,
        email,
        sponsor,
        contractRef,
        allowedIps,
        targetSystems,
        supportWindow,
        expiresAt,
        mfaEnforced,
        recordingEnforced,
        fileTransferBlocked,
      };
      if (editingId) {
        await apiFetch(`/api/v1/vendors/${editingId}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onNotify(`Updated third-party vendor profile for ${vendorOrg}.`, 'success');
      } else {
        await apiFetch('/api/v1/vendors', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onNotify(`Registered vendor ${vendorOrg} (${contractRef}).`, 'success');
      }
      setFormOpen(false);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Vendor save failed', 'error');
    }
  }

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
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs text-slate-400">
          External support access is bound to active contracts, IP allowlists, and mandatory gateway recording.
        </div>
        <button
          type="button"
          disabled={!canManage}
          title={canManage ? 'Add a third-party vendor profile' : permissionDeniedReason(currentOperator, 'vendors:manage')}
          onClick={openCreate}
          className="px-3.5 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
        >
          <Plus size={14} /> Add Vendor
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {vendors.map((v) => (
          <Panel key={v.id} className="p-5 flex flex-col justify-between gap-4">
            <div className="space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <button
                  type="button"
                  onClick={() => onInspectVendor(v)}
                  className="text-left cursor-pointer group"
                >
                  <div className="text-sm font-semibold text-white group-hover:text-blue-300 transition-colors">{v.vendorOrg}</div>
                  <div className="text-xs text-slate-400">{v.contactName} · {v.contractRef}</div>
                </button>
                <StatusText status={v.status} />
              </div>
              <div className="text-xs text-slate-300 space-y-1 pt-2 border-t border-[#172338]">
                <div className="flex justify-between"><span className="text-slate-400">Sponsor</span><span className="font-mono">{v.sponsor}</span></div>
                <div className="flex justify-between"><span className="text-slate-400">Support Window</span><span>{v.supportWindow}</span></div>
                <div className="flex justify-between"><span className="text-slate-400">Expires</span><span className="font-mono">{v.expiresAt}</span></div>
                <div className="flex justify-between gap-2"><span className="text-slate-400 shrink-0">Allowlisted IPs</span><span className="font-mono text-[11px] truncate">{v.allowedIps.join(', ')}</span></div>
                <div className="flex justify-between gap-2"><span className="text-slate-400 shrink-0">Targets</span><span className="font-mono text-[11px] truncate max-w-[170px]">{v.targetSystems.join(', ')}</span></div>
              </div>
              <div className="flex flex-wrap gap-3 text-[11px] text-slate-400 pt-1">
                <span className="inline-flex items-center gap-1"><Lock size={11} className={v.mfaEnforced ? 'text-emerald-400' : 'text-rose-400'} /> MFA</span>
                <span className="inline-flex items-center gap-1"><Globe size={11} className={v.recordingEnforced ? 'text-emerald-400' : 'text-rose-400'} /> Recorded</span>
                <span className="inline-flex items-center gap-1"><Shield size={11} className={v.fileTransferBlocked ? 'text-emerald-400' : 'text-amber-400'} /> No Transfer</span>
              </div>
            </div>
            <div className="flex gap-2 pt-3 border-t border-[#172338]">
              <button
                type="button"
                disabled={!canManage}
                title={canManage ? 'Edit vendor profile' : permissionDeniedReason(currentOperator, 'vendors:manage')}
                onClick={() => openEdit(v)}
                className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-100 rounded-lg inline-flex items-center gap-1 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <Pencil size={12} /> Edit
              </button>
              {v.status === 'Active' ? (
                <button
                  type="button"
                  disabled={!canManage}
                  title={canManage ? 'Revoke vendor support access' : permissionDeniedReason(currentOperator, 'vendors:manage')}
                  onClick={() => updateStatus(v, 'Revoked')}
                  className="flex-1 px-3 py-1.5 text-xs font-medium bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-lg cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  Emergency Revoke
                </button>
              ) : (
                <button
                  type="button"
                  disabled={!canManage}
                  title={canManage ? 'Activate vendor support window' : permissionDeniedReason(currentOperator, 'vendors:manage')}
                  onClick={() => updateStatus(v, 'Active')}
                  className="flex-1 px-3 py-1.5 text-xs font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-lg cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  Activate Window
                </button>
              )}
            </div>
          </Panel>
        ))}
      </div>

      <ModalShell
        open={formOpen}
        title={editingId ? 'Edit Third-Party Vendor Access' : 'Register Third-Party Vendor'}
        subtitle="Enforces contract expiry, IP allowlists, and mandatory gateway recording."
        onClose={() => setFormOpen(false)}
      >
        <form onSubmit={handleSave} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Vendor Organization</span>
              <input required value={vendorOrg} onChange={(e) => setVendorOrg(e.target.value)} placeholder="e.g. Oracle Premier Support" className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Primary Contact</span>
              <input required value={contactName} onChange={(e) => setContactName(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Contact Email</span>
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Contract Reference</span>
              <input required value={contractRef} onChange={(e) => setContractRef(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Internal Sponsor</span>
              <input required value={sponsor} onChange={(e) => setSponsor(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Support Window</span>
              <input value={supportWindow} onChange={(e) => setSupportWindow(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Expiry Date</span>
              <input required type="date" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
          </div>
          <label className="block">
            <span className="text-slate-400 block mb-1">Allowlisted IPs (comma-separated)</span>
            <input value={allowedIps} onChange={(e) => setAllowedIps(e.target.value)} placeholder="197.156.72.18, 195.88.14.92" className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
          </label>
          <label className="block">
            <span className="text-slate-400 block mb-1">Target Systems (comma-separated)</span>
            <input value={targetSystems} onChange={(e) => setTargetSystems(e.target.value)} placeholder="mw-tom-prd-04.bank.local" className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
          </label>
          <div className="flex flex-wrap gap-4 pt-1 text-slate-300">
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input type="checkbox" checked={mfaEnforced} onChange={(e) => setMfaEnforced(e.target.checked)} className="accent-blue-500" />
              MFA Required
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input type="checkbox" checked={recordingEnforced} onChange={(e) => setRecordingEnforced(e.target.checked)} className="accent-blue-500" />
              Recording Enforced
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input type="checkbox" checked={fileTransferBlocked} onChange={(e) => setFileTransferBlocked(e.target.checked)} className="accent-blue-500" />
              Block File Transfers
            </label>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setFormOpen(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">
              {editingId ? 'Save Changes' : 'Register Vendor'}
            </button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
