import { useMemo, useState } from 'react';
import { FolderKey, KeyRound, Lock, Pencil, Plus, RefreshCw, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { ModalShell, Panel, StatusText, TabStrip } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import type { VaultItem } from '../types';

type DetailTab = 'dashboard' | 'rotation' | 'permissions' | 'logs';

const CREDENTIAL_TYPES: VaultItem['credentialType'][] = [
  'Password',
  'SSH Key',
  'DB Service',
  'API Token',
  'Network Secret',
  'Dynamic Lease',
];

const ROTATION_POLICIES = [
  '7d Dual-Custody',
  '14d Auto-Rotate',
  '30d Auto-Rotate',
  '30d Hardware-Backed',
  '2h Ephemeral Lease',
  '4h Ephemeral Lease',
  'Per-Session Rotate',
];

export function VaultModule({
  items,
  currentOperator,
  onInspect,
  onRefresh,
  onNotify,
  requireMfa,
}: {
  items: VaultItem[];
  currentOperator: string;
  onInspect: (item: VaultItem) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
  requireMfa?: (actionLabel: string, callback: () => Promise<void>) => void;
}) {
  const vaultNames = useMemo(() => ['All Vaults', ...Array.from(new Set(items.map((i) => i.vaultName)))], [items]);
  const [selectedVault, setSelectedVault] = useState('All Vaults');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string>(items[0]?.id ?? '');
  const [detailTab, setDetailTab] = useState<DetailTab>('dashboard');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [verifyInfo, setVerifyInfo] = useState<{ secretRef: string; envelopeDigest: string; checkedAt: string; checkedBy: string } | null>(null);

  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [vaultName, setVaultName] = useState('_GlobalPA');
  const [accountName, setAccountName] = useState('');
  const [targetHost, setTargetHost] = useState('');
  const [credentialType, setCredentialType] = useState<VaultItem['credentialType']>('SSH Key');
  const [owner, setOwner] = useState('Core Banking Ops');
  const [rotationPolicy, setRotationPolicy] = useState('30d Auto-Rotate');
  const [rotationStatus, setRotationStatus] = useState<VaultItem['rotationStatus']>('Compliant');
  const [exposureDetected, setExposureDetected] = useState(false);

  const canManage = canPerform(currentOperator, 'vault:manage');
  const canRotate = canPerform(currentOperator, 'vault:rotate');
  const canCheckout = canPerform(currentOperator, 'vault:checkout');

  const visibleItems = items.filter((item) => {
    const matchVault = selectedVault === 'All Vaults' || item.vaultName === selectedVault;
    const q = search.toLowerCase();
    const matchQuery =
      item.accountName.toLowerCase().includes(q) ||
      item.targetHost.toLowerCase().includes(q) ||
      item.owner.toLowerCase().includes(q);
    return matchVault && matchQuery;
  });

  const activeItem = items.find((i) => i.id === selectedId) ?? visibleItems[0] ?? null;

  function openCreate() {
    setEditingId(null);
    setVaultName(selectedVault === 'All Vaults' ? '_GlobalPA' : selectedVault);
    setAccountName('');
    setTargetHost('');
    setCredentialType('SSH Key');
    setOwner('Core Banking Ops');
    setRotationPolicy('30d Auto-Rotate');
    setRotationStatus('Compliant');
    setExposureDetected(false);
    setFormOpen(true);
  }

  function openEdit(item: VaultItem) {
    setEditingId(item.id);
    setVaultName(item.vaultName);
    setAccountName(item.accountName);
    setTargetHost(item.targetHost);
    setCredentialType(item.credentialType);
    setOwner(item.owner);
    setRotationPolicy(item.rotationPolicy);
    setRotationStatus(item.rotationStatus);
    setExposureDetected(item.exposureDetected);
    setFormOpen(true);
  }

  async function handleSaveForm(e: React.FormEvent) {
    e.preventDefault();
    try {
      if (editingId) {
        await apiFetch(`/api/v1/vault/${editingId}`, {
          method: 'PUT',
          body: JSON.stringify({
            vaultName,
            accountName,
            targetHost,
            credentialType,
            owner,
            rotationPolicy,
            rotationStatus,
            exposureDetected,
          }),
        });
        onNotify(`Updated credential policy for ${accountName}.`, 'success');
      } else {
        const created = await apiFetch<VaultItem>('/api/v1/vault', {
          method: 'POST',
          body: JSON.stringify({
            vaultName,
            accountName,
            targetHost,
            credentialType,
            owner,
            rotationPolicy,
          }),
        });
        setSelectedId(created.id);
        onNotify(`Sealed new credential reference ${created.secretRef}.`, 'success');
      }
      setFormOpen(false);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Vault save failed', 'error');
    }
  }

  function handleRotate(item: VaultItem) {
    const execute = async () => {
      setBusyId(item.id);
      try {
        await apiFetch(`/api/v1/vault/${item.id}/rotate`, { method: 'POST' });
        await onRefresh();
        onNotify(`Rotated ${item.accountName} secret reference; new version sealed in Vault.`, 'success');
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Rotation failed', 'error');
      } finally {
        setBusyId(null);
      }
    };
    if (requireMfa) {
      requireMfa(`Rotate vault credential ${item.accountName} (${item.targetHost})`, execute);
    } else {
      void execute();
    }
  }

  async function handleCheckoutToggle(item: VaultItem) {
    setBusyId(item.id);
    try {
      await apiFetch(`/api/v1/vault/${item.id}/checkout`, { method: 'POST' });
      await onRefresh();
      onNotify(
        item.checkedOutBy
          ? `Checked in ${item.accountName}; gateway lease revoked.`
          : `Issued exclusive JIT gateway checkout for ${item.accountName}. Secret value remains hidden.`,
        'success',
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Checkout operation failed', 'error');
    } finally {
      setBusyId(null);
    }
  }

  async function handleVerifyMasked(item: VaultItem) {
    setBusyId(item.id);
    try {
      const res = await apiFetch<{ secretRef: string; envelopeDigest: string; checkedAt: string; checkedBy: string }>(
        `/api/v1/vault/${item.id}/verify-access`,
        { method: 'POST' },
      );
      setVerifyInfo(res);
      await onRefresh();
      onNotify(`Audit-logged masked check passed for ${item.accountName} (plaintext stayed sealed).`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Verification check failed', 'error');
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="bg-[#111b2e] border border-[#1e2d48] rounded-lg px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300">
        <span className="flex items-center gap-2">
          <Lock size={14} className="text-blue-400 shrink-0" />
          Zero-exposure policy: plaintext passwords and SSH private keys are never transmitted to the browser. Secrets are injected just-in-time by gateway brokers.
        </span>
        <div className="flex items-center gap-3">
          <span className="font-mono text-slate-400 shrink-0 tabular-nums">
            {items.filter((i) => i.rotationStatus === 'Compliant').length}/{items.length} compliant
          </span>
          <button
            type="button"
            disabled={!canManage}
            title={canManage ? 'Create a new sealed secret reference' : permissionDeniedReason(currentOperator, 'vault:manage')}
            onClick={openCreate}
            className="px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <Plus size={13} /> New Credential
          </button>
        </div>
      </div>

      {/* 3-Pane Vault Explorer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 min-h-[540px]">
        <Panel className="lg:col-span-2 flex flex-col overflow-hidden">
          <div className="px-3.5 py-3 border-b border-[#172338] text-xs font-semibold text-slate-200">
            Vaults
          </div>
          <div className="p-2 space-y-1 flex-1 overflow-y-auto">
            {vaultNames.map((vName) => {
              const count = vName === 'All Vaults' ? items.length : items.filter((i) => i.vaultName === vName).length;
              const active = selectedVault === vName;
              return (
                <button
                  key={vName}
                  type="button"
                  onClick={() => setSelectedVault(vName)}
                  className={`w-full text-left px-3 py-2 rounded-lg text-xs flex items-center justify-between gap-2 transition-colors cursor-pointer ${
                    active ? 'bg-[#1c2b47] text-white font-medium' : 'text-slate-400 hover:bg-[#131d30] hover:text-slate-200'
                  }`}
                >
                  <span className="flex items-center gap-2 truncate">
                    <FolderKey size={13} className="shrink-0" />
                    <span className="truncate">{vName}</span>
                  </span>
                  <span className="font-mono tabular-nums text-[11px] text-slate-400">{count}</span>
                </button>
              );
            })}
          </div>
        </Panel>

        <Panel className="lg:col-span-3 flex flex-col overflow-hidden">
          <div className="p-3 border-b border-[#172338]">
            <div className="relative">
              <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter accounts..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>
          <div className="divide-y divide-[#172338] flex-1 overflow-y-auto">
            {visibleItems.map((entry) => {
              const isSelected = activeItem?.id === entry.id;
              return (
                <button
                  key={entry.id}
                  type="button"
                  onClick={() => setSelectedId(entry.id)}
                  className={`w-full text-left px-3.5 py-3 transition-colors cursor-pointer ${
                    isSelected ? 'bg-[#1a2842]' : 'hover:bg-[#131d30]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-slate-100 truncate flex items-center gap-1.5">
                      <KeyRound size={12} className={entry.exposureDetected ? 'text-rose-400' : 'text-blue-400'} />
                      {entry.accountName}
                    </span>
                    {entry.exposureDetected && <ShieldAlert size={13} className="text-rose-400 shrink-0" />}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 truncate mt-1">{entry.targetHost}</div>
                  <div className="flex items-center justify-between mt-1.5">
                    <span className="text-[11px] text-slate-500">{entry.credentialType}</span>
                    <StatusText status={entry.rotationStatus} />
                  </div>
                </button>
              );
            })}
          </div>
        </Panel>

        <Panel className="lg:col-span-7 flex flex-col overflow-hidden">
          {!activeItem ? (
            <div className="p-8 text-xs text-slate-400">Select a credential reference to inspect vault governance details.</div>
          ) : (
            <>
              <div className="px-5 py-4 border-b border-[#172338] flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs text-slate-400">{activeItem.vaultName} / {activeItem.credentialType}</div>
                  <h3 className="text-base font-semibold text-white mt-0.5 font-mono">{activeItem.accountName}</h3>
                  <div className="text-xs font-mono text-slate-400 mt-0.5">{activeItem.secretRef}</div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onInspect(activeItem)}
                    className="px-2.5 py-1.5 text-xs text-slate-300 hover:text-white border border-[#233452] rounded-lg cursor-pointer"
                  >
                    Details
                  </button>
                  <button
                    type="button"
                    disabled={!canManage}
                    title={canManage ? 'Edit credential policy' : permissionDeniedReason(currentOperator, 'vault:manage')}
                    onClick={() => openEdit(activeItem)}
                    className="px-2.5 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-100 rounded-lg inline-flex items-center gap-1 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    <Pencil size={12} /> Edit
                  </button>
                  <button
                    type="button"
                    disabled={!canRotate || busyId === activeItem.id}
                    title={canRotate ? 'Rotate secret immediately' : permissionDeniedReason(currentOperator, 'vault:rotate')}
                    onClick={() => handleRotate(activeItem)}
                    className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-100 rounded-lg inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    <RefreshCw size={13} /> Rotate Now
                  </button>
                  <button
                    type="button"
                    disabled={
                      !canCheckout ||
                      busyId === activeItem.id ||
                      Boolean(activeItem.checkedOutBy && activeItem.checkedOutBy !== currentOperator && !canRotate)
                    }
                    title={
                      activeItem.checkedOutBy && activeItem.checkedOutBy !== currentOperator && !canRotate
                        ? `Checkout prevented: exclusively locked by ${activeItem.checkedOutBy}`
                        : canCheckout
                        ? 'Checkout or check in gateway lease'
                        : permissionDeniedReason(currentOperator, 'vault:checkout')
                    }
                    onClick={() => handleCheckoutToggle(activeItem)}
                    className="px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    {activeItem.checkedOutBy
                      ? activeItem.checkedOutBy === currentOperator || canRotate
                        ? 'Check In Lease'
                        : 'Locked by Other'
                      : 'JIT Checkout'}
                  </button>
                </div>
              </div>

              <div className="px-5 py-3 border-b border-[#172338]">
                <TabStrip
                  active={detailTab}
                  onChange={setDetailTab}
                  tabs={[
                    { id: 'dashboard', label: 'Dashboard' },
                    { id: 'rotation', label: 'Rotation Policy' },
                    { id: 'permissions', label: 'Permissions' },
                    { id: 'logs', label: 'Audit Logs' },
                  ]}
                />
              </div>

              <div className="p-5 flex-1 overflow-y-auto space-y-4">
                {detailTab === 'dashboard' && (
                  <>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                      <div className="bg-[#0b111e] border border-[#172338] rounded-lg p-3">
                        <div className="text-[11px] text-slate-400">Owner Team</div>
                        <div className="text-xs font-medium text-slate-100 mt-1">{activeItem.owner}</div>
                      </div>
                      <div className="bg-[#0b111e] border border-[#172338] rounded-lg p-3">
                        <div className="text-[11px] text-slate-400">30-Day Checkouts</div>
                        <div className="text-sm font-mono tabular-nums font-semibold text-white mt-1">{activeItem.accessCount30d}</div>
                      </div>
                      <div className="bg-[#0b111e] border border-[#172338] rounded-lg p-3">
                        <div className="text-[11px] text-slate-400">Rotation Status</div>
                        <div className="mt-1"><StatusText status={activeItem.rotationStatus} /></div>
                      </div>
                      <div className="bg-[#0b111e] border border-[#172338] rounded-lg p-3">
                        <div className="text-[11px] text-slate-400">Exposure Scan</div>
                        <div className="mt-1"><StatusText status={activeItem.exposureDetected ? 'Critical' : 'Compliant'} /></div>
                      </div>
                    </div>

                    <div className="bg-[#0b111e] border border-[#172338] rounded-lg p-4">
                      <div className="text-xs font-semibold text-slate-200 mb-3">Active Check-out Lease</div>
                      {activeItem.checkedOutBy ? (
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="text-slate-200">
                            Checked out to <span className="font-mono text-blue-300">{activeItem.checkedOutBy}</span>
                          </span>
                          <span className="font-mono text-amber-400">Expires {activeItem.checkoutExpires}</span>
                        </div>
                      ) : (
                        <div className="text-xs text-slate-400">No active checkout. Credential sealed inside HashiCorp Vault KV/Dynamic engine.</div>
                      )}
                    </div>

                    <div className="bg-[#0b111e] border border-[#172338] rounded-lg p-4 text-xs space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="font-semibold text-slate-200">Stored Secret Representation</div>
                        <button
                          type="button"
                          disabled={busyId === activeItem.id}
                          onClick={() => void handleVerifyMasked(activeItem)}
                          className="px-2.5 py-1 text-[11px] font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
                        >
                          <ShieldCheck size={12} /> Audit-Logged Check
                        </button>
                      </div>
                      <div className="font-mono text-slate-400 bg-[#070b14] border border-[#172338] rounded-md px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                        <span>•••••••••••••••••••••••••••••• (Sealed)</span>
                        <span className="text-emerald-400 text-[11px]">AES-256-GCM · Vault Ref Only</span>
                      </div>
                      {verifyInfo && verifyInfo.secretRef === activeItem.secretRef && (
                        <div className="text-[11px] font-mono text-emerald-300 bg-emerald-950/35 border border-emerald-800/60 rounded-md px-3 py-2">
                          Integrity verified by {verifyInfo.checkedBy} · Envelope digest {verifyInfo.envelopeDigest}… · Audit event recorded
                        </div>
                      )}
                    </div>
                  </>
                )}

                {detailTab === 'rotation' && (
                  <div className="space-y-3 text-xs">
                    {[
                      { k: 'Policy', v: activeItem.rotationPolicy },
                      { k: 'Last Rotated', v: activeItem.lastRotated },
                      { k: 'Next Scheduled Rotation', v: activeItem.nextRotation },
                      { k: 'Fail-Safe Rule', v: 'Alert IS Security and block unsafe reuse on rotation failure' },
                      { k: 'DR Vault Replication', v: 'Enabled (dr-vault-02.dr.local, encrypted envelope)' },
                    ].map((row) => (
                      <div key={row.k} className="flex items-center justify-between py-2.5 border-b border-[#172338]">
                        <span className="text-slate-400">{row.k}</span>
                        <span className="text-slate-100 font-medium">{row.v}</span>
                      </div>
                    ))}
                  </div>
                )}

                {detailTab === 'permissions' && (
                  <div className="space-y-3 text-xs">
                    <div className="py-2.5 border-b border-[#172338] flex justify-between"><span className="text-slate-300">Gateway Broker Service</span><span className="text-emerald-400">JIT Inject Only</span></div>
                    <div className="py-2.5 border-b border-[#172338] flex justify-between"><span className="text-slate-300">PAM Security Administrator</span><span className="text-blue-400">Create / Edit / Rotate</span></div>
                    <div className="py-2.5 border-b border-[#172338] flex justify-between"><span className="text-slate-300">Approved Admin Role</span><span className="text-amber-400">Checkout via Ticket</span></div>
                    <div className="py-2.5 border-b border-[#172338] flex justify-between"><span className="text-slate-300">Internal Auditor</span><span className="text-slate-400">Read-Only Metadata</span></div>
                  </div>
                )}

                {detailTab === 'logs' && (
                  <div className="space-y-2.5 text-xs">
                    {[
                      { t: activeItem.lastRotated, e: 'Automated rotation completed & verified', actor: 'vault-engine' },
                      { t: '2h ago', e: `JIT secret reference lease evaluated for ${activeItem.targetHost}`, actor: 'pam-gateway-broker' },
                      { t: 'Yesterday', e: 'Exposure & secret-sprawl scan completed (0 repo leaks)', actor: 'vault-scanner' },
                    ].map((l, i) => (
                      <div key={i} className="bg-[#0b111e] border border-[#172338] rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-3">
                        <span className="text-slate-200">{l.e}</span>
                        <span className="text-[11px] font-mono text-slate-400 shrink-0">{l.actor} · {l.t}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </Panel>
      </div>

      <ModalShell
        open={formOpen}
        title={editingId ? 'Edit Credential Governance Policy' : 'Seal New Credential Reference'}
        subtitle="Only zero-exposure metadata and vault references are stored; plaintext secrets remain inside the vault engine."
        onClose={() => setFormOpen(false)}
      >
        <form onSubmit={handleSaveForm} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Vault Safe</span>
              <input required value={vaultName} onChange={(e) => setVaultName(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Account Name</span>
              <input required value={accountName} onChange={(e) => setAccountName(e.target.value)} placeholder="e.g. rtgs_ops_sudo" className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
          </div>
          <label className="block">
            <span className="text-slate-400 block mb-1">Target Hostname</span>
            <input required value={targetHost} onChange={(e) => setTargetHost(e.target.value)} placeholder="e.g. rtgs-01.bank.local" className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Credential Type</span>
              <select value={credentialType} onChange={(e) => setCredentialType(e.target.value as VaultItem['credentialType'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                {CREDENTIAL_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Rotation Policy</span>
              <select value={rotationPolicy} onChange={(e) => setRotationPolicy(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                {ROTATION_POLICIES.map((p) => <option key={p} value={p}>{p}</option>)}
              </select>
            </label>
          </div>
          <label className="block">
            <span className="text-slate-400 block mb-1">Owner Team</span>
            <input required value={owner} onChange={(e) => setOwner(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
          </label>
          {editingId && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-center pt-1">
              <label className="block">
                <span className="text-slate-400 block mb-1">Rotation Status</span>
                <select value={rotationStatus} onChange={(e) => setRotationStatus(e.target.value as VaultItem['rotationStatus'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                  <option value="Compliant">Compliant</option>
                  <option value="Due Soon">Due Soon</option>
                  <option value="Failed">Failed</option>
                </select>
              </label>
              <label className="flex items-center gap-2 text-slate-300 mt-5 cursor-pointer">
                <input type="checkbox" checked={exposureDetected} onChange={(e) => setExposureDetected(e.target.checked)} className="accent-rose-500" />
                Flag exposure / reuse risk
              </label>
            </div>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setFormOpen(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">
              {editingId ? 'Save Changes' : 'Create Credential'}
            </button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
