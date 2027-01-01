import { useMemo, useState } from 'react';
import { FolderKey, KeyRound, Lock, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { Panel, StatusText, TabStrip } from '../components/ui';
import { apiFetch } from '../api';
import type { VaultItem } from '../types';

type DetailTab = 'dashboard' | 'rotation' | 'permissions' | 'logs';

export function VaultModule({
  items,
  onRefresh,
  onNotify,
}: {
  items: VaultItem[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const vaultNames = useMemo(() => ['All Vaults', ...Array.from(new Set(items.map((i) => i.vaultName)))], [items]);
  const [selectedVault, setSelectedVault] = useState('All Vaults');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string>(items[0]?.id ?? '');
  const [detailTab, setDetailTab] = useState<DetailTab>('dashboard');
  const [busyId, setBusyId] = useState<string | null>(null);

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

  async function handleRotate(item: VaultItem) {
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
  }

  async function handleCheckoutToggle(item: VaultItem) {
    setBusyId(item.id);
    try {
      await apiFetch(`/api/v1/vault/${item.id}/checkout`, { method: 'POST' });
      await onRefresh();
      onNotify(
        item.checkedOutBy
          ? `Checked in ${item.accountName}; gateway lease revoked.`
          : `Issued JIT gateway checkout for ${item.accountName}. Secret value remains hidden.`,
        'success',
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Checkout operation failed', 'error');
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="bg-[#111b2e] border border-[#1e2d48] rounded-lg px-4 py-2.5 flex items-center justify-between gap-3 text-xs text-slate-300">
        <span className="flex items-center gap-2">
          <Lock size={14} className="text-blue-400 shrink-0" />
          Zero-exposure policy: plaintext passwords and SSH private keys are never transmitted to the browser. Secrets are injected just-in-time by gateway brokers.
        </span>
        <span className="font-mono text-slate-400 shrink-0 tabular-nums">
          {items.filter((i) => i.rotationStatus === 'Compliant').length}/{items.length} compliant
        </span>
      </div>

      {/* 3-Pane Devolutions-inspired Vault Explorer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 min-h-[540px]">
        {/* Pane 1: Vaults list */}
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

        {/* Pane 2: Entry browser */}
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

        {/* Pane 3: Tabbed Vault Detail Pane */}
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
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busyId === activeItem.id}
                    onClick={() => handleRotate(activeItem)}
                    className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-100 rounded-lg inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                  >
                    <RefreshCw size={13} /> Rotate Now
                  </button>
                  <button
                    type="button"
                    disabled={busyId === activeItem.id}
                    onClick={() => handleCheckoutToggle(activeItem)}
                    className="px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer disabled:opacity-50"
                  >
                    {activeItem.checkedOutBy ? 'Check In Lease' : 'JIT Checkout'}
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

                    <div className="bg-[#0b111e] border border-[#172338] rounded-lg p-4 text-xs space-y-2">
                      <div className="font-semibold text-slate-200">Stored Secret Representation</div>
                      <div className="font-mono text-slate-400 bg-[#070b14] border border-[#172338] rounded-md px-3 py-2 flex items-center justify-between">
                        <span>•••••••••••••••••••••••••••••• (Sealed)</span>
                        <span className="text-emerald-400 text-[11px]">AES-256-GCM · Vault Ref Only</span>
                      </div>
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
                    <div className="py-2.5 border-b border-[#172338] flex justify-between"><span className="text-slate-300">PAM Security Administrator</span><span className="text-blue-400">Rotate / Manage Policy</span></div>
                    <div className="py-2.5 border-b border-[#172338] flex justify-between"><span className="text-slate-300">Approved Admin Role</span><span className="text-amber-400">Checkout via Ticket</span></div>
                    <div className="py-2.5 border-b border-[#172338] flex justify-between"><span className="text-slate-300">Browser / Standard Users</span><span className="text-rose-400">Plaintext Reveal Denied</span></div>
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
    </div>
  );
}
