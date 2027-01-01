import { useMemo, useState } from 'react';
import { CheckCircle2, Download, Pencil, Plus, Search, Trash2, Upload } from 'lucide-react';
import { KpiTile, ModalShell, Panel, StatusText } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import { downloadCsvFile, parseCsvObjects } from '../utils/csv';
import type { Asset } from '../types';

const CATEGORIES = [
  'All Categories',
  'Core Banking',
  'Digital Banking',
  'Payment Systems',
  'SWIFT',
  'Database',
  'Application',
  'Infrastructure',
  'Network',
  'Security',
  'Identity',
  'Container',
  'Third-Party',
] as const;

const SAMPLE_ASSET_CSV = [
  'name,hostname,ip,category,protocol,environment,criticality,ownerTeam,osVersion',
  'RTGS Gateway Node 02,rtgs-gw-02.bank.local,10.10.30.22,Payment Systems,SSH,PROD,CRITICAL,Payment Ops,RHEL 9.4',
  'ATM Switch UAT,atm-sw-uat-01.bank.local,10.20.14.8,Payment Systems,RDP,UAT,HIGH,Switch Engineering,Windows Server 2022',
].join('\n');

export function AssetsModule({
  assets,
  currentOperator,
  onInspect,
  onRefresh,
  onNotify,
}: {
  assets: Asset[];
  currentOperator: string;
  onInspect: (asset: Asset) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const canManage = canPerform(currentOperator, 'assets:manage');
  const [category, setCategory] = useState<string>('All Categories');
  const [envFilter, setEnvFilter] = useState<string>('ALL');
  const [search, setSearch] = useState('');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [hostname, setHostname] = useState('');
  const [ip, setIp] = useState('10.10.30.15');
  const [newCategory, setNewCategory] = useState<Asset['category']>('Core Banking');
  const [protocol, setProtocol] = useState('SSH');
  const [environment, setEnvironment] = useState<Asset['environment']>('PROD');
  const [criticality, setCriticality] = useState<Asset['criticality']>('CRITICAL');
  const [ownerTeam, setOwnerTeam] = useState('Core Banking Ops');
  const [osVersion, setOsVersion] = useState('RHEL 9.4');
  const [compliance, setCompliance] = useState<Asset['compliance']>('Compliant');
  const [eolStatus, setEolStatus] = useState<Asset['eolStatus']>('Supported');

  const [importOpen, setImportOpen] = useState(false);
  const [csvText, setCsvText] = useState(SAMPLE_ASSET_CSV);

  const filtered = useMemo(() => {
    const q = search.toLowerCase();
    return assets.filter((a) => {
      const mCat = category === 'All Categories' || a.category === category;
      const mEnv = envFilter === 'ALL' || a.environment === envFilter;
      const mTxt =
        a.name.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        a.ownerTeam.toLowerCase().includes(q) ||
        a.ip.includes(q);
      return mCat && mEnv && mTxt;
    });
  }, [assets, category, envFilter, search]);

  const parsedImport = useMemo(() => parseCsvObjects(csvText), [csvText]);

  const allSelected = filtered.length > 0 && filtered.every((a) => selectedIds.has(a.id));

  function toggleSelectAll() {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        filtered.forEach((a) => next.delete(a.id));
      } else {
        filtered.forEach((a) => next.add(a.id));
      }
      return next;
    });
  }

  function toggleSelect(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function openCreateModal() {
    setEditingId(null);
    setName('');
    setHostname('');
    setIp('10.10.30.15');
    setNewCategory('Core Banking');
    setProtocol('SSH');
    setEnvironment('PROD');
    setCriticality('CRITICAL');
    setOwnerTeam('Core Banking Ops');
    setOsVersion('RHEL 9.4');
    setCompliance('Compliant');
    setEolStatus('Supported');
    setFormOpen(true);
  }

  function openEditModal(a: Asset) {
    setEditingId(a.id);
    setName(a.name);
    setHostname(a.hostname);
    setIp(a.ip);
    setNewCategory(a.category);
    setProtocol(a.protocol);
    setEnvironment(a.environment);
    setCriticality(a.criticality);
    setOwnerTeam(a.ownerTeam);
    setOsVersion(a.osVersion);
    setCompliance(a.compliance);
    setEolStatus(a.eolStatus);
    setFormOpen(true);
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    const payload = {
      name,
      hostname,
      ip,
      category: newCategory,
      protocol,
      environment,
      criticality,
      ownerTeam,
      osVersion,
      compliance,
      eolStatus,
    };
    try {
      if (editingId) {
        await apiFetch(`/api/v1/assets/${editingId}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onNotify(`Updated asset ${name}.`, 'success');
      } else {
        await apiFetch('/api/v1/assets', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onNotify(`Registered asset ${name} in banking asset register.`, 'success');
      }
      setFormOpen(false);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Asset save failed', 'error');
    }
  }

  async function handleDelete(a: Asset) {
    try {
      await apiFetch(`/api/v1/assets/${a.id}`, { method: 'DELETE' });
      setSelectedIds((prev) => {
        const next = new Set(prev);
        next.delete(a.id);
        return next;
      });
      await onRefresh();
      onNotify(`Removed asset ${a.name}.`, 'info');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Delete failed', 'error');
    }
  }

  async function handleBulkCompliance(status: Asset['compliance']) {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    try {
      const res = await apiFetch<{ updated: number }>('/api/v1/assets/bulk-compliance', {
        method: 'POST',
        body: JSON.stringify({ ids, compliance: status }),
      });
      setSelectedIds(new Set());
      await onRefresh();
      onNotify(`Marked ${res.updated} selected assets as ${status}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Bulk update failed', 'error');
    }
  }

  function handleExportCsv(onlySelected: boolean) {
    const list = onlySelected ? assets.filter((a) => selectedIds.has(a.id)) : filtered;
    downloadCsvFile(
      `bank-pam-assets-${new Date().toISOString().slice(0, 10)}.csv`,
      ['Name', 'Hostname', 'IP', 'Category', 'Protocol', 'Environment', 'Criticality', 'OwnerTeam', 'OS', 'EOL', 'Compliance'],
      list.map((a) => [a.name, a.hostname, a.ip, a.category, a.protocol, a.environment, a.criticality, a.ownerTeam, a.osVersion, a.eolStatus, a.compliance]),
    );
    onNotify(`Exported ${list.length} assets to CSV.`, 'success');
  }

  async function handleImportCsv(e: React.FormEvent) {
    e.preventDefault();
    if (parsedImport.length === 0) {
      onNotify('Provide a CSV header row and at least one valid asset row.', 'error');
      return;
    }
    try {
      const res = await apiFetch<{ importedCount: number }>('/api/v1/assets/bulk-import', {
        method: 'POST',
        body: JSON.stringify({ rows: parsedImport }),
      });
      setImportOpen(false);
      await onRefresh();
      onNotify(`Imported ${res.importedCount} assets from CSV batch.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'CSV import failed', 'error');
    }
  }

  function handleFileSelected(file: File | null) {
    if (!file) return;
    file.text().then((text) => setCsvText(text)).catch(() => onNotify('Could not read CSV file.', 'error'));
  }

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <KpiTile label="Registered Assets" value={assets.length} meta="12 banking categories" />
        <KpiTile label="Critical Tier" value={assets.filter((a) => a.criticality === 'CRITICAL').length} meta="CBS, SWIFT, Core DB & FW" tone="accent" />
        <KpiTile label="Non-Compliant / Attention" value={assets.filter((a) => a.compliance !== 'Compliant').length} meta="Requires hardening review" tone="warn" />
        <KpiTile label="Unsupported / EOL OS" value={assets.filter((a) => a.eolStatus === 'Unsupported').length} meta="Upgrade scheduled" tone="critical" />
      </div>

      <Panel>
        <div className="px-5 py-3.5 border-b border-[#172338] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 flex-1">
            <div className="relative min-w-[200px] flex-1 max-w-xs">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search hostname, IP, team..."
                className="w-full pl-9 pr-3 py-1.5 text-xs bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="px-3 py-1.5 text-xs bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-200"
            >
              {CATEGORIES.map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </select>
            <select
              value={envFilter}
              onChange={(e) => setEnvFilter(e.target.value)}
              className="px-3 py-1.5 text-xs bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-200"
            >
              <option value="ALL">All Environments</option>
              <option value="PROD">PROD</option>
              <option value="UAT">UAT</option>
              <option value="DR">DR</option>
            </select>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => handleExportCsv(false)}
              className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-200 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Download size={13} /> Export CSV
            </button>
            <button
              type="button"
              disabled={!canManage}
              title={canManage ? 'Import banking assets from CSV' : permissionDeniedReason(currentOperator, 'assets:manage')}
              onClick={() => setImportOpen(true)}
              className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-100 rounded-lg inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Upload size={13} /> Import CSV
            </button>
            <button
              type="button"
              disabled={!canManage}
              title={canManage ? 'Register managed banking asset' : permissionDeniedReason(currentOperator, 'assets:manage')}
              onClick={openCreateModal}
              className="px-3.5 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Plus size={14} /> Register Asset
            </button>
          </div>
        </div>

        {/* Compact Contextual Bulk Action Rail */}
        {selectedIds.size > 0 && (
          <div className="px-5 py-2.5 bg-[#121e35] border-b border-[#24395f] flex flex-wrap items-center justify-between gap-3 text-xs">
            <span className="text-blue-200 font-medium font-mono tabular-nums">
              {selectedIds.size} selected
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={!canManage}
                onClick={() => handleBulkCompliance('Compliant')}
                className="px-2.5 py-1 bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-35"
              >
                <CheckCircle2 size={12} /> Mark Compliant
              </button>
              <button
                type="button"
                disabled={!canManage}
                onClick={() => handleBulkCompliance('Attention')}
                className="px-2.5 py-1 bg-amber-600/20 hover:bg-amber-600/35 border border-amber-700 text-amber-300 rounded-md cursor-pointer disabled:opacity-35"
              >
                Mark Attention
              </button>
              <button
                type="button"
                onClick={() => handleExportCsv(true)}
                className="px-2.5 py-1 bg-[#1b2b4a] hover:bg-[#23375e] border border-[#2c4470] text-slate-200 rounded-md cursor-pointer"
              >
                Export Selected
              </button>
              <button
                type="button"
                onClick={() => setSelectedIds(new Set())}
                className="px-2 py-1 text-slate-400 hover:text-white cursor-pointer"
              >
                Clear
              </button>
            </div>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
              <tr>
                <th className="py-2.5 pl-4 pr-2 w-8">
                  <input type="checkbox" checked={allSelected} onChange={toggleSelectAll} className="accent-blue-500 cursor-pointer" aria-label="Select all assets" />
                </th>
                <th className="py-2.5 px-3 font-medium">Asset</th>
                <th className="py-2.5 px-3 font-medium">Category</th>
                <th className="py-2.5 px-3 font-medium">Protocol / Env</th>
                <th className="py-2.5 px-3 font-medium">OS / EOL</th>
                <th className="py-2.5 px-3 font-medium">Criticality</th>
                <th className="py-2.5 px-3 font-medium text-right">Priv.</th>
                <th className="py-2.5 px-3 font-medium">Compliance</th>
                <th className="py-2.5 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#172338]">
              {filtered.map((a) => (
                <tr key={a.id} onClick={() => onInspect(a)} className="hover:bg-[#131d30] cursor-pointer">
                  <td className="py-3 pl-4 pr-2" onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      checked={selectedIds.has(a.id)}
                      onChange={() => toggleSelect(a.id)}
                      className="accent-blue-500 cursor-pointer"
                      aria-label={`Select ${a.name}`}
                    />
                  </td>
                  <td className="py-3 px-3">
                    <div className="font-medium text-slate-100">{a.name}</div>
                    <div className="text-[11px] font-mono text-slate-400">{a.hostname} · {a.ip}</div>
                  </td>
                  <td className="py-3 px-3 text-slate-300">
                    <div>{a.category}</div>
                    <div className="text-[11px] text-slate-500">{a.ownerTeam}</div>
                  </td>
                  <td className="py-3 px-3 font-mono text-slate-300 whitespace-nowrap">{a.protocol} · {a.environment}</td>
                  <td className="py-3 px-3">
                    <div className="text-slate-300">{a.osVersion}</div>
                    <div className="mt-0.5"><StatusText status={a.eolStatus} /></div>
                  </td>
                  <td className="py-3 px-3"><StatusText status={a.criticality} /></td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-200">{a.privilegedAccounts}</td>
                  <td className="py-3 px-3"><StatusText status={a.compliance} /></td>
                  <td className="py-3 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={!canManage}
                        title={canManage ? 'Edit asset' : permissionDeniedReason(currentOperator, 'assets:manage')}
                        onClick={() => openEditModal(a)}
                        className="p-1.5 text-slate-300 hover:text-white bg-[#131d33] border border-[#223354] rounded-md cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                      >
                        <Pencil size={12} />
                      </button>
                      <button
                        type="button"
                        disabled={!canManage}
                        title={canManage ? 'Delete asset' : permissionDeniedReason(currentOperator, 'assets:manage')}
                        onClick={() => handleDelete(a)}
                        className="p-1.5 text-rose-300 hover:text-rose-200 bg-rose-950/30 border border-rose-900/70 rounded-md cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Create / Edit Asset Modal */}
      <ModalShell
        open={formOpen}
        title={editingId ? 'Edit Managed Banking Asset' : 'Register Managed Banking Asset'}
        subtitle="Changes are logged to the tamper-evident SHA-256 audit ledger."
        onClose={() => setFormOpen(false)}
      >
        <form onSubmit={handleSave} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Asset Name</span>
              <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. RTGS Interface Server" className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Hostname / FQDN</span>
              <input required value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="rtgs-01.bank.local" className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Management IP</span>
              <input value={ip} onChange={(e) => setIp(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Category</span>
              <select value={newCategory} onChange={(e) => setNewCategory(e.target.value as Asset['category'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                {CATEGORIES.filter((c) => c !== 'All Categories').map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </label>
          </div>
          <div className="grid grid-cols-3 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Protocol</span>
              <select value={protocol} onChange={(e) => setProtocol(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                {['SSH', 'RDP', 'HTTPS', 'ORACLE', 'POSTGRES', 'MYSQL', 'KUBERNETES', 'POWERSHELL', 'NETWORK_CLI', 'SWIFT'].map((p) => (
                  <option key={p} value={p}>{p}</option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Environment</span>
              <select value={environment} onChange={(e) => setEnvironment(e.target.value as Asset['environment'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                <option value="PROD">PROD</option>
                <option value="UAT">UAT</option>
                <option value="DR">DR</option>
              </select>
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Criticality</span>
              <select value={criticality} onChange={(e) => setCriticality(e.target.value as Asset['criticality'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </label>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Owner Team</span>
              <input value={ownerTeam} onChange={(e) => setOwnerTeam(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">OS / Appliance Version</span>
              <input value={osVersion} onChange={(e) => setOsVersion(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
          </div>
          {editingId && (
            <div className="grid grid-cols-2 gap-3">
              <label className="block">
                <span className="text-slate-400 block mb-1">Compliance Status</span>
                <select value={compliance} onChange={(e) => setCompliance(e.target.value as Asset['compliance'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                  <option value="Compliant">Compliant</option>
                  <option value="Attention">Attention</option>
                  <option value="Non-Compliant">Non-Compliant</option>
                </select>
              </label>
              <label className="block">
                <span className="text-slate-400 block mb-1">EOL Status</span>
                <select value={eolStatus} onChange={(e) => setEolStatus(e.target.value as Asset['eolStatus'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                  <option value="Supported">Supported</option>
                  <option value="EOSL Soon">EOSL Soon</option>
                  <option value="Unsupported">Unsupported</option>
                </select>
              </label>
            </div>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setFormOpen(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">
              {editingId ? 'Save Changes' : 'Register Asset'}
            </button>
          </div>
        </form>
      </ModalShell>

      {/* CSV Bulk Import Modal */}
      <ModalShell
        open={importOpen}
        title="Bulk Import Banking Assets (CSV)"
        subtitle="Upload a CSV file or paste rows below. Required columns: name, hostname, protocol."
        onClose={() => setImportOpen(false)}
      >
        <form onSubmit={handleImportCsv} className="space-y-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <input
              type="file"
              accept=".csv,text/csv"
              onChange={(e) => handleFileSelected(e.target.files?.[0] ?? null)}
              className="text-[11px] text-slate-300 file:mr-2.5 file:px-2.5 file:py-1.5 file:rounded-md file:border file:border-[#243657] file:bg-[#131d33] file:text-slate-200 file:cursor-pointer"
            />
            <button
              type="button"
              onClick={() =>
                downloadCsvFile(
                  'bank-pam-assets-template.csv',
                  ['name', 'hostname', 'ip', 'category', 'protocol', 'environment', 'criticality', 'ownerTeam', 'osVersion'],
                  [['RTGS Node 02', 'rtgs-02.bank.local', '10.10.30.22', 'Payment Systems', 'SSH', 'PROD', 'CRITICAL', 'Payment Ops', 'RHEL 9.4']],
                )
              }
              className="text-blue-400 hover:text-blue-300 cursor-pointer"
            >
              Download Template
            </button>
          </div>
          <textarea
            rows={5}
            value={csvText}
            onChange={(e) => setCsvText(e.target.value)}
            className="w-full px-3 py-2 bg-[#070b14] border border-[#1e2d48] rounded-lg text-slate-100 font-mono text-[11px]"
          />
          <div className="text-[11px] text-slate-400">
            Preview: <span className="font-mono text-emerald-400">{parsedImport.length}</span> row(s) ready to import
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setImportOpen(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" disabled={parsedImport.length === 0} className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white rounded-lg cursor-pointer">
              Import {parsedImport.length} Assets
            </button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
