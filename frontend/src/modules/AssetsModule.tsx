import { useMemo, useState } from 'react';
import { Plus, Search } from 'lucide-react';
import { KpiTile, ModalShell, Panel, StatusText } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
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
  const [openCreate, setOpenCreate] = useState(false);

  const [name, setName] = useState('');
  const [hostname, setHostname] = useState('');
  const [ip, setIp] = useState('10.10.30.15');
  const [newCategory, setNewCategory] = useState<Asset['category']>('Core Banking');
  const [protocol, setProtocol] = useState('SSH');
  const [environment, setEnvironment] = useState<Asset['environment']>('PROD');
  const [criticality, setCriticality] = useState<Asset['criticality']>('CRITICAL');
  const [ownerTeam, setOwnerTeam] = useState('Core Banking Ops');
  const [osVersion, setOsVersion] = useState('RHEL 9.4');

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

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiFetch('/api/v1/assets', {
        method: 'POST',
        body: JSON.stringify({
          name,
          hostname,
          ip,
          category: newCategory,
          protocol,
          environment,
          criticality,
          ownerTeam,
          osVersion,
        }),
      });
      setOpenCreate(false);
      setName('');
      setHostname('');
      await onRefresh();
      onNotify(`Registered asset ${name} in banking asset register.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Asset registration failed', 'error');
    }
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
            <div className="relative min-w-[210px] flex-1 max-w-xs">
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
          <button
            type="button"
            disabled={!canManage}
            title={canManage ? 'Register managed banking asset' : permissionDeniedReason(currentOperator, 'assets:manage')}
            onClick={() => setOpenCreate(true)}
            className="px-3.5 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Plus size={14} /> Register Asset
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
              <tr>
                <th className="py-2.5 px-4 font-medium">Asset</th>
                <th className="py-2.5 px-4 font-medium">Category</th>
                <th className="py-2.5 px-4 font-medium">Protocol / Env</th>
                <th className="py-2.5 px-4 font-medium">OS / EOL</th>
                <th className="py-2.5 px-4 font-medium">Criticality</th>
                <th className="py-2.5 px-4 font-medium text-right">Priv. Accts</th>
                <th className="py-2.5 px-4 font-medium">Compliance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#172338]">
              {filtered.map((a) => (
                <tr key={a.id} onClick={() => onInspect(a)} className="hover:bg-[#131d30] cursor-pointer">
                  <td className="py-3 px-4">
                    <div className="font-medium text-slate-100">{a.name}</div>
                    <div className="text-[11px] font-mono text-slate-400">{a.hostname} · {a.ip}</div>
                  </td>
                  <td className="py-3 px-4 text-slate-300">
                    <div>{a.category}</div>
                    <div className="text-[11px] text-slate-500">{a.ownerTeam}</div>
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-300">{a.protocol} · {a.environment}</td>
                  <td className="py-3 px-4">
                    <div className="text-slate-300">{a.osVersion}</div>
                    <div className="mt-0.5"><StatusText status={a.eolStatus} /></div>
                  </td>
                  <td className="py-3 px-4"><StatusText status={a.criticality} /></td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">{a.privilegedAccounts}</td>
                  <td className="py-3 px-4"><StatusText status={a.compliance} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <ModalShell open={openCreate} title="Register Managed Banking Asset" subtitle="Adds target to the PAM asset register and records an audit event." onClose={() => setOpenCreate(false)}>
        <form onSubmit={handleCreate} className="space-y-3.5 text-xs">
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
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setOpenCreate(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">Register Asset</button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
