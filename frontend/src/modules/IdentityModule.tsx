import { useState } from 'react';
import { Plus, Search, ShieldCheck, UserCheck, UserX } from 'lucide-react';
import { KpiTile, ModalShell, Panel, PanelHeader, StatusText, TabStrip } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import { BANKING_ROLES } from '../types';
import type { PamUser } from '../types';

type IdTab = 'users' | 'roles' | 'sso' | 'recertification';

export function IdentityModule({
  users,
  currentOperator,
  onInspect,
  onRefresh,
  onNotify,
}: {
  users: PamUser[];
  currentOperator: string;
  onInspect: (user: PamUser) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const canManage = canPerform(currentOperator, 'users:manage');
  const [tab, setTab] = useState<IdTab>('users');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [openCreate, setOpenCreate] = useState(false);

  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [department, setDepartment] = useState('Core Banking');
  const [branch, setBranch] = useState('HQ — Addis Ababa');
  const [role, setRole] = useState('CBS Administrator');
  const [mfaMethod, setMfaMethod] = useState<'WebAuthn' | 'TOTP' | 'FIDO2 + TOTP'>('WebAuthn');

  const filtered = users.filter((u) => {
    const q = search.toLowerCase();
    const matchText =
      u.fullName.toLowerCase().includes(q) ||
      u.username.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q) ||
      u.department.toLowerCase().includes(q);
    const matchStatus = statusFilter === 'ALL' || u.status.toUpperCase() === statusFilter;
    return matchText && matchStatus;
  });

  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiFetch('/api/v1/users', {
        method: 'POST',
        body: JSON.stringify({
          fullName,
          username,
          email,
          department,
          branch,
          roles: [role, 'Access Requester'],
          mfaMethod,
        }),
      });
      setOpenCreate(false);
      setFullName('');
      setUsername('');
      setEmail('');
      await onRefresh();
      onNotify(`Provisioned privileged identity ${username}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to create user', 'error');
    }
  }

  async function handleStatusChange(user: PamUser, status: PamUser['status']) {
    try {
      await apiFetch(`/api/v1/users/${user.id}/status`, {
        method: 'POST',
        body: JSON.stringify({ status }),
      });
      await onRefresh();
      onNotify(`Updated ${user.username} status to ${status}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Status update failed', 'error');
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabStrip
          active={tab}
          onChange={setTab}
          tabs={[
            { id: 'users', label: 'Users', count: users.length },
            { id: 'roles', label: 'Banking Roles', count: BANKING_ROLES.length },
            { id: 'sso', label: 'SSO & MFA' },
            { id: 'recertification', label: 'Recertification', count: users.filter((u) => !u.recertified).length },
          ]}
        />
        <button
          type="button"
          disabled={!canManage}
          title={canManage ? 'Register privileged identity' : permissionDeniedReason(currentOperator, 'users:manage')}
          onClick={() => setOpenCreate(true)}
          className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
        >
          <Plus size={14} /> New Identity
        </button>
      </div>

      {/* KPI Strip (MaestroHub-inspired) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <KpiTile label="Total Privileged Users" value={users.length} meta={`${users.filter((u) => u.status === 'Active').length} active accounts`} />
        <KpiTile label="Dormant Accounts" value={users.filter((u) => u.status === 'Dormant').length} meta="90+ days inactive" tone="warn" />
        <KpiTile label="MFA Bypass Risk" value={users.filter((u) => u.mfaMethod === 'Bypass Risk').length} meta="Requires immediate remediation" tone="critical" />
        <KpiTile label="Banking Roles Defined" value={BANKING_ROLES.length} meta="Separation of duties enforced" tone="accent" />
      </div>

      {tab === 'users' && (
        <Panel>
          <div className="px-5 py-3.5 border-b border-[#172338] flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[220px] max-w-sm">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search users, email, department..."
                className="w-full pl-9 pr-3 py-1.5 text-xs bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-3 py-1.5 text-xs bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-200 focus:outline-none focus:border-blue-500"
            >
              <option value="ALL">All Statuses</option>
              <option value="ACTIVE">Active</option>
              <option value="DORMANT">Dormant</option>
              <option value="TEMPORARY">Temporary</option>
              <option value="DISABLED">Disabled</option>
            </select>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">User</th>
                  <th className="py-2.5 px-4 font-medium">Department / Branch</th>
                  <th className="py-2.5 px-4 font-medium">Assigned Roles</th>
                  <th className="py-2.5 px-4 font-medium">Source & MFA</th>
                  <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#172338]">
                {filtered.map((user) => (
                  <tr key={user.id} onClick={() => onInspect(user)} className="hover:bg-[#131d30] cursor-pointer">
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-100">{user.fullName}</div>
                      <div className="text-[11px] font-mono text-slate-400">{user.username} · {user.email}</div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="text-slate-200">{user.department}</div>
                      <div className="text-[11px] text-slate-400">{user.branch}</div>
                    </td>
                    <td className="py-3 px-4 text-slate-300 max-w-[220px]">
                      {user.roles.join(' · ')}
                    </td>
                    <td className="py-3 px-4">
                      <div className="text-slate-300">{user.source}</div>
                      <div className={`text-[11px] ${user.mfaMethod === 'Bypass Risk' ? 'text-rose-400 font-medium' : 'text-slate-400'}`}>
                        {user.mfaMethod}
                      </div>
                    </td>
                    <td className={`py-3 px-4 text-right font-mono tabular-nums font-semibold ${user.riskScore >= 75 ? 'text-rose-400' : user.riskScore >= 45 ? 'text-amber-400' : 'text-emerald-400'}`}>
                      {user.riskScore}
                    </td>
                    <td className="py-3 px-4"><StatusText status={user.status} /></td>
                    <td className="py-3 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      {user.status === 'Active' ? (
                        <button
                          type="button"
                          disabled={!canManage}
                          title={canManage ? 'Disable identity' : permissionDeniedReason(currentOperator, 'users:manage')}
                          onClick={() => handleStatusChange(user, 'Disabled')}
                          className="text-xs text-rose-400 hover:text-rose-300 disabled:opacity-35 disabled:cursor-not-allowed inline-flex items-center gap-1 cursor-pointer"
                        >
                          <UserX size={13} /> Disable
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={!canManage}
                          title={canManage ? 'Activate identity' : permissionDeniedReason(currentOperator, 'users:manage')}
                          onClick={() => handleStatusChange(user, 'Active')}
                          className="text-xs text-emerald-400 hover:text-emerald-300 disabled:opacity-35 disabled:cursor-not-allowed inline-flex items-center gap-1 cursor-pointer"
                        >
                          <UserCheck size={13} /> Activate
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {tab === 'roles' && (
        <Panel>
          <PanelHeader title="14 Banking PAM Roles & Separation of Duties" subtitle="No administrator automatically inherits conflicting maker-checker or audit responsibilities." />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Role Name</th>
                  <th className="py-2.5 px-4 font-medium">Primary Responsibility</th>
                  <th className="py-2.5 px-4 font-medium">Separation of Duties Constraint</th>
                  <th className="py-2.5 px-4 font-medium text-right">Assigned</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#172338]">
                {BANKING_ROLES.map((r) => (
                  <tr key={r.role} className="hover:bg-[#131d30]">
                    <td className="py-3 px-4 font-medium text-slate-100">{r.role}</td>
                    <td className="py-3 px-4 text-slate-300">{r.scope}</td>
                    <td className="py-3 px-4 text-amber-300/90">{r.sod}</td>
                    <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-200">{r.users}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {tab === 'sso' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {[
            { name: 'Active Directory / LDAPS', detail: 'ldaps://ad-dc01.bank.local:636 · Group & termination sync every 5m', status: 'Connected' },
            { name: 'Keycloak OIDC SSO', detail: 'https://sso-kc-prd.bank.local/realms/bank-pam · Short-lived JWTs', status: 'Connected' },
            { name: 'WebAuthn / FIDO2 Hardware Keys', detail: 'Mandatory for SWIFT Security Officers, Tier-0 & Break-Glass accounts', status: 'Active' },
            { name: 'TOTP Authenticator Fallback', detail: 'Time-based OTP policy enabled for approved non-SWIFT admin roles', status: 'Active' },
          ].map((item) => (
            <Panel key={item.name} className="p-5 flex items-start justify-between gap-4">
              <div>
                <div className="text-sm font-semibold text-slate-100">{item.name}</div>
                <div className="text-xs text-slate-400 mt-1">{item.detail}</div>
              </div>
              <StatusText status={item.status} />
            </Panel>
          ))}
        </div>
      )}

      {tab === 'recertification' && (
        <Panel>
          <PanelHeader title="Quarterly Privileged Access Recertification" subtitle="Dormant or uncertified identities are automatically flagged for suspension." />
          <div className="divide-y divide-[#172338]">
            {users.map((user) => (
              <div key={user.id} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-xs font-medium text-slate-100">{user.fullName} ({user.username})</div>
                  <div className="text-[11px] text-slate-400">Last login: {user.lastLogin} · {user.roles.join(', ')}</div>
                </div>
                <div className="flex items-center gap-4">
                  <StatusText status={user.recertified ? 'Compliant' : 'Attention'} />
                  {!user.recertified && (
                    <button
                      type="button"
                      disabled={!canManage}
                      title={canManage ? 'Certify privileged identity' : permissionDeniedReason(currentOperator, 'users:manage')}
                      onClick={() => handleStatusChange(user, 'Active')}
                      className="px-3 py-1.5 text-xs bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-700 text-emerald-300 rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                    >
                      <ShieldCheck size={13} /> Certify Now
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}

      <ModalShell open={openCreate} title="Register Privileged Identity" subtitle="Provisions identity record into Keycloak SSO & logs immutable audit event." onClose={() => setOpenCreate(false)}>
        <form onSubmit={handleCreateUser} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Full Name</span>
              <input required value={fullName} onChange={(e) => setFullName(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Username</span>
              <input required value={username} onChange={(e) => setUsername(e.target.value)} placeholder="e.g. kebede.net" className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
          </div>
          <label className="block">
            <span className="text-slate-400 block mb-1">Corporate Email</span>
            <input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Department</span>
              <input value={department} onChange={(e) => setDepartment(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Branch / Location</span>
              <input value={branch} onChange={(e) => setBranch(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Primary Banking Role</span>
              <select value={role} onChange={(e) => setRole(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                {BANKING_ROLES.map((r) => (
                  <option key={r.role} value={r.role}>{r.role}</option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">MFA Method</span>
              <select value={mfaMethod} onChange={(e) => setMfaMethod(e.target.value as 'WebAuthn' | 'TOTP' | 'FIDO2 + TOTP')} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                <option value="WebAuthn">WebAuthn</option>
                <option value="FIDO2 + TOTP">FIDO2 + TOTP</option>
                <option value="TOTP">TOTP</option>
              </select>
            </label>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setOpenCreate(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">Create Identity</button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
