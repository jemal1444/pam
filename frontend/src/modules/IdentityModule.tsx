import { useMemo, useState } from 'react';
import { Download, Pencil, Plus, Search, ShieldCheck, Trash2, Upload, UserCheck, UserX } from 'lucide-react';
import { KpiTile, ModalShell, Panel, PanelHeader, StatusText, TabStrip } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, getRolePermissions, permissionDeniedReason } from '../rbac';
import { BANKING_ROLES } from '../types';
import { downloadCsvFile, parseCsvObjects } from '../utils/csv';
import type { PamUser } from '../types';

type IdTab = 'users' | 'roles' | 'sso' | 'recertification';

const SAMPLE_USERS_CSV = [
  'fullName,username,email,department,branch,role,mfaMethod',
  'Kebede Alemu,kebede.net,kebede.alemu@bank.local,Network Security,HQ — Addis Ababa,Network Administrator,WebAuthn',
  'Meron Bekele,meron.dba,meron.bekele@bank.local,Database Ops,DC1 — Addis Ababa,Database Administrator,FIDO2 + TOTP',
].join('\n');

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
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [department, setDepartment] = useState('Core Banking');
  const [branch, setBranch] = useState('HQ — Addis Ababa');
  const [role, setRole] = useState('CBS Administrator');
  const [mfaMethod, setMfaMethod] = useState<PamUser['mfaMethod']>('WebAuthn');
  const [status, setStatus] = useState<PamUser['status']>('Active');
  const [passphrase, setPassphrase] = useState('');

  const [importOpen, setImportOpen] = useState(false);
  const [csvText, setCsvText] = useState(SAMPLE_USERS_CSV);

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

  const parsedImport = useMemo(() => parseCsvObjects(csvText), [csvText]);
  const allSelected = filtered.length > 0 && filtered.every((u) => selectedIds.has(u.id));

  function toggleSelectAll() {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allSelected) filtered.forEach((u) => next.delete(u.id));
      else filtered.forEach((u) => next.add(u.id));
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
    setFullName('');
    setUsername('');
    setEmail('');
    setDepartment('Core Banking');
    setBranch('HQ — Addis Ababa');
    setRole('System Administrator');
    setMfaMethod('WebAuthn');
    setStatus('Active');
    setPassphrase('');
    setFormOpen(true);
  }

  function openEditModal(u: PamUser) {
    setEditingId(u.id);
    setFullName(u.fullName);
    setUsername(u.username);
    setEmail(u.email);
    setDepartment(u.department);
    setBranch(u.branch);
    setRole(u.roles[0] || 'Access Requester');
    setMfaMethod(u.mfaMethod);
    setStatus(u.status);
    setPassphrase('');
    setFormOpen(true);
  }

  async function handleSaveUser(e: React.FormEvent) {
    e.preventDefault();
    try {
      if (editingId) {
        await apiFetch(`/api/v1/users/${editingId}`, {
          method: 'PUT',
          body: JSON.stringify({
            fullName,
            email,
            department,
            branch,
            roles: [role],
            mfaMethod,
            status,
            ...(passphrase.trim().length >= 6 ? { passphrase: passphrase.trim() } : {}),
          }),
        });
        onNotify(`Updated RBAC user ${username}.`, 'success');
      } else {
        await apiFetch('/api/v1/users', {
          method: 'POST',
          body: JSON.stringify({
            fullName,
            username,
            email,
            department,
            branch,
            roles: [role],
            mfaMethod,
            passphrase: passphrase.trim(),
          }),
        });
        onNotify(`Created RBAC user ${username} (${role}). They can now sign in with their credentials.`, 'success');
      }
      setFormOpen(false);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to save user', 'error');
    }
  }

  async function handleDeleteUser(user: PamUser) {
    try {
      await apiFetch(`/api/v1/users/${user.id}`, { method: 'DELETE' });
      await onRefresh();
      onNotify(`Deleted RBAC user ${user.username}.`, 'info');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to delete user', 'error');
    }
  }

  async function handleStatusChange(user: PamUser, nextStatus: PamUser['status']) {
    try {
      await apiFetch(`/api/v1/users/${user.id}/status`, {
        method: 'POST',
        body: JSON.stringify({ status: nextStatus }),
      });
      await onRefresh();
      onNotify(`Updated ${user.username} status to ${nextStatus}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Status update failed', 'error');
    }
  }

  async function handleBulkAction(payload: { status?: PamUser['status']; recertified?: boolean }, label: string) {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    try {
      const res = await apiFetch<{ updated: number }>('/api/v1/users/bulk-status', {
        method: 'POST',
        body: JSON.stringify({ ids, ...payload }),
      });
      setSelectedIds(new Set());
      await onRefresh();
      onNotify(`${label}: updated ${res.updated} identities.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Bulk update failed', 'error');
    }
  }

  function handleExportCsv(onlySelected: boolean) {
    const list = onlySelected ? users.filter((u) => selectedIds.has(u.id)) : filtered;
    downloadCsvFile(
      `bank-pam-identities-${new Date().toISOString().slice(0, 10)}.csv`,
      ['FullName', 'Username', 'Email', 'Department', 'Branch', 'Roles', 'MFA', 'Status', 'RiskScore', 'Recertified'],
      list.map((u) => [u.fullName, u.username, u.email, u.department, u.branch, u.roles.join(' | '), u.mfaMethod, u.status, u.riskScore, u.recertified ? 'Yes' : 'No']),
    );
    onNotify(`Exported ${list.length} identities to CSV.`, 'success');
  }

  async function handleImportCsv(e: React.FormEvent) {
    e.preventDefault();
    if (parsedImport.length === 0) return;
    try {
      const res = await apiFetch<{ importedCount: number }>('/api/v1/users/bulk-import', {
        method: 'POST',
        body: JSON.stringify({ rows: parsedImport }),
      });
      setImportOpen(false);
      await onRefresh();
      onNotify(`Imported ${res.importedCount} identities from CSV.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'CSV import failed', 'error');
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
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleExportCsv(false)}
            className="px-3 py-2 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-200 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Download size={13} /> Export CSV
          </button>
          <button
            type="button"
            disabled={!canManage}
            title={canManage ? 'Import identities via CSV' : permissionDeniedReason(currentOperator, 'users:manage')}
            onClick={() => setImportOpen(true)}
            className="px-3 py-2 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-100 rounded-lg inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <Upload size={13} /> Import CSV
          </button>
          <button
            type="button"
            disabled={!canManage}
            title={canManage ? 'Register privileged identity' : permissionDeniedReason(currentOperator, 'users:manage')}
            onClick={openCreateModal}
            className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <Plus size={14} /> New Identity
          </button>
        </div>
      </div>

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

          {selectedIds.size > 0 && (
            <div className="px-5 py-2.5 bg-[#121e35] border-b border-[#24395f] flex flex-wrap items-center justify-between gap-3 text-xs">
              <span className="text-blue-200 font-medium font-mono tabular-nums">{selectedIds.size} selected</span>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={!canManage}
                  onClick={() => handleBulkAction({ recertified: true }, 'Bulk recertify')}
                  className="px-2.5 py-1 bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-35"
                >
                  <ShieldCheck size={12} /> Certify Selected
                </button>
                <button
                  type="button"
                  disabled={!canManage}
                  onClick={() => handleBulkAction({ status: 'Disabled' }, 'Bulk disable')}
                  className="px-2.5 py-1 bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-md cursor-pointer disabled:opacity-35"
                >
                  Disable Selected
                </button>
                <button
                  type="button"
                  onClick={() => handleExportCsv(true)}
                  className="px-2.5 py-1 bg-[#1b2b4a] hover:bg-[#23375e] border border-[#2c4470] text-slate-200 rounded-md cursor-pointer"
                >
                  Export Selected
                </button>
                <button type="button" onClick={() => setSelectedIds(new Set())} className="px-2 py-1 text-slate-400 hover:text-white cursor-pointer">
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
                    <input type="checkbox" checked={allSelected} onChange={toggleSelectAll} className="accent-blue-500 cursor-pointer" aria-label="Select all users" />
                  </th>
                  <th className="py-2.5 px-3 font-medium">User</th>
                  <th className="py-2.5 px-3 font-medium">Department / Branch</th>
                  <th className="py-2.5 px-3 font-medium">Assigned Roles</th>
                  <th className="py-2.5 px-3 font-medium">Source & MFA</th>
                  <th className="py-2.5 px-3 font-medium text-right">Risk</th>
                  <th className="py-2.5 px-3 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#172338]">
                {filtered.map((user) => (
                  <tr key={user.id} onClick={() => onInspect(user)} className="hover:bg-[#131d30] cursor-pointer">
                    <td className="py-3 pl-4 pr-2" onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" checked={selectedIds.has(user.id)} onChange={() => toggleSelect(user.id)} className="accent-blue-500 cursor-pointer" aria-label={`Select ${user.username}`} />
                    </td>
                    <td className="py-3 px-3">
                      <div className="font-medium text-slate-100">{user.fullName}</div>
                      <div className="text-[11px] font-mono text-slate-400">{user.username} · {user.email}</div>
                    </td>
                    <td className="py-3 px-3">
                      <div className="text-slate-200">{user.department}</div>
                      <div className="text-[11px] text-slate-400">{user.branch}</div>
                    </td>
                    <td className="py-3 px-3 text-slate-300 max-w-[200px]">{user.roles.join(' · ')}</td>
                    <td className="py-3 px-3">
                      <div className="text-slate-300">{user.source}</div>
                      <div className={`text-[11px] ${user.mfaMethod === 'Bypass Risk' ? 'text-rose-400 font-medium' : 'text-slate-400'}`}>{user.mfaMethod}</div>
                    </td>
                    <td className={`py-3 px-3 text-right font-mono tabular-nums font-semibold ${user.riskScore >= 75 ? 'text-rose-400' : user.riskScore >= 45 ? 'text-amber-400' : 'text-emerald-400'}`}>{user.riskScore}</td>
                    <td className="py-3 px-3"><StatusText status={user.status} /></td>
                    <td className="py-3 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          disabled={!canManage}
                          title={canManage ? 'Edit identity' : permissionDeniedReason(currentOperator, 'users:manage')}
                          onClick={() => openEditModal(user)}
                          className="p-1.5 text-slate-300 hover:text-white bg-[#131d33] border border-[#223354] rounded-md cursor-pointer disabled:opacity-35"
                        >
                          <Pencil size={12} />
                        </button>
                        {user.username.toLowerCase() !== 'admin' && (
                          user.status === 'Active' ? (
                            <button
                              type="button"
                              disabled={!canManage}
                              title={canManage ? 'Disable identity' : permissionDeniedReason(currentOperator, 'users:manage')}
                              onClick={() => handleStatusChange(user, 'Disabled')}
                              className="text-xs text-rose-400 hover:text-rose-300 disabled:opacity-35 inline-flex items-center gap-1 cursor-pointer"
                            >
                              <UserX size={13} /> Disable
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={!canManage}
                              title={canManage ? 'Activate identity' : permissionDeniedReason(currentOperator, 'users:manage')}
                              onClick={() => handleStatusChange(user, 'Active')}
                              className="text-xs text-emerald-400 hover:text-emerald-300 disabled:opacity-35 inline-flex items-center gap-1 cursor-pointer"
                            >
                              <UserCheck size={13} /> Activate
                            </button>
                          )
                        )}
                        {user.username.toLowerCase() !== 'admin' && canManage && (
                          <button
                            type="button"
                            title="Delete RBAC user"
                            onClick={() => void handleDeleteUser(user)}
                            className="p-1.5 text-slate-500 hover:text-rose-400 rounded-md cursor-pointer"
                            aria-label={`Delete ${user.username}`}
                          >
                            <Trash2 size={12} />
                          </button>
                        )}
                      </div>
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
          <PanelHeader title="14 Banking PAM Roles & Separation of Duties" subtitle="Only the bootstrap admin account starts assigned. Create all other users with least-privilege RBAC roles." />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Role Name</th>
                  <th className="py-2.5 px-4 font-medium">Primary Responsibility</th>
                  <th className="py-2.5 px-4 font-medium">Granted Permissions</th>
                  <th className="py-2.5 px-4 font-medium">Separation of Duties Constraint</th>
                  <th className="py-2.5 px-4 font-medium text-right">Assigned</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#172338]">
                {BANKING_ROLES.map((r) => {
                  const assignedCount = users.filter((u) => u.roles.includes(r.role)).length;
                  const perms = getRolePermissions(r.role);
                  return (
                    <tr key={r.role} className="hover:bg-[#131d30]">
                      <td className="py-3 px-4 font-medium text-slate-100 whitespace-nowrap">{r.role}</td>
                      <td className="py-3 px-4 text-slate-300">{r.scope}</td>
                      <td className="py-3 px-4 font-mono text-[11px] text-cyan-300">{perms.length} perm(s)</td>
                      <td className="py-3 px-4 text-amber-300/90">{r.sod}</td>
                      <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-200">{assignedCount}</td>
                    </tr>
                  );
                })}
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
                      className="px-3 py-1.5 text-xs bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-700 text-emerald-300 rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-35"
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

      {/* Create / Edit Identity Modal */}
      <ModalShell
        open={formOpen}
        title={editingId ? 'Edit Privileged Identity' : 'Register Privileged Identity'}
        subtitle="Provisions or updates identity record and records an immutable audit event."
        onClose={() => setFormOpen(false)}
      >
        <form onSubmit={handleSaveUser} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Full Name</span>
              <input required value={fullName} onChange={(e) => setFullName(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Username</span>
              <input required disabled={Boolean(editingId)} value={username} onChange={(e) => setUsername(e.target.value)} placeholder="e.g. kebede.net" className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono disabled:opacity-60" />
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
              <select value={mfaMethod} onChange={(e) => setMfaMethod(e.target.value as PamUser['mfaMethod'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                <option value="WebAuthn">WebAuthn</option>
                <option value="FIDO2 + TOTP">FIDO2 + TOTP</option>
                <option value="TOTP">TOTP</option>
                {editingId && <option value="Bypass Risk">Bypass Risk</option>}
              </select>
            </label>
          </div>
          <label className="block">
            <span className="text-slate-400 block mb-1">
              {editingId ? 'Reset Passphrase (optional, min 6 chars)' : 'Initial Sign-In Passphrase (min 6 chars)'}
            </span>
            <input
              type="password"
              required={!editingId}
              minLength={6}
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={editingId ? 'Leave blank to keep existing passphrase' : 'Set temporary password for first login'}
              className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100"
            />
          </label>
          {editingId && (
            <label className="block">
              <span className="text-slate-400 block mb-1">Lifecycle Status</span>
              <select value={status} onChange={(e) => setStatus(e.target.value as PamUser['status'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
                <option value="Active">Active</option>
                <option value="Dormant">Dormant</option>
                <option value="Temporary">Temporary</option>
                <option value="Disabled">Disabled</option>
              </select>
            </label>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setFormOpen(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">
              {editingId ? 'Save Changes' : 'Create Identity'}
            </button>
          </div>
        </form>
      </ModalShell>

      {/* CSV Bulk Import Modal */}
      <ModalShell
        open={importOpen}
        title="Bulk Import Privileged Identities (CSV)"
        subtitle="Upload a CSV file or paste rows below. Required columns: fullName, username, email."
        onClose={() => setImportOpen(false)}
      >
        <form onSubmit={handleImportCsv} className="space-y-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <input
              type="file"
              accept=".csv,text/csv"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) file.text().then(setCsvText).catch(() => onNotify('Could not read CSV file.', 'error'));
              }}
              className="text-[11px] text-slate-300 file:mr-2.5 file:px-2.5 file:py-1.5 file:rounded-md file:border file:border-[#243657] file:bg-[#131d33] file:text-slate-200 file:cursor-pointer"
            />
            <button
              type="button"
              onClick={() =>
                downloadCsvFile(
                  'bank-pam-users-template.csv',
                  ['fullName', 'username', 'email', 'department', 'branch', 'role', 'mfaMethod'],
                  [['Kebede Alemu', 'kebede.net', 'kebede.alemu@bank.local', 'Network Security', 'HQ — Addis Ababa', 'Network Administrator', 'WebAuthn']],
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
              Import {parsedImport.length} Identities
            </button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
