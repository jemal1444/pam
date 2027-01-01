import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  BrainCircuit,
  Building2,
  ClipboardCheck,
  FileCheck2,
  KeyRound,
  MonitorPlay,
  Network,
  Plus,
  Search,
  Server,
  ShieldCheck,
  Users,
} from 'lucide-react';
import type {
  Asset,
  AuditEvent,
  ModuleId,
  NetworkChange,
  PamUser,
  RecordedSession,
  RequestRecord,
  RiskBehaviorRecord,
  VaultItem,
  VendorAccess,
} from '../types';

export type PaletteEntity =
  | { kind: 'module'; id: ModuleId }
  | { kind: 'asset'; item: Asset }
  | { kind: 'user'; item: PamUser }
  | { kind: 'vault'; item: VaultItem }
  | { kind: 'request'; item: RequestRecord }
  | { kind: 'session'; item: RecordedSession }
  | { kind: 'behavior'; item: RiskBehaviorRecord }
  | { kind: 'vendor'; item: VendorAccess }
  | { kind: 'network'; item: NetworkChange }
  | { kind: 'audit'; item: AuditEvent }
  | { kind: 'action'; action: 'new-jit' | 'export-pdf' | 'verify-chain' };

type PaletteRow = {
  key: string;
  group: string;
  label: string;
  meta: string;
  target: PaletteEntity;
  icon: typeof Server;
};

const MODULE_INDEX: ReadonlyArray<{ id: ModuleId; label: string; meta: string }> = [
  { id: 'overview', label: 'Enterprise Dashboard', meta: 'Overview · Posture, KPIs, telemetry' },
  { id: 'identity', label: 'Privileged Identity', meta: 'Access & Identity · Users, MFA, 14 roles' },
  { id: 'gateways', label: 'Jump Gateways', meta: 'Access & Identity · 9 protocols, clusters' },
  { id: 'vault', label: 'Credential Vault', meta: 'Access & Identity · Zero-exposure secrets' },
  { id: 'jit', label: 'JIT & Approvals', meta: 'Access & Identity · Maker-checker workflows' },
  { id: 'sessions', label: 'Session Recording', meta: 'Monitoring & AI · Terminal playback, WORM' },
  { id: 'intelligence', label: 'AI Intelligence', meta: 'Monitoring & AI · UEBA, insider risk, scorer' },
  { id: 'assets', label: 'Banking Assets', meta: 'Banking Profiles · 12 categories register' },
  { id: 'database', label: 'Database Access', meta: 'Banking Profiles · Oracle, MySQL, Postgres' },
  { id: 'network', label: 'Network & Security', meta: 'Banking Profiles · FortiGate, Cisco, diffs' },
  { id: 'swift', label: 'SWIFT Protection', meta: 'Banking Profiles · Alliance Access CSP' },
  { id: 'vendors', label: 'Vendor Access', meta: 'Banking Profiles · Third-party support windows' },
  { id: 'compliance', label: 'Compliance & Audit', meta: 'Governance & Ops · Hash-chain ledger, exports' },
  { id: 'siem', label: 'SIEM & Response', meta: 'Governance & Ops · Elastic, BESPM, playbooks' },
  { id: 'operations', label: 'Operations & HA', meta: 'Governance & Ops · HA/DR, R1–R7, local backup' },
];

export function CommandPalette({
  open,
  onClose,
  onSelect,
  assets,
  users,
  vaultItems,
  requests,
  sessions,
  behaviors,
  vendors,
  netChanges,
  auditEvents,
}: {
  open: boolean;
  onClose: () => void;
  onSelect: (target: PaletteEntity) => void;
  assets: Asset[];
  users: PamUser[];
  vaultItems: VaultItem[];
  requests: RequestRecord[];
  sessions: RecordedSession[];
  behaviors: RiskBehaviorRecord[];
  vendors: VendorAccess[];
  netChanges: NetworkChange[];
  auditEvents: AuditEvent[];
}) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const rows = useMemo<PaletteRow[]>(() => {
    const q = query.trim().toLowerCase();
    const list: PaletteRow[] = [];

    const quickActions: PaletteRow[] = [
      { key: 'act-new-jit', group: 'Quick Actions', label: 'New JIT Access Request', meta: 'Open maker-checker submission form', target: { kind: 'action', action: 'new-jit' }, icon: Plus },
      { key: 'act-pdf', group: 'Quick Actions', label: 'Export Printable PDF Compliance Report', meta: 'Audit ledger, KPIs & framework summary', target: { kind: 'action', action: 'export-pdf' }, icon: FileCheck2 },
      { key: 'act-verify', group: 'Quick Actions', label: 'Verify SHA-256 Audit Hash Chain', meta: 'Jump to Compliance & Audit verification', target: { kind: 'action', action: 'verify-chain' }, icon: ShieldCheck },
    ];
    list.push(...quickActions);

    MODULE_INDEX.forEach((m) => {
      list.push({
        key: `mod-${m.id}`,
        group: 'Modules (15)',
        label: m.label,
        meta: m.meta,
        target: { kind: 'module', id: m.id },
        icon: ArrowRight,
      });
    });

    assets.forEach((a) => {
      list.push({
        key: `ast-${a.id}`,
        group: 'Banking Assets',
        label: a.name,
        meta: `${a.hostname} · ${a.ip} · ${a.category} · ${a.environment}`,
        target: { kind: 'asset', item: a },
        icon: Server,
      });
    });

    requests.forEach((r) => {
      list.push({
        key: `req-${r.id}`,
        group: 'JIT Access Requests',
        label: `${r.assetName} (${r.ticketReference})`,
        meta: `${r.requester} · ${r.accessLevel} · ${r.status}`,
        target: { kind: 'request', item: r },
        icon: ClipboardCheck,
      });
    });

    vaultItems.forEach((v) => {
      list.push({
        key: `vlt-${v.id}`,
        group: 'Credential Vault',
        label: v.accountName,
        meta: `${v.vaultName} · ${v.targetHost} · ${v.rotationStatus}`,
        target: { kind: 'vault', item: v },
        icon: KeyRound,
      });
    });

    users.forEach((u) => {
      list.push({
        key: `usr-${u.id}`,
        group: 'Privileged Identities',
        label: u.fullName,
        meta: `${u.username} · ${u.roles.join(', ')} · ${u.status}`,
        target: { kind: 'user', item: u },
        icon: Users,
      });
    });

    sessions.forEach((s) => {
      list.push({
        key: `ses-${s.id}`,
        group: 'Recorded Sessions',
        label: `${s.id} · ${s.target}`,
        meta: `${s.user} · ${s.protocol} · ${s.status}`,
        target: { kind: 'session', item: s },
        icon: MonitorPlay,
      });
    });

    behaviors.forEach((b) => {
      list.push({
        key: `beh-${b.id}`,
        group: 'AI / UEBA Anomalies',
        label: `${b.user} — ${b.eventName}`,
        meta: `${b.resource} · Score ${b.anomalyScore} · ${b.severity}`,
        target: { kind: 'behavior', item: b },
        icon: BrainCircuit,
      });
    });

    vendors.forEach((v) => {
      list.push({
        key: `vnd-${v.id}`,
        group: 'Vendors',
        label: v.vendorOrg,
        meta: `${v.contactName} · ${v.contractRef} · ${v.status}`,
        target: { kind: 'vendor', item: v },
        icon: Building2,
      });
    });

    netChanges.forEach((n) => {
      list.push({
        key: `nc-${n.id}`,
        group: 'Network Changes',
        label: `${n.device} (${n.ticketRef})`,
        meta: `${n.vendor} · ${n.changeSummary} · ${n.approvalStatus}`,
        target: { kind: 'network', item: n },
        icon: Network,
      });
    });

    auditEvents.slice(0, 20).forEach((e) => {
      list.push({
        key: `aud-${e.eventId}`,
        group: 'Audit Events',
        label: `${e.eventType} — ${e.resourceId}`,
        meta: `${e.actor} · ${e.framework} · ${e.summary}`,
        target: { kind: 'audit', item: e },
        icon: FileCheck2,
      });
    });

    if (!q) {
      return list.slice(0, 26);
    }
    return list
      .filter((row) => row.label.toLowerCase().includes(q) || row.meta.toLowerCase().includes(q) || row.group.toLowerCase().includes(q))
      .slice(0, 32);
  }, [query, assets, users, vaultItems, requests, sessions, behaviors, vendors, netChanges, auditEvents]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIndex((prev) => Math.min(prev + 1, Math.max(rows.length - 1, 0)));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIndex((prev) => Math.max(prev - 1, 0));
      } else if (e.key === 'Enter' && rows[activeIndex]) {
        e.preventDefault();
        onSelect(rows[activeIndex].target);
        onClose();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, rows, activeIndex, onClose, onSelect]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-[11vh] px-4 bg-black/70 backdrop-blur-[2px] no-print">
      <div className="fixed inset-0" onClick={onClose} aria-hidden="true" />
      <div className="relative w-full max-w-2xl bg-[#0d1424] border border-[#26395c] rounded-xl shadow-2xl overflow-hidden">
        <div className="flex items-center gap-3 px-4 py-3 border-b border-[#1b2a44]">
          <Search size={16} className="text-slate-400 shrink-0" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search all 15 modules, assets, users, vault, JIT tickets, sessions, audit..."
            className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          <kbd className="hidden sm:inline-block font-mono text-[10px] text-slate-400 px-1.5 py-0.5 border border-[#233452] rounded">
            Esc
          </kbd>
        </div>

        <div className="max-h-[420px] overflow-y-auto divide-y divide-[#142036]">
          {rows.length === 0 ? (
            <div className="px-5 py-10 text-center text-xs text-slate-400">
              No matching modules or records found for &ldquo;{query}&rdquo;.
            </div>
          ) : (
            rows.map((row, idx) => {
              const Icon = row.icon;
              const selected = idx === activeIndex;
              return (
                <button
                  key={row.key}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    onSelect(row.target);
                    onClose();
                  }}
                  className={`w-full text-left px-4 py-2.5 flex items-center justify-between gap-3 transition-colors cursor-pointer ${
                    selected ? 'bg-[#1a2944] text-white' : 'text-slate-200 hover:bg-[#131e33]'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <Icon size={14} className={selected ? 'text-blue-400 shrink-0' : 'text-slate-500 shrink-0'} />
                    <div className="min-w-0">
                      <div className="text-xs font-medium truncate">{row.label}</div>
                      <div className="text-[11px] text-slate-400 truncate">{row.meta}</div>
                    </div>
                  </div>
                  <span className="text-[10px] text-slate-500 whitespace-nowrap shrink-0">
                    {row.group}
                  </span>
                </button>
              );
            })
          )}
        </div>

        <div className="px-4 py-2 border-t border-[#1b2a44] bg-[#0a101d] flex items-center justify-between text-[11px] text-slate-500">
          <span>Use ↑ ↓ to navigate · Enter to open</span>
          <span className="font-mono">{rows.length} results</span>
        </div>
      </div>
    </div>
  );
}
