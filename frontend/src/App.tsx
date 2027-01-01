import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  BrainCircuit,
  Building2,
  ClipboardCheck,
  Clock,
  Database,
  FileCheck2,
  Globe,
  KeyRound,
  Landmark,
  LogOut,
  Menu,
  MonitorPlay,
  Network,
  Play,
  Plus,
  Radio,
  Search,
  Server,
  Shield,
  Users,
  X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { apiFetch, setApiOperator, setApiToken } from './api';
import { DetailDrawer, StatusText, ToastBanner } from './components/ui';
import { CommandPalette } from './components/CommandPalette';
import type { PaletteEntity } from './components/CommandPalette';
import { AlertCenter } from './components/AlertCenter';
import { SessionSimulatorModal } from './components/SessionSimulatorModal';
import { LoginScreen } from './components/LoginScreen';
import type { AuthSession } from './components/LoginScreen';
import { MfaStepUpModal } from './components/MfaStepUpModal';
import { canPerform, getOperatorRoles, OPERATOR_SUMMARIES, permissionDeniedReason } from './rbac';
import {
  clearLocalBackup,
  loadAckedAlerts,
  loadLocalBackup,
  saveAckedAlerts,
  saveLocalBackup,
} from './storage';
import type { StoredBackup } from './storage';
import { OverviewModule } from './modules/OverviewModule';
import { IdentityModule } from './modules/IdentityModule';
import { GatewayModule } from './modules/GatewayModule';
import { VaultModule } from './modules/VaultModule';
import { JitModule } from './modules/JitModule';
import { SessionRecordingModule } from './modules/SessionRecordingModule';
import { AiIntelligenceModule } from './modules/AiIntelligenceModule';
import { AssetsModule } from './modules/AssetsModule';
import {
  DatabaseAccessView,
  NetworkSecurityView,
  SwiftProtectionView,
  VendorAccessView,
} from './modules/BankingProfilesModule';
import {
  ComplianceAuditView,
  OperationsHaView,
  SiemResponseView,
} from './modules/GovernanceOpsModule';
import { OPERATOR_PRESETS } from './types';
import type {
  Asset,
  AuditEvent,
  ContainmentAction,
  DatabaseActivity,
  GatewayNode,
  ModuleId,
  NetworkChange,
  OverviewSnapshot,
  PamUser,
  RecordedSession,
  RecurringSchedule,
  RequestRecord,
  RiskBehaviorRecord,
  SiemConnector,
  VaultItem,
  VendorAccess,
} from './types';

type NavGroup = {
  heading: string;
  items: ReadonlyArray<{ id: ModuleId; label: string; icon: LucideIcon }>;
};

type DrawerEntity =
  | { kind: 'asset'; item: Asset }
  | { kind: 'user'; item: PamUser }
  | { kind: 'vault'; item: VaultItem }
  | { kind: 'request'; item: RequestRecord }
  | { kind: 'session'; item: RecordedSession }
  | { kind: 'behavior'; item: RiskBehaviorRecord }
  | { kind: 'database'; item: DatabaseActivity }
  | { kind: 'network'; item: NetworkChange }
  | { kind: 'vendor'; item: VendorAccess }
  | { kind: 'audit'; item: AuditEvent };

const NAV_GROUPS: ReadonlyArray<NavGroup> = [
  {
    heading: 'Overview',
    items: [{ id: 'overview', label: 'Enterprise Dashboard', icon: Activity }],
  },
  {
    heading: 'Access & Identity',
    items: [
      { id: 'identity', label: 'Privileged Identity', icon: Users },
      { id: 'gateways', label: 'Jump Gateways', icon: Globe },
      { id: 'vault', label: 'Credential Vault', icon: KeyRound },
      { id: 'jit', label: 'JIT & Approvals', icon: ClipboardCheck },
    ],
  },
  {
    heading: 'Monitoring & AI',
    items: [
      { id: 'sessions', label: 'Session Recording', icon: MonitorPlay },
      { id: 'intelligence', label: 'AI Intelligence', icon: BrainCircuit },
    ],
  },
  {
    heading: 'Banking Profiles',
    items: [
      { id: 'assets', label: 'Banking Assets', icon: Server },
      { id: 'database', label: 'Database Access', icon: Database },
      { id: 'network', label: 'Network & Security', icon: Network },
      { id: 'swift', label: 'SWIFT Protection', icon: Landmark },
      { id: 'vendors', label: 'Vendor Access', icon: Building2 },
    ],
  },
  {
    heading: 'Governance & Ops',
    items: [
      { id: 'compliance', label: 'Compliance & Audit', icon: FileCheck2 },
      { id: 'siem', label: 'SIEM & Response', icon: Radio },
      { id: 'operations', label: 'Operations & HA', icon: Shield },
    ],
  },
];

const MODULE_TITLES: Record<ModuleId, { title: string; subtitle: string }> = {
  overview: { title: 'Enterprise PAM Dashboard', subtitle: 'Central visibility across executive, IS security, infrastructure, SOC, and audit perspectives.' },
  identity: { title: 'Privileged Identity Management', subtitle: 'Directory sync, MFA enforcement, 14 banking roles, and access recertification.' },
  gateways: { title: 'Secure Jump Server & Gateway', subtitle: 'Brokered access policies across 9 protocols, cluster health, and reference architectures.' },
  vault: { title: 'Privileged Credential Vault', subtitle: 'Zero-exposure secret references, automated rotation, and JIT checkouts.' },
  jit: { title: 'Just-in-Time Access & Approvals', subtitle: 'Multi-level maker-checker approval chains with live timers and session launch.' },
  sessions: { title: 'Session Recording & Monitoring', subtitle: 'Full terminal playback, searchable command timelines, and forced termination.' },
  intelligence: { title: 'AI Privileged Access Intelligence', subtitle: 'UEBA behavior flags, insider risk scoring, and advisory threat evaluation.' },
  assets: { title: 'Banking Infrastructure & Assets', subtitle: 'Complete privileged asset register spanning all 12 banking categories.' },
  database: { title: 'Privileged Database Access', subtitle: 'Oracle, MySQL, and PostgreSQL monitoring with CBS financial boundary protection.' },
  network: { title: 'Network & Security Appliances', subtitle: 'FortiGate, FortiWeb, Cisco, and IPS configuration diffing and approval.' },
  swift: { title: 'SWIFT Privileged Protection', subtitle: 'Dedicated isolated Alliance Access security profile and CSP compliance controls.' },
  vendors: { title: 'Vendor & Third-Party Access', subtitle: 'Contract-bound external support access, IP allowlisting, and emergency revocation.' },
  compliance: { title: 'Compliance, Audit & Governance', subtitle: 'Cryptographically hash-chained audit ledger with PDF/Excel/CSV compliance exports.' },
  siem: { title: 'SIEM & Incident Response', subtitle: 'Elastic SIEM, BESPM/ITSM integrations, and human-governed containment playbooks.' },
  operations: { title: 'Operations, HA & DR', subtitle: 'Multi-node availability, certificate lifecycle, localStorage backup, and R1–R7 mapping.' },
};

const AUTH_STORAGE_KEY = 'bank-pam-auth-v1';

function formatTimer(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(mins).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
}

export default function App() {
  const [authSession, setAuthSession] = useState<AuthSession | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [logoutReason, setLogoutReason] = useState<string | null>(null);
  const [idleRemainingSec, setIdleRemainingSec] = useState(900);
  const lastActivityRef = useRef<number>(Date.now());
  const mfaVerifiedUntilRef = useRef<number>(0);
  const [mfaChallenge, setMfaChallenge] = useState<{ label: string; run: () => Promise<void> } | null>(null);

  const [active, setActive] = useState<ModuleId>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [operator, setOperator] = useState(OPERATOR_PRESETS[0].subject);
  const [apiConnected, setApiConnected] = useState<'Checking' | 'Connected' | 'Unavailable'>('Checking');
  const [openJitModalSignal, setOpenJitModalSignal] = useState(false);
  const [openPdfSignal, setOpenPdfSignal] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [drawerEntity, setDrawerEntity] = useState<DrawerEntity | null>(null);
  const [focusedSessionId, setFocusedSessionId] = useState<string | null>(null);
  const [activeSimSession, setActiveSimSession] = useState<RecordedSession | null>(null);
  const [activeSimGrant, setActiveSimGrant] = useState<RequestRecord | null>(null);
  const [backupUpdatedAt, setBackupUpdatedAt] = useState<string | null>(null);
  const [ackedAlerts, setAckedAlerts] = useState<Set<string>>(() => loadAckedAlerts());
  const restoreAttemptedRef = useRef(false);

  const [toast, setToast] = useState<{ message: string; tone: 'info' | 'success' | 'error' } | null>(null);

  const [overview, setOverview] = useState<OverviewSnapshot | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [users, setUsers] = useState<PamUser[]>([]);
  const [vaultItems, setVaultItems] = useState<VaultItem[]>([]);
  const [requests, setRequests] = useState<RequestRecord[]>([]);
  const [schedules, setSchedules] = useState<RecurringSchedule[]>([]);
  const [sessions, setSessions] = useState<RecordedSession[]>([]);
  const [behaviors, setBehaviors] = useState<RiskBehaviorRecord[]>([]);
  const [dbActivities, setDbActivities] = useState<DatabaseActivity[]>([]);
  const [netChanges, setNetChanges] = useState<NetworkChange[]>([]);
  const [vendors, setVendors] = useState<VendorAccess[]>([]);
  const [gateways, setGateways] = useState<GatewayNode[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [siemData, setSiemData] = useState<{ connectors: SiemConnector[]; containmentLog: ContainmentAction[] }>({
    connectors: [],
    containmentLog: [],
  });

  const notify = useCallback((message: string, tone: 'info' | 'success' | 'error' = 'info') => {
    setToast({ message, tone });
    window.setTimeout(() => {
      setToast((prev) => (prev?.message === message ? null : prev));
    }, 4500);
  }, []);

  const persistSnapshotToLocal = useCallback(async () => {
    try {
      const snap = await apiFetch<StoredBackup>('/api/v1/state/export');
      saveLocalBackup(snap);
      setBackupUpdatedAt(snap.updatedAt);
    } catch {
      // ignore backup failures silently
    }
  }, []);

  const loadAll = useCallback(async (syncBackup = true) => {
    try {
      if (!restoreAttemptedRef.current) {
        restoreAttemptedRef.current = true;
        const backup = loadLocalBackup();
        if (backup && backup.revision > 0) {
          try {
            const res = await apiFetch<{ restored: boolean }>('/api/v1/state/restore', {
              method: 'POST',
              body: JSON.stringify(backup),
            });
            if (res.restored) {
              notify('Restored previous workspace state from local browser backup.', 'info');
            }
          } catch {
            // keep fresh server state
          }
        }
      }

      const [ov, as, us, vt, rq, sc, se, bh, db, nc, vn, gw, au, sm] = await Promise.all([
        apiFetch<OverviewSnapshot>('/api/v1/overview'),
        apiFetch<Asset[]>('/api/v1/assets'),
        apiFetch<PamUser[]>('/api/v1/users'),
        apiFetch<VaultItem[]>('/api/v1/vault'),
        apiFetch<RequestRecord[]>('/api/v1/access-requests'),
        apiFetch<RecurringSchedule[]>('/api/v1/access-schedules'),
        apiFetch<RecordedSession[]>('/api/v1/sessions'),
        apiFetch<RiskBehaviorRecord[]>('/api/v1/intelligence/behaviors'),
        apiFetch<DatabaseActivity[]>('/api/v1/database-activity'),
        apiFetch<NetworkChange[]>('/api/v1/network-changes'),
        apiFetch<VendorAccess[]>('/api/v1/vendors'),
        apiFetch<GatewayNode[]>('/api/v1/gateways'),
        apiFetch<AuditEvent[]>('/api/v1/audit'),
        apiFetch<{ connectors: SiemConnector[]; containmentLog: ContainmentAction[] }>('/api/v1/siem'),
      ]);
      setOverview(ov);
      setAssets(as);
      setUsers(us);
      setVaultItems(vt);
      setRequests(rq);
      setSchedules(sc);
      setSessions(se);
      setBehaviors(bh);
      setDbActivities(db);
      setNetChanges(nc);
      setVendors(vn);
      setGateways(gw);
      setAuditEvents(au);
      setSiemData(sm);
      setApiConnected('Connected');
      if (syncBackup) {
        void persistSnapshotToLocal();
      }
    } catch {
      setApiConnected('Unavailable');
    }
  }, [notify, persistSnapshotToLocal]);

  const clearAuthClientState = useCallback((reason: string | null) => {
    try {
      sessionStorage.removeItem(AUTH_STORAGE_KEY);
    } catch {
      // ignore storage errors
    }
    setApiToken(null);
    setAuthSession(null);
    setMfaChallenge(null);
    mfaVerifiedUntilRef.current = 0;
    setDrawerEntity(null);
    setPaletteOpen(false);
    setActiveSimSession(null);
    setActiveSimGrant(null);
    setMobileMenuOpen(false);
    setLogoutReason(reason);
  }, []);

  const handleSignOut = useCallback(async (reason: string | null = null) => {
    try {
      await apiFetch('/api/v1/auth/logout', { method: 'POST' });
    } catch {
      // token may already be expired/revoked
    }
    clearAuthClientState(reason);
  }, [clearAuthClientState]);

  const handleAuthenticated = useCallback((session: AuthSession) => {
    setApiToken(session.token);
    setApiOperator(session.subject);
    setOperator(session.subject);
    setAuthSession(session);
    setLogoutReason(null);
    const timeoutSec = Math.max(60, session.timeoutSeconds || 900);
    lastActivityRef.current = Date.now();
    setIdleRemainingSec(timeoutSec);
    mfaVerifiedUntilRef.current = 0;
    try {
      sessionStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(session));
    } catch {
      // ignore storage errors
    }
    notify(`Signed in as ${session.subject} (${session.roles.join(', ')}).`, 'success');
    void loadAll(true);
  }, [loadAll, notify]);

  // Restore session from sessionStorage and validate token with server on boot
  useEffect(() => {
    let cancelled = false;
    async function restoreAuth() {
      try {
        const raw = sessionStorage.getItem(AUTH_STORAGE_KEY);
        if (!raw) {
          if (!cancelled) setAuthChecking(false);
          return;
        }
        const saved = JSON.parse(raw) as AuthSession;
        if (!saved?.token || !saved?.subject) {
          sessionStorage.removeItem(AUTH_STORAGE_KEY);
          if (!cancelled) setAuthChecking(false);
          return;
        }
        setApiToken(saved.token);
        setApiOperator(saved.subject);
        const verified = await apiFetch<{
          subject: string;
          roles: string[];
          expiresAt: string;
          timeoutSeconds: number;
          mfaMethod?: 'TOTP' | 'WebAuthn';
        }>('/api/v1/auth/me');
        if (cancelled) return;
        const merged: AuthSession = {
          token: saved.token,
          subject: verified.subject,
          roles: verified.roles,
          expiresAt: verified.expiresAt,
          timeoutSeconds: verified.timeoutSeconds || saved.timeoutSeconds || 900,
          mfaMethod: verified.mfaMethod || saved.mfaMethod || 'TOTP',
        };
        setOperator(merged.subject);
        setAuthSession(merged);
        lastActivityRef.current = Date.now();
        setIdleRemainingSec(Math.max(60, merged.timeoutSeconds));
        void loadAll(true);
      } catch {
        try {
          sessionStorage.removeItem(AUTH_STORAGE_KEY);
        } catch {
          // ignore
        }
        setApiToken(null);
        if (!cancelled) {
          setLogoutReason('Your previous session expired. Please sign in again.');
        }
      } finally {
        if (!cancelled) setAuthChecking(false);
      }
    }
    void restoreAuth();
    return () => {
      cancelled = true;
    };
  }, [loadAll]);

  // Track user activity and enforce idle session timeout while signed in
  useEffect(() => {
    if (!authSession) return;
    const timeoutSec = Math.max(60, authSession.timeoutSeconds || 900);
    const resetActivity = () => {
      lastActivityRef.current = Date.now();
    };
    window.addEventListener('pointerdown', resetActivity, { passive: true });
    window.addEventListener('keydown', resetActivity, { passive: true });
    window.addEventListener('scroll', resetActivity, { passive: true });

    const interval = window.setInterval(() => {
      const elapsedSec = Math.floor((Date.now() - lastActivityRef.current) / 1000);
      const tokenRemainingSec = Math.floor((new Date(authSession.expiresAt).getTime() - Date.now()) / 1000);
      const remaining = Math.min(timeoutSec - elapsedSec, tokenRemainingSec);
      setIdleRemainingSec(Math.max(0, remaining));
      if (remaining <= 0) {
        void handleSignOut('Session locked due to inactivity.');
      }
    }, 1000);

    return () => {
      window.removeEventListener('pointerdown', resetActivity);
      window.removeEventListener('keydown', resetActivity);
      window.removeEventListener('scroll', resetActivity);
      window.clearInterval(interval);
    };
  }, [authSession, handleSignOut]);

  const requireMfa = useCallback(
    (actionLabel: string, callback: () => Promise<void>) => {
      if (Date.now() < mfaVerifiedUntilRef.current) {
        void callback();
        return;
      }
      setMfaChallenge({ label: actionLabel, run: callback });
    },
    [],
  );

  // Global Cmd+K / Ctrl+K shortcut & Escape close for drawer
  useEffect(() => {
    if (!authSession) return;
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      } else if (e.key === 'Escape' && drawerEntity && !paletteOpen) {
        setDrawerEntity(null);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [authSession, drawerEntity, paletteOpen]);

  function handleNavigate(mod: ModuleId) {
    setActive(mod);
    setMobileMenuOpen(false);
  }

  function handleAcknowledgeAlert(id: string) {
    setAckedAlerts((prev) => {
      const next = new Set(prev);
      next.add(id);
      saveAckedAlerts(next);
      return next;
    });
  }

  function handleAcknowledgeAll(ids: string[]) {
    setAckedAlerts((prev) => {
      const next = new Set(prev);
      ids.forEach((id) => next.add(id));
      saveAckedAlerts(next);
      return next;
    });
  }

  function handlePaletteSelect(target: PaletteEntity) {
    switch (target.kind) {
      case 'module':
        handleNavigate(target.id);
        break;
      case 'action':
        if (target.action === 'new-jit') {
          setActive('jit');
          setOpenJitModalSignal(true);
        } else if (target.action === 'export-pdf') {
          setActive('compliance');
          setOpenPdfSignal(true);
        } else if (target.action === 'verify-chain') {
          setActive('compliance');
        }
        break;
      case 'asset':
        handleNavigate('assets');
        setDrawerEntity({ kind: 'asset', item: target.item });
        break;
      case 'user':
        handleNavigate('identity');
        setDrawerEntity({ kind: 'user', item: target.item });
        break;
      case 'vault':
        handleNavigate('vault');
        setDrawerEntity({ kind: 'vault', item: target.item });
        break;
      case 'request':
        handleNavigate('jit');
        setDrawerEntity({ kind: 'request', item: target.item });
        break;
      case 'session':
        setFocusedSessionId(target.item.id);
        handleNavigate('sessions');
        setDrawerEntity({ kind: 'session', item: target.item });
        break;
      case 'behavior':
        handleNavigate('intelligence');
        setDrawerEntity({ kind: 'behavior', item: target.item });
        break;
      case 'vendor':
        handleNavigate('vendors');
        setDrawerEntity({ kind: 'vendor', item: target.item });
        break;
      case 'network':
        handleNavigate('network');
        setDrawerEntity({ kind: 'network', item: target.item });
        break;
      case 'audit':
        handleNavigate('compliance');
        setDrawerEntity({ kind: 'audit', item: target.item });
        break;
    }
  }

  async function handleLaunchSession(req: RequestRecord) {
    try {
      const launched = await apiFetch<RecordedSession>('/api/v1/sessions/launch', {
        method: 'POST',
        body: JSON.stringify({ requestId: req.id }),
      });
      setActiveSimGrant(req);
      setActiveSimSession(launched);
      setDrawerEntity(null);
      await loadAll(true);
      notify(`Brokered ${launched.protocol} session launched for ${launched.target}.`, 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to launch session', 'error');
    }
  }

  async function handleResetWorkspace() {
    try {
      await apiFetch('/api/v1/state/reset', { method: 'POST' });
      clearLocalBackup();
      setBackupUpdatedAt(null);
      await loadAll(false);
      notify('Workspace reset to initial enterprise seed data.', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Reset failed', 'error');
    }
  }

  const meta = MODULE_TITLES[active];
  const pendingCount = requests.filter((r) => r.status === 'PENDING').length;
  const canRequestJit = canPerform(operator, 'jit:request');

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="px-4 h-16 border-b border-[#172338] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-blue-600 flex items-center justify-center shrink-0">
            <Shield size={17} className="text-white" />
          </div>
          <span className="font-semibold text-[15px] tracking-tight text-white whitespace-nowrap truncate">
            Bank PAM
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden text-slate-400 hover:text-white p-1"
          aria-label="Close navigation"
        >
          <X size={18} />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {NAV_GROUPS.map((group) => (
          <div key={group.heading}>
            <div className="px-2.5 mb-1.5 text-[11px] font-medium text-slate-500">
              {group.heading}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = active === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavigate(item.id)}
                    className={`w-full flex items-center justify-between gap-2.5 px-2.5 py-2 rounded-lg text-[13px] transition-colors cursor-pointer whitespace-nowrap ${
                      isActive
                        ? 'bg-[#1a2944] text-white font-medium'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-[#121b2e]'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 truncate">
                      <Icon size={15} className={isActive ? 'text-blue-400 shrink-0' : 'text-slate-500 shrink-0'} />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.id === 'jit' && pendingCount > 0 && (
                      <span className="font-mono text-[11px] tabular-nums text-amber-400">
                        {pendingCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="px-4 py-3.5 border-t border-[#172338] text-[11px] text-slate-400 shrink-0 space-y-1">
        <div className="flex items-center justify-between">
          <span>API Status</span>
          <span className={apiConnected === 'Connected' ? 'text-emerald-400 font-medium' : 'text-amber-400 font-medium'}>
            {apiConnected}
          </span>
        </div>
        <div className="text-slate-500 truncate" title={OPERATOR_SUMMARIES[operator]}>
          {getOperatorRoles(operator).join(' · ')}
        </div>
      </div>
    </div>
  );

  if (authChecking) {
    return (
      <div className="min-h-screen bg-[#070b14] text-slate-300 flex items-center justify-center p-4">
        <div className="flex items-center gap-3 text-xs font-mono">
          <Shield size={18} className="text-blue-400 animate-pulse" />
          Validating operator session...
        </div>
      </div>
    );
  }

  if (!authSession) {
    return (
      <>
        <LoginScreen reasonMessage={logoutReason} onAuthenticated={handleAuthenticated} />
        <ToastBanner
          message={toast?.message ?? null}
          tone={toast?.tone}
          onDismiss={() => setToast(null)}
        />
      </>
    );
  }

  return (
    <div className="min-h-screen bg-[#090e1a] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-[252px] shrink-0 bg-[#0b111e] border-r border-[#172338] sticky top-0 h-screen no-print">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-[268px] max-w-[85vw] bg-[#0b111e] border-r border-[#1e2d48] h-full">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 h-16 bg-[#090e1a]/95 backdrop-blur border-b border-[#172338] px-4 lg:px-7 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 rounded-lg bg-[#111a2d] border border-[#1e2d48] text-slate-300"
              aria-label="Open navigation"
            >
              <Menu size={17} />
            </button>
            <div className="text-xs text-slate-400 truncate whitespace-nowrap">
              <span className="hidden sm:inline">Bank PAM</span>
              <span className="hidden sm:inline mx-2 text-slate-600">/</span>
              <span className="text-slate-100 font-semibold text-sm">{meta.title}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              title="Open global search (Cmd+K / Ctrl+K)"
              className="px-2.5 py-1.5 text-xs bg-[#0f1625] hover:bg-[#17233b] border border-[#1e2d48] rounded-lg text-slate-300 inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
            >
              <Search size={13} className="text-slate-400" />
              <span className="hidden xl:inline text-slate-400">Search…</span>
              <kbd className="hidden sm:inline font-mono text-[10px] text-slate-500 border border-[#243657] rounded px-1">⌘K</kbd>
            </button>

            <AlertCenter
              behaviors={behaviors}
              vaultItems={vaultItems}
              requests={requests}
              netChanges={netChanges}
              gateways={gateways}
              connectors={siemData.connectors}
              ackedIds={ackedAlerts}
              onAcknowledge={handleAcknowledgeAlert}
              onAcknowledgeAll={handleAcknowledgeAll}
              onInspect={handlePaletteSelect}
            />

            <div
              title="Remaining session idle time before auto-lock"
              className={`hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-mono tabular-nums rounded-lg border ${
                idleRemainingSec <= 60
                  ? 'bg-amber-950/50 border-amber-700/80 text-amber-300'
                  : 'bg-[#0f1625] border-[#1e2d48] text-slate-300'
              }`}
            >
              <Clock size={12} className={idleRemainingSec <= 60 ? 'text-amber-400' : 'text-slate-400'} />
              {formatTimer(idleRemainingSec)}
            </div>

            <div
              title={`Signed in operator: ${OPERATOR_SUMMARIES[operator] ?? ''}`}
              className="hidden md:flex items-center gap-2 px-2.5 py-1.5 text-xs bg-[#0f1625] border border-[#1e2d48] rounded-lg text-slate-200 max-w-[200px]"
            >
              <span className="font-mono truncate">{operator}</span>
            </div>

            <button
              type="button"
              onClick={() => void handleSignOut(null)}
              title="Sign out or switch operator"
              className="px-2.5 py-1.5 text-xs font-medium bg-[#0f1625] hover:bg-[#1a2640] border border-[#1e2d48] text-slate-300 hover:text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <LogOut size={13} />
              <span className="hidden lg:inline">Sign Out</span>
            </button>

            <button
              type="button"
              disabled={!canRequestJit}
              title={canRequestJit ? 'Submit a new JIT access request' : permissionDeniedReason(operator, 'jit:request')}
              onClick={() => {
                setActive('jit');
                setOpenJitModalSignal(true);
              }}
              className="px-3.5 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus size={14} /> New Request
            </button>
          </div>
        </header>

        {idleRemainingSec <= 60 && (
          <div className="bg-amber-950/70 border-b border-amber-700/70 px-4 lg:px-7 py-2 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-200 no-print">
            <span className="inline-flex items-center gap-2">
              <Clock size={14} className="text-amber-400 shrink-0" />
              Your operator session will auto-lock in <strong className="font-mono tabular-nums">{formatTimer(idleRemainingSec)}</strong> due to inactivity.
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  lastActivityRef.current = Date.now();
                  setIdleRemainingSec(Math.max(60, authSession.timeoutSeconds || 900));
                  notify('Session idle timer extended.', 'info');
                }}
                className="px-2.5 py-1 text-[11px] font-medium bg-amber-600 hover:bg-amber-500 text-white rounded-md cursor-pointer"
              >
                Extend Session
              </button>
              <button
                type="button"
                onClick={() => void handleSignOut(null)}
                className="px-2.5 py-1 text-[11px] font-medium border border-amber-600/70 text-amber-100 rounded-md cursor-pointer"
              >
                Sign Out
              </button>
            </div>
          </div>
        )}

        {/* Active Module Workspace */}
        <main className="flex-1 p-4 lg:p-7 max-w-[1600px] w-full mx-auto space-y-5">
          <div className="no-print">
            <h1 className="text-xl font-semibold text-white tracking-tight">{meta.title}</h1>
            <p className="text-xs text-slate-400 mt-1">{meta.subtitle}</p>
          </div>

          {active === 'overview' && <OverviewModule data={overview} onNavigate={handleNavigate} />}
          {active === 'identity' && (
            <IdentityModule
              users={users}
              currentOperator={operator}
              onInspect={(item) => setDrawerEntity({ kind: 'user', item })}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
            />
          )}
          {active === 'gateways' && <GatewayModule gateways={gateways} />}
          {active === 'vault' && (
            <VaultModule
              items={vaultItems}
              currentOperator={operator}
              onInspect={(item) => setDrawerEntity({ kind: 'vault', item })}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
              requireMfa={requireMfa}
            />
          )}
          {active === 'jit' && (
            <JitModule
              requests={requests}
              schedules={schedules}
              assets={assets}
              currentOperator={operator}
              openNewModalSignal={openJitModalSignal}
              onClearNewModalSignal={() => setOpenJitModalSignal(false)}
              onLaunchSession={handleLaunchSession}
              onInspect={(item) => setDrawerEntity({ kind: 'request', item })}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
              requireMfa={requireMfa}
            />
          )}
          {active === 'sessions' && (
            <SessionRecordingModule
              sessions={sessions}
              currentOperator={operator}
              focusedSessionId={focusedSessionId}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
              requireMfa={requireMfa}
            />
          )}
          {active === 'intelligence' && (
            <AiIntelligenceModule
              behaviors={behaviors}
              currentOperator={operator}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
            />
          )}
          {active === 'assets' && (
            <AssetsModule
              assets={assets}
              currentOperator={operator}
              onInspect={(item) => setDrawerEntity({ kind: 'asset', item })}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
            />
          )}
          {active === 'database' && (
            <DatabaseAccessView
              activities={dbActivities}
              onInspectActivity={(item) => setDrawerEntity({ kind: 'database', item })}
            />
          )}
          {active === 'network' && (
            <NetworkSecurityView
              changes={netChanges}
              currentOperator={operator}
              onInspectChange={(item) => setDrawerEntity({ kind: 'network', item })}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
            />
          )}
          {active === 'swift' && <SwiftProtectionView assets={assets} requests={requests} />}
          {active === 'vendors' && (
            <VendorAccessView
              vendors={vendors}
              currentOperator={operator}
              onInspectVendor={(item) => setDrawerEntity({ kind: 'vendor', item })}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
            />
          )}
          {active === 'compliance' && (
            <ComplianceAuditView
              events={auditEvents}
              assets={assets}
              requests={requests}
              vaultItems={vaultItems}
              openPdfSignal={openPdfSignal}
              onClearPdfSignal={() => setOpenPdfSignal(false)}
              onInspectEvent={(item) => setDrawerEntity({ kind: 'audit', item })}
              onNotify={notify}
            />
          )}
          {active === 'siem' && (
            <SiemResponseView
              connectors={siemData.connectors}
              containmentLog={siemData.containmentLog}
              currentOperator={operator}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
              requireMfa={requireMfa}
            />
          )}
          {active === 'operations' && (
            <OperationsHaView
              currentOperator={operator}
              backupUpdatedAt={backupUpdatedAt}
              onResetWorkspace={handleResetWorkspace}
            />
          )}
        </main>
      </div>

      {/* Global Cmd+K Search Palette */}
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onSelect={handlePaletteSelect}
        assets={assets}
        users={users}
        vaultItems={vaultItems}
        requests={requests}
        sessions={sessions}
        behaviors={behaviors}
        vendors={vendors}
        netChanges={netChanges}
        auditEvents={auditEvents}
      />

      {/* Contextual Slide-Over Detail Drawer */}
      <EntityDetailDrawer
        entity={drawerEntity}
        currentOperator={operator}
        onClose={() => setDrawerEntity(null)}
        onLaunchSession={handleLaunchSession}
        onOpenSessionPlayback={(id) => {
          setFocusedSessionId(id);
          setDrawerEntity(null);
          handleNavigate('sessions');
        }}
      />

      {/* Interactive SSH / DB / RDP Session Launch Simulator */}
      <SessionSimulatorModal
        session={activeSimSession}
        grant={activeSimGrant}
        onClose={() => {
          const id = activeSimSession?.id ?? null;
          setActiveSimSession(null);
          setActiveSimGrant(null);
          if (id) setFocusedSessionId(id);
          void loadAll(true);
        }}
        onSessionUpdated={async (updated) => {
          setActiveSimSession(updated);
          await loadAll(true);
        }}
        onNotify={notify}
      />

      {/* MFA Step-Up Verification Modal */}
      <MfaStepUpModal
        open={Boolean(mfaChallenge)}
        actionLabel={mfaChallenge?.label ?? ''}
        operator={operator}
        onCancel={() => setMfaChallenge(null)}
        onVerified={(verifiedUntil) => {
          mfaVerifiedUntilRef.current = new Date(verifiedUntil).getTime();
          const pending = mfaChallenge;
          setMfaChallenge(null);
          notify('MFA step-up verified (valid for 5 minutes).', 'success');
          if (pending) void pending.run();
        }}
      />

      <ToastBanner
        message={toast?.message ?? null}
        tone={toast?.tone}
        onDismiss={() => setToast(null)}
      />
    </div>
  );
}

function DrawerRow({ label, value, mono = false }: { label: string; value: string | number; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-4 py-2 border-b border-[#172338]">
      <span className="text-slate-400 shrink-0">{label}</span>
      <span className={`text-slate-100 text-right break-all ${mono ? 'font-mono' : ''}`}>{value}</span>
    </div>
  );
}

function EntityDetailDrawer({
  entity,
  currentOperator,
  onClose,
  onLaunchSession,
  onOpenSessionPlayback,
}: {
  entity: DrawerEntity | null;
  currentOperator: string;
  onClose: () => void;
  onLaunchSession: (req: RequestRecord) => Promise<void>;
  onOpenSessionPlayback: (id: string) => void;
}) {
  if (!entity) return null;

  if (entity.kind === 'asset') {
    const a = entity.item;
    return (
      <DetailDrawer open eyebrow="Banking Asset" title={a.name} subtitle={`${a.hostname} · ${a.ip}`} onClose={onClose}>
        <div className="flex items-center gap-4 pb-2">
          <StatusText status={a.criticality} />
          <StatusText status={a.compliance} />
          <StatusText status={a.eolStatus} />
        </div>
        <div>
          <DrawerRow label="Category" value={a.category} />
          <DrawerRow label="Environment" value={a.environment} mono />
          <DrawerRow label="Access Protocol" value={a.protocol} mono />
          <DrawerRow label="OS / Firmware" value={a.osVersion} />
          <DrawerRow label="Owner Team" value={a.ownerTeam} />
          <DrawerRow label="Privileged Accounts" value={a.privilegedAccounts} mono />
          <DrawerRow label="Last Scanned" value={a.lastScanned} />
        </div>
      </DetailDrawer>
    );
  }

  if (entity.kind === 'user') {
    const u = entity.item;
    return (
      <DetailDrawer open eyebrow="Privileged Identity" title={u.fullName} subtitle={`${u.username} · ${u.email}`} onClose={onClose}>
        <div className="flex items-center gap-4 pb-2">
          <StatusText status={u.status} />
          <StatusText status={u.recertified ? 'Compliant' : 'Attention'} />
        </div>
        <div>
          <DrawerRow label="Department" value={u.department} />
          <DrawerRow label="Branch / Location" value={u.branch} />
          <DrawerRow label="Identity Source" value={u.source} />
          <DrawerRow label="MFA Method" value={u.mfaMethod} />
          <DrawerRow label="Assigned Roles" value={u.roles.join(', ')} />
          <DrawerRow label="Risk Score" value={`${u.riskScore} / 100`} mono />
          <DrawerRow label="Last Login" value={u.lastLogin} />
          <DrawerRow label="Created" value={u.createdAt} mono />
        </div>
      </DetailDrawer>
    );
  }

  if (entity.kind === 'vault') {
    const v = entity.item;
    return (
      <DetailDrawer open eyebrow="Credential Vault" title={v.accountName} subtitle={v.secretRef} onClose={onClose}>
        <div className="flex items-center gap-4 pb-2">
          <StatusText status={v.rotationStatus} />
          <StatusText status={v.exposureDetected ? 'Critical' : 'Compliant'} />
        </div>
        <div>
          <DrawerRow label="Vault Safe" value={v.vaultName} mono />
          <DrawerRow label="Target Host" value={v.targetHost} mono />
          <DrawerRow label="Credential Type" value={v.credentialType} />
          <DrawerRow label="Owner Team" value={v.owner} />
          <DrawerRow label="Rotation Policy" value={v.rotationPolicy} />
          <DrawerRow label="Last Rotated" value={v.lastRotated} />
          <DrawerRow label="Next Rotation" value={v.nextRotation} />
          <DrawerRow label="30-Day Checkouts" value={v.accessCount30d} mono />
          <DrawerRow label="Checked Out By" value={v.checkedOutBy ?? 'None (Sealed)'} mono />
        </div>
      </DetailDrawer>
    );
  }

  if (entity.kind === 'request') {
    const r = entity.item;
    const canLaunch = canPerform(currentOperator, 'session:launch');
    const isActive = r.status === 'APPROVED' && (!r.expiresAt || new Date(r.expiresAt).getTime() > Date.now());
    return (
      <DetailDrawer
        open
        eyebrow="JIT Access Request"
        title={r.assetName}
        subtitle={`${r.ticketReference} · ${r.id}`}
        onClose={onClose}
        footer={
          isActive ? (
            <button
              type="button"
              disabled={!canLaunch}
              title={canLaunch ? 'Launch interactive brokered session' : permissionDeniedReason(currentOperator, 'session:launch')}
              onClick={() => void onLaunchSession(r)}
              className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Play size={13} /> Launch Interactive Session
            </button>
          ) : undefined
        }
      >
        <div className="flex items-center gap-4 pb-2">
          <StatusText status={r.status} />
          <StatusText status={r.riskLevel} />
        </div>
        <div>
          <DrawerRow label="Requester" value={`${r.requester} (${r.department})`} />
          <DrawerRow label="Access Level" value={r.accessLevel} mono />
          <DrawerRow label="Requested Window" value={`${r.requestedMinutes} mins`} mono />
          <DrawerRow label="Approval Chain" value={r.approvalChain} />
          <DrawerRow label="Justification" value={r.justification} />
        </div>
        <div className="pt-2 space-y-2">
          <div className="font-semibold text-slate-200">Multi-Level Approval Stages</div>
          {(r.approvalSteps ?? []).map((s) => (
            <div key={s.stage} className="bg-[#090e1a] border border-[#1a2740] rounded-lg p-3 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-slate-100">Stage {s.stage}: {s.label}</span>
                <StatusText status={s.status} />
              </div>
              <div className="text-[11px] text-slate-400">
                Required roles: {s.requiredRoles.join(', ')}
              </div>
              {s.approver && (
                <div className="text-[11px] font-mono text-emerald-400">
                  Signed by {s.approver}{s.decidedAt ? ` · ${s.decidedAt.slice(11, 19)} UTC` : ''}
                </div>
              )}
              {s.comment && <div className="text-[11px] text-slate-300">{s.comment}</div>}
            </div>
          ))}
        </div>
      </DetailDrawer>
    );
  }

  if (entity.kind === 'session') {
    const s = entity.item;
    return (
      <DetailDrawer
        open
        eyebrow="Recorded Session"
        title={s.target}
        subtitle={`${s.id} · ${s.protocol}`}
        onClose={onClose}
        footer={
          <button
            type="button"
            onClick={() => onOpenSessionPlayback(s.id)}
            className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <MonitorPlay size={13} /> Open Terminal Playback
          </button>
        }
      >
        <div className="flex items-center gap-4 pb-2">
          <StatusText status={s.status} />
          <StatusText status={s.riskLevel} />
        </div>
        <div>
          <DrawerRow label="Operator" value={`${s.user} (${s.role})`} />
          <DrawerRow label="Source IP" value={s.sourceIp} mono />
          <DrawerRow label="Gateway Node" value={s.gatewayNode} mono />
          <DrawerRow label="Ticket Ref" value={s.ticketRef} mono />
          <DrawerRow label="Commands Logged" value={s.commands.length} mono />
          <DrawerRow label="Recording Store" value={s.recordingStore} mono />
          <DrawerRow label="SHA-256 Hash" value={s.recordingHash} mono />
        </div>
      </DetailDrawer>
    );
  }

  if (entity.kind === 'behavior') {
    const b = entity.item;
    return (
      <DetailDrawer open eyebrow="AI / UEBA Anomaly" title={`${b.user} · ${b.eventName}`} subtitle={b.resource} onClose={onClose}>
        <div className="flex items-center gap-4 pb-2">
          <StatusText status={b.severity} />
          <span className="font-mono text-sm font-semibold text-rose-400">{b.anomalyScore} / 100</span>
        </div>
        <div>
          <DrawerRow label="Department / Role" value={`${b.department} · ${b.role}`} />
          <DrawerRow label="Source IP / ISP" value={`${b.sourceIp} (${b.isp})`} />
          <DrawerRow label="Device" value={b.device} mono />
          <DrawerRow label="Disposition" value={b.disposition} />
        </div>
        <div className="space-y-1.5 pt-2">
          <div className="font-semibold text-slate-200">Triggered Risk Factors</div>
          <ul className="list-disc pl-5 text-slate-300 space-y-1">
            {b.reasons.map((reason) => <li key={reason}>{reason}</li>)}
          </ul>
        </div>
      </DetailDrawer>
    );
  }

  if (entity.kind === 'database') {
    const d = entity.item;
    return (
      <DetailDrawer open eyebrow="Database Activity" title={d.targetObject} subtitle={`${d.engine} · ${d.dbName}`} onClose={onClose}>
        <StatusText status={d.status} />
        <div>
          <DrawerRow label="DBA User" value={d.dbaUser} mono />
          <DrawerRow label="Statement Type" value={d.statementType} mono />
          <DrawerRow label="Rows Affected" value={d.rowsAffected.toLocaleString()} mono />
          <DrawerRow label="Sensitive Table" value={d.sensitiveTable ? 'Yes (KYC / Financial)' : 'No'} />
          <DrawerRow label="Ticket Ref" value={d.ticketRef} mono />
          <DrawerRow label="Timestamp" value={d.timestamp} mono />
        </div>
        <div className="pt-2">
          <div className="text-slate-400 mb-1.5">SQL Snippet</div>
          <pre className="terminal-screen p-3 rounded-lg border border-[#1a2740] whitespace-pre-wrap text-[11px]">{d.snippet}</pre>
        </div>
      </DetailDrawer>
    );
  }

  if (entity.kind === 'network') {
    const n = entity.item;
    return (
      <DetailDrawer open eyebrow="Network Change" title={n.device} subtitle={`${n.vendor} · ${n.ticketRef}`} onClose={onClose}>
        <StatusText status={n.approvalStatus} />
        <div>
          <DrawerRow label="Summary" value={n.changeSummary} />
          <DrawerRow label="Operator" value={n.operator} mono />
          <DrawerRow label="Backup Hash" value={n.backupHash} mono />
          <DrawerRow label="Timestamp" value={n.timestamp} mono />
        </div>
        <div className="pt-2">
          <div className="text-slate-400 mb-1.5">Configuration Diff</div>
          <pre className="terminal-screen p-3 rounded-lg border border-[#1a2740] whitespace-pre-wrap text-[11px]">{n.diffPreview}</pre>
        </div>
      </DetailDrawer>
    );
  }

  if (entity.kind === 'vendor') {
    const v = entity.item;
    return (
      <DetailDrawer open eyebrow="Third-Party Vendor" title={v.vendorOrg} subtitle={v.contractRef} onClose={onClose}>
        <StatusText status={v.status} />
        <div>
          <DrawerRow label="Contact" value={`${v.contactName} (${v.email || 'n/a'})`} />
          <DrawerRow label="Internal Sponsor" value={v.sponsor} mono />
          <DrawerRow label="Support Window" value={v.supportWindow} />
          <DrawerRow label="Contract Expiry" value={v.expiresAt} mono />
          <DrawerRow label="Allowlisted IPs" value={v.allowedIps.join(', ')} mono />
          <DrawerRow label="Target Systems" value={v.targetSystems.join(', ')} mono />
          <DrawerRow label="MFA Enforced" value={v.mfaEnforced ? 'Yes' : 'No'} />
          <DrawerRow label="Recording Enforced" value={v.recordingEnforced ? 'Yes' : 'No'} />
          <DrawerRow label="File Transfers Blocked" value={v.fileTransferBlocked ? 'Yes' : 'No'} />
        </div>
      </DetailDrawer>
    );
  }

  const ev = entity.item;
  return (
    <DetailDrawer open eyebrow="Audit Ledger Proof" title={ev.eventType} subtitle={`Event #${ev.id} · ${ev.eventId}`} onClose={onClose}>
      <div>
        <DrawerRow label="Actor" value={ev.actor} mono />
        <DrawerRow label="Resource" value={`${ev.resourceType}:${ev.resourceId}`} mono />
        <DrawerRow label="Framework" value={ev.framework} />
        <DrawerRow label="Timestamp" value={ev.createdAt} mono />
        <DrawerRow label="Summary" value={ev.summary} />
        <DrawerRow label="Previous Hash" value={ev.previousHash} mono />
        <DrawerRow label="Event Hash" value={ev.eventHash} mono />
      </div>
    </DetailDrawer>
  );
}
