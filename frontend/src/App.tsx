import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  BrainCircuit,
  ClipboardCheck,
  Clock,
  Globe,
  KeyRound,
  LogOut,
  Menu,
  MonitorPlay,
  Play,
  Plus,
  Search,
  Server,
  Shield,
  X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { apiFetch, setApiOperator, setApiToken } from './api';
import { DetailDrawer, StatusText, TabStrip, ToastBanner } from './components/ui';
import { CommandPalette } from './components/CommandPalette';
import type { PaletteEntity } from './components/CommandPalette';
import { AlertCenter } from './components/AlertCenter';
import { SessionSimulatorModal } from './components/SessionSimulatorModal';
import { SessionReplayModal } from './components/SessionReplayModal';
import { BreakGlassModal } from './components/BreakGlassModal';
import { LoginScreen } from './components/LoginScreen';
import type { AuthSession } from './components/LoginScreen';
import { MfaStepUpModal } from './components/MfaStepUpModal';
import { AccountSecurityModal } from './components/AccountSecurityModal';
import { canPerform, getOperatorRoles, OPERATOR_SUMMARIES, permissionDeniedReason, syncRbacUsers } from './rbac';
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
import { BankingConnectorsModule } from './modules/BankingConnectorsModule';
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
  InfraConnector,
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

type PrimarySection = 'overview' | 'gateways' | 'vault' | 'jit' | 'sessions' | 'assets' | 'intelligence';
type InfraSubTab = 'connectors' | 'assets' | 'identity' | 'database' | 'network' | 'swift' | 'vendors';
type IntelSubTab = 'intelligence' | 'siem' | 'compliance' | 'operations';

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

const PRIMARY_NAV: ReadonlyArray<{ id: PrimarySection; label: string; icon: LucideIcon }> = [
  { id: 'overview', label: 'Dashboard', icon: Activity },
  { id: 'gateways', label: 'Jump Server', icon: Globe },
  { id: 'vault', label: 'Credential Vault', icon: KeyRound },
  { id: 'jit', label: 'JIT & Approvals', icon: ClipboardCheck },
  { id: 'sessions', label: 'Session Recording', icon: MonitorPlay },
  { id: 'assets', label: 'Banking Infra', icon: Server },
  { id: 'intelligence', label: 'AI Intel & Audit', icon: BrainCircuit },
];

const MODULE_TITLES: Record<PrimarySection, { title: string; subtitle: string }> = {
  overview: {
    title: 'Privileged Access Dashboard',
    subtitle: 'Live telemetry, session activity, risk posture, and high-priority security alerts.',
  },
  gateways: {
    title: 'Secure Jump Server',
    subtitle: 'Isolated protocol brokering, gateway cluster health, and session launch controls.',
  },
  vault: {
    title: 'Credential Vault',
    subtitle: 'Zero-exposure secret references, automated rotation, and JIT credential checkouts.',
  },
  jit: {
    title: 'JIT Access & Approvals',
    subtitle: 'Maker-checker approval chains, Break-Glass overrides, and recurring maintenance windows.',
  },
  sessions: {
    title: 'Session Recording',
    subtitle: 'Recorded terminal playback, flagged command filtering, and downloadable evidence bundles.',
  },
  assets: {
    title: 'Banking Infrastructure & Identities',
    subtitle: 'Manage banking assets, privileged users, databases, network appliances, SWIFT, and vendors.',
  },
  intelligence: {
    title: 'AI Security Intel & Audit',
    subtitle: 'UEBA anomaly detection, SIEM containment playbooks, and hash-chained compliance exports.',
  },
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

  const [section, setSection] = useState<PrimarySection>('overview');
  const [infraTab, setInfraTab] = useState<InfraSubTab>('connectors');
  const [intelTab, setIntelTab] = useState<IntelSubTab>('intelligence');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [operator, setOperator] = useState(OPERATOR_PRESETS[0].subject);
  const [openJitModalSignal, setOpenJitModalSignal] = useState(false);
  const [breakGlassOpen, setBreakGlassOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);
  const [replaySessionId, setReplaySessionId] = useState<string | null>(null);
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
  const [infraConnectors, setInfraConnectors] = useState<InfraConnector[]>([]);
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
              notify('Restored saved workspace state from local browser backup.', 'info');
            }
          } catch {
            // keep fresh server state
          }
        }
      }

      const [ov, as, us, vt, rq, sc, se, bh, db, nc, vn, gw, cn, au, sm] = await Promise.all([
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
        apiFetch<InfraConnector[]>('/api/v1/connectors'),
        apiFetch<AuditEvent[]>('/api/v1/audit'),
        apiFetch<{ connectors: SiemConnector[]; containmentLog: ContainmentAction[] }>('/api/v1/siem'),
      ]);
      setOverview(ov);
      setAssets(as);
      syncRbacUsers(us);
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
      setInfraConnectors(cn);
      setAuditEvents(au);
      setSiemData(sm);
      if (syncBackup) {
        void persistSnapshotToLocal();
      }
    } catch {
      notify('Unable to reach the PAM backend API.', 'error');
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

  // Route any 15-module deep link into the streamlined 7-section layout + sub-tab
  function handleNavigate(mod: ModuleId) {
    setMobileMenuOpen(false);
    if (mod === 'overview' || mod === 'gateways' || mod === 'vault' || mod === 'jit' || mod === 'sessions') {
      setSection(mod);
      return;
    }
    if (mod === 'assets' || mod === 'identity' || mod === 'database' || mod === 'network' || mod === 'swift' || mod === 'vendors') {
      setSection('assets');
      setInfraTab(mod);
      return;
    }
    setSection('intelligence');
    setIntelTab(mod);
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
          handleNavigate('jit');
          setOpenJitModalSignal(true);
        } else if (target.action === 'export-pdf') {
          handleNavigate('compliance');
          setOpenPdfSignal(true);
        } else if (target.action === 'verify-chain') {
          handleNavigate('compliance');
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

  async function handleClearWorkspace() {
    try {
      await apiFetch('/api/v1/state/clear', { method: 'POST' });
      await loadAll(true);
      notify('Cleared all operational records. Bootstrap admin account and SHA-256 audit ledger preserved.', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Clear data denied', 'error');
    }
  }

  async function handleResetWorkspace() {
    try {
      await apiFetch('/api/v1/state/reset', { method: 'POST' });
      clearLocalBackup();
      setBackupUpdatedAt(null);
      await loadAll(false);
      notify('Loaded starter banking sample dataset.', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Reset failed', 'error');
    }
  }

  const meta = MODULE_TITLES[section];
  const pendingCount = requests.filter((r) => r.status === 'PENDING').length;
  const canRequestJit = canPerform(operator, 'jit:request');

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="px-5 h-[72px] border-b border-[#1d4c98]/85 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-[#0052CC] to-[#0073FF] border border-sky-300/60 shadow-md shadow-blue-950/50 flex items-center justify-center shrink-0">
            <Shield size={20} className="text-white" />
          </div>
          <span className="font-bold text-lg tracking-tight text-white whitespace-nowrap truncate">
            Bank <span className="text-sky-300">PAM</span>
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden text-sky-200 hover:text-white p-1.5"
          aria-label="Close navigation"
        >
          <X size={20} />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3.5 py-5 space-y-1.5">
        {PRIMARY_NAV.map((item) => {
          const Icon = item.icon;
          const isActive = section === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => handleNavigate(item.id)}
              className={`w-full flex items-center justify-between gap-3 px-3.5 py-3 rounded-lg text-[15px] transition-colors cursor-pointer whitespace-nowrap ${
                isActive
                  ? 'bg-[#144699] text-white font-semibold border border-sky-300/35 shadow-sm'
                  : 'text-sky-100/85 hover:text-white hover:bg-[#0e3980] font-medium border border-transparent'
              }`}
            >
              <span className="flex items-center gap-3 truncate">
                <Icon size={18} className={isActive ? 'text-sky-300 shrink-0' : 'text-sky-200/75 shrink-0'} />
                <span className="truncate">{item.label}</span>
              </span>
              {item.id === 'jit' && pendingCount > 0 && (
                <span className="font-mono text-xs font-semibold tabular-nums text-yellow-300">
                  {pendingCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="px-5 py-4 border-t border-[#1d4c98]/85 shrink-0 space-y-1 bg-[#06204f]/60">
        <div className="text-sm font-mono font-medium text-white truncate" title={operator}>
          {operator}
        </div>
        <div className="text-xs text-sky-200/80 truncate" title={OPERATOR_SUMMARIES[operator]}>
          {getOperatorRoles(operator).join(' · ')}
        </div>
      </div>
    </div>
  );

  if (authChecking) {
    return (
      <div className="min-h-screen pam-blue-shell text-sky-100 flex items-center justify-center p-4">
        <div className="flex items-center gap-3 text-base font-mono">
          <Shield size={22} className="text-sky-300 animate-pulse" />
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
    <div className="min-h-screen pam-blue-shell text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-[264px] shrink-0 bg-[#072456]/95 border-r border-[#1f55ad]/70 sticky top-0 h-screen no-print">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div className="fixed inset-0 bg-[#02122e]/75" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-[280px] max-w-[85vw] bg-[#072456] border-r border-[#245db5] h-full">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 h-[72px] bg-[#07265c]/90 backdrop-blur-md border-b border-[#1f55ad]/70 px-5 lg:px-8 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 rounded-lg bg-[#0d3475] border border-[#245db5] text-white"
              aria-label="Open navigation"
            >
              <Menu size={19} />
            </button>
            <div className="text-[15px] font-semibold text-white truncate whitespace-nowrap">
              {meta.title}
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              title="Open global search (Cmd+K / Ctrl+K)"
              className="px-3 py-2 text-sm bg-[#0b3173] hover:bg-[#12408f] border border-[#2660bd] rounded-lg text-sky-100 inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
            >
              <Search size={15} className="text-sky-300" />
              <span className="hidden xl:inline text-sky-100">Search</span>
              <kbd className="hidden sm:inline font-mono text-xs text-sky-200 border border-[#3270d1] rounded px-1.5 py-0.5">⌘K</kbd>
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
              className={`hidden sm:inline-flex items-center gap-1.5 px-3 py-2 text-sm font-mono tabular-nums rounded-lg border ${
                idleRemainingSec <= 60
                  ? 'bg-amber-950/70 border-amber-500 text-amber-100'
                  : 'bg-[#0b3173] border-[#2660bd] text-white'
              }`}
            >
              <Clock size={14} className={idleRemainingSec <= 60 ? 'text-amber-300' : 'text-sky-300'} />
              {formatTimer(idleRemainingSec)}
            </div>

            <button
              type="button"
              onClick={() => setSecurityModalOpen(true)}
              title="Account security, TOTP MFA enrollment, and production readiness"
              className="px-3 py-2 text-sm font-medium bg-[#0b3173] hover:bg-[#12408f] border border-[#2660bd] text-sky-100 hover:text-white rounded-lg inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
            >
              <Shield size={15} />
              <span className="hidden lg:inline">Security</span>
            </button>

            <button
              type="button"
              onClick={() => void handleSignOut(null)}
              title="Sign out or switch operator"
              className="px-3 py-2 text-sm font-medium bg-[#0b3173] hover:bg-[#12408f] border border-[#2660bd] text-sky-100 hover:text-white rounded-lg inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
            >
              <LogOut size={15} />
              <span className="hidden lg:inline">Sign Out</span>
            </button>

            <button
              type="button"
              disabled={!canRequestJit}
              title={canRequestJit ? 'Submit a new JIT access request' : permissionDeniedReason(operator, 'jit:request')}
              onClick={() => {
                handleNavigate('jit');
                setOpenJitModalSignal(true);
              }}
              className="px-4 py-2 text-sm font-semibold bg-sky-500 hover:bg-sky-400 disabled:opacity-40 disabled:cursor-not-allowed text-[#041d46] rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer shadow-sm"
            >
              <Plus size={16} /> New Request
            </button>
          </div>
        </header>

        {idleRemainingSec <= 60 && (
          <div className="bg-amber-950/75 border-b border-amber-700 px-5 lg:px-8 py-2.5 flex flex-wrap items-center justify-between gap-3 text-sm text-amber-100 no-print">
            <span className="inline-flex items-center gap-2">
              <Clock size={16} className="text-amber-300 shrink-0" />
              Your operator session will auto-lock in{' '}
              <strong className="font-mono tabular-nums">{formatTimer(idleRemainingSec)}</strong> due to inactivity.
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  lastActivityRef.current = Date.now();
                  setIdleRemainingSec(Math.max(60, authSession.timeoutSeconds || 900));
                  notify('Session idle timer extended.', 'info');
                }}
                className="px-3 py-1.5 text-sm font-medium bg-amber-600 hover:bg-amber-500 text-white rounded-md cursor-pointer"
              >
                Extend Session
              </button>
              <button
                type="button"
                onClick={() => void handleSignOut(null)}
                className="px-3 py-1.5 text-sm font-medium border border-amber-500 text-amber-100 rounded-md cursor-pointer"
              >
                Sign Out
              </button>
            </div>
          </div>
        )}

        {/* Active Module Workspace */}
        <main className="flex-1 p-5 lg:p-8 max-w-[1600px] w-full mx-auto space-y-6">
          <div className="no-print">
            <h1 className="text-2xl lg:text-[28px] font-bold text-white tracking-tight leading-tight">
              {meta.title}
            </h1>
            <p className="text-[15px] text-slate-300 mt-1.5">{meta.subtitle}</p>
          </div>

          {section === 'overview' && (
            <OverviewModule
              data={overview}
              users={users}
              vaultItems={vaultItems}
              currentOperator={operator}
              requireMfa={requireMfa}
              onNavigate={handleNavigate}
              onOpenNewJit={() => {
                handleNavigate('jit');
                setOpenJitModalSignal(true);
              }}
              onOpenBreakGlass={() => setBreakGlassOpen(true)}
              onViewLiveSession={(ses) => setReplaySessionId(ses.id)}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
              onClearWorkspace={handleClearWorkspace}
              onLoadSampleData={handleResetWorkspace}
            />
          )}

          {section === 'gateways' && (
            <GatewayModule
              gateways={gateways}
              assets={assets}
              vaultItems={vaultItems}
              sessions={sessions}
              currentOperator={operator}
              requireMfa={requireMfa}
              onLaunchProxySession={async (ses) => {
                setActiveSimGrant(null);
                setActiveSimSession(ses);
                await loadAll(true);
              }}
              onAttachSession={(ses) => {
                setActiveSimGrant(null);
                setActiveSimSession(ses);
              }}
              onWatchReplay={(ses) => setReplaySessionId(ses.id)}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
            />
          )}

          {section === 'vault' && (
            <VaultModule
              items={vaultItems}
              currentOperator={operator}
              onInspect={(item) => setDrawerEntity({ kind: 'vault', item })}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
              requireMfa={requireMfa}
            />
          )}

          {section === 'jit' && (
            <JitModule
              requests={requests}
              schedules={schedules}
              assets={assets}
              currentOperator={operator}
              openNewModalSignal={openJitModalSignal}
              onClearNewModalSignal={() => setOpenJitModalSignal(false)}
              onLaunchSession={handleLaunchSession}
              onOpenBreakGlass={() => setBreakGlassOpen(true)}
              onInspect={(item) => setDrawerEntity({ kind: 'request', item })}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
              requireMfa={requireMfa}
            />
          )}

          {section === 'sessions' && (
            <SessionRecordingModule
              sessions={sessions}
              currentOperator={operator}
              focusedSessionId={focusedSessionId}
              onOpenReplayModal={(ses) => setReplaySessionId(ses.id)}
              onRefresh={() => loadAll(true)}
              onNotify={notify}
              requireMfa={requireMfa}
            />
          )}

          {section === 'assets' && (
            <div className="space-y-5">
              <TabStrip
                active={infraTab}
                onChange={setInfraTab}
                tabs={[
                  { id: 'connectors', label: 'Connectors', count: infraConnectors.length },
                  { id: 'assets', label: 'Assets Register', count: assets.length },
                  { id: 'identity', label: 'Identities', count: users.length },
                  { id: 'database', label: 'Databases', count: dbActivities.length },
                  { id: 'network', label: 'Network', count: netChanges.length },
                  { id: 'swift', label: 'SWIFT' },
                  { id: 'vendors', label: 'Vendors', count: vendors.length },
                ]}
              />
              {infraTab === 'connectors' && (
                <BankingConnectorsModule
                  connectors={infraConnectors}
                  onRefresh={() => loadAll(true)}
                  onNotify={notify}
                />
              )}
              {infraTab === 'assets' && (
                <AssetsModule
                  assets={assets}
                  currentOperator={operator}
                  onInspect={(item) => setDrawerEntity({ kind: 'asset', item })}
                  onRefresh={() => loadAll(true)}
                  onNotify={notify}
                />
              )}
              {infraTab === 'identity' && (
                <IdentityModule
                  users={users}
                  currentOperator={operator}
                  onInspect={(item) => setDrawerEntity({ kind: 'user', item })}
                  onRefresh={() => loadAll(true)}
                  onNotify={notify}
                />
              )}
              {infraTab === 'database' && (
                <DatabaseAccessView
                  activities={dbActivities}
                  onInspectActivity={(item) => setDrawerEntity({ kind: 'database', item })}
                />
              )}
              {infraTab === 'network' && (
                <NetworkSecurityView
                  changes={netChanges}
                  currentOperator={operator}
                  onInspectChange={(item) => setDrawerEntity({ kind: 'network', item })}
                  onRefresh={() => loadAll(true)}
                  onNotify={notify}
                />
              )}
              {infraTab === 'swift' && <SwiftProtectionView assets={assets} requests={requests} />}
              {infraTab === 'vendors' && (
                <VendorAccessView
                  vendors={vendors}
                  currentOperator={operator}
                  onInspectVendor={(item) => setDrawerEntity({ kind: 'vendor', item })}
                  onRefresh={() => loadAll(true)}
                  onNotify={notify}
                />
              )}
            </div>
          )}

          {section === 'intelligence' && (
            <div className="space-y-5">
              <TabStrip
                active={intelTab}
                onChange={setIntelTab}
                tabs={[
                  { id: 'intelligence', label: 'AI / UEBA', count: behaviors.length },
                  { id: 'siem', label: 'SIEM & Response' },
                  { id: 'compliance', label: 'Audit Ledger', count: auditEvents.length },
                  { id: 'operations', label: 'Operations & HA' },
                ]}
              />
              {intelTab === 'intelligence' && (
                <AiIntelligenceModule
                  behaviors={behaviors}
                  auditEvents={auditEvents}
                  sessions={sessions}
                  containmentLog={siemData.containmentLog}
                  currentOperator={operator}
                  onRefresh={() => loadAll(true)}
                  onNotify={notify}
                />
              )}
              {intelTab === 'siem' && (
                <SiemResponseView
                  connectors={siemData.connectors}
                  containmentLog={siemData.containmentLog}
                  currentOperator={operator}
                  onRefresh={() => loadAll(true)}
                  onNotify={notify}
                  requireMfa={requireMfa}
                />
              )}
              {intelTab === 'compliance' && (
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
              {intelTab === 'operations' && (
                <OperationsHaView
                  currentOperator={operator}
                  backupUpdatedAt={backupUpdatedAt}
                  onResetWorkspace={handleResetWorkspace}
                />
              )}
            </div>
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

      {/* Terminal Session Replay Modal (1x/2x/4x + Timestamp Bookmarks) */}
      <SessionReplayModal
        session={sessions.find((s) => s.id === replaySessionId) ?? null}
        currentOperator={operator}
        requireMfa={requireMfa}
        onClose={() => setReplaySessionId(null)}
        onRefresh={() => loadAll(true)}
        onNotify={notify}
      />

      {/* Emergency Break-Glass Access Modal (Dual-Custody Code + Justification) */}
      <BreakGlassModal
        open={breakGlassOpen}
        assets={assets}
        currentOperator={operator}
        requireMfa={requireMfa}
        onClose={() => setBreakGlassOpen(false)}
        onSuccess={() => loadAll(true)}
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

      <AccountSecurityModal
        open={securityModalOpen}
        operator={operator}
        onClose={() => setSecurityModalOpen(false)}
        onNotify={notify}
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
    <div className="flex items-start justify-between gap-4 py-2.5 border-b border-[#1d4c98]/80">
      <span className="text-sky-200/80 shrink-0">{label}</span>
      <span className={`text-white text-right break-all ${mono ? 'font-mono' : ''}`}>{value}</span>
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
              className="px-4 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white rounded-lg inline-flex items-center gap-2 cursor-pointer"
            >
              <Play size={15} /> Launch Interactive Session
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
        <div className="pt-2 space-y-2.5">
          <div className="font-semibold text-white">Multi-Level Approval Stages</div>
          {(r.approvalSteps ?? []).map((s) => (
            <div key={s.stage} className="bg-[#090e1a] border border-[#1e2d48] rounded-lg p-3.5 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-slate-100">Stage {s.stage}: {s.label}</span>
                <StatusText status={s.status} />
              </div>
              <div className="text-xs text-slate-400">
                Required roles: {s.requiredRoles.join(', ')}
              </div>
              {s.approver && (
                <div className="text-xs font-mono text-emerald-400">
                  Signed by {s.approver}{s.decidedAt ? ` · ${s.decidedAt.slice(11, 19)} UTC` : ''}
                </div>
              )}
              {s.comment && <div className="text-xs text-slate-300">{s.comment}</div>}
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
            className="px-4 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg inline-flex items-center gap-2 cursor-pointer"
          >
            <MonitorPlay size={15} /> Open Terminal Playback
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
          <span className="font-mono text-base font-semibold text-rose-400">{b.anomalyScore} / 100</span>
        </div>
        <div>
          <DrawerRow label="Department / Role" value={`${b.department} · ${b.role}`} />
          <DrawerRow label="Source IP / ISP" value={`${b.sourceIp} (${b.isp})`} />
          <DrawerRow label="Device" value={b.device} mono />
          <DrawerRow label="Disposition" value={b.disposition} />
        </div>
        <div className="space-y-1.5 pt-2">
          <div className="font-semibold text-white">Triggered Risk Factors</div>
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
          <pre className="terminal-screen p-3.5 rounded-lg border border-[#1e2d48] whitespace-pre-wrap text-xs">{d.snippet}</pre>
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
          <pre className="terminal-screen p-3.5 rounded-lg border border-[#1e2d48] whitespace-pre-wrap text-xs">{n.diffPreview}</pre>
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
