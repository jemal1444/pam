import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BrainCircuit,
  Building2,
  ClipboardCheck,
  Database,
  FileCheck2,
  Globe,
  KeyRound,
  Landmark,
  Menu,
  MonitorPlay,
  Network,
  Plus,
  Radio,
  Server,
  Shield,
  Users,
  X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { apiFetch, setApiOperator } from './api';
import { ToastBanner } from './components/ui';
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
  RequestRecord,
  RiskBehaviorRecord,
  SiemConnector,
  VendorAccess,
  VaultItem,
} from './types';

type NavGroup = {
  heading: string;
  items: ReadonlyArray<{ id: ModuleId; label: string; icon: LucideIcon }>;
};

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
  jit: { title: 'Just-in-Time Access & Approvals', subtitle: 'Maker-checker approval workflows with ticket validation and self-approval prevention.' },
  sessions: { title: 'Session Recording & Monitoring', subtitle: 'Full terminal playback, searchable command timelines, and forced termination.' },
  intelligence: { title: 'AI Privileged Access Intelligence', subtitle: 'UEBA behavior flags, insider risk scoring, and advisory threat evaluation.' },
  assets: { title: 'Banking Infrastructure & Assets', subtitle: 'Complete privileged asset register spanning all 12 banking categories.' },
  database: { title: 'Privileged Database Access', subtitle: 'Oracle, MySQL, and PostgreSQL monitoring with CBS financial boundary protection.' },
  network: { title: 'Network & Security Appliances', subtitle: 'FortiGate, FortiWeb, Cisco, and IPS configuration diffing and approval.' },
  swift: { title: 'SWIFT Privileged Protection', subtitle: 'Dedicated isolated Alliance Access security profile and CSP compliance controls.' },
  vendors: { title: 'Vendor & Third-Party Access', subtitle: 'Contract-bound external support access, IP allowlisting, and emergency revocation.' },
  compliance: { title: 'Compliance, Audit & Governance', subtitle: 'Cryptographically hash-chained audit ledger with NBE/INSA, SWIFT CSP & ISO 27001 mapping.' },
  siem: { title: 'SIEM & Incident Response', subtitle: 'Elastic SIEM, BESPM/ITSM integrations, and human-governed containment playbooks.' },
  operations: { title: 'Operations, HA & DR', subtitle: 'Multi-node availability, certificate lifecycle, storage capacity, and R1–R7 mapping.' },
};

export default function App() {
  const [active, setActive] = useState<ModuleId>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [operator, setOperator] = useState(OPERATOR_PRESETS[0].subject);
  const [apiConnected, setApiConnected] = useState<'Checking' | 'Connected' | 'Unavailable'>('Checking');
  const [openJitModalSignal, setOpenJitModalSignal] = useState(false);

  const [toast, setToast] = useState<{ message: string; tone: 'info' | 'success' | 'error' } | null>(null);

  const [overview, setOverview] = useState<OverviewSnapshot | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [users, setUsers] = useState<PamUser[]>([]);
  const [vaultItems, setVaultItems] = useState<VaultItem[]>([]);
  const [requests, setRequests] = useState<RequestRecord[]>([]);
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

  const loadAll = useCallback(async () => {
    try {
      const [
        ov,
        as,
        us,
        vt,
        rq,
        se,
        bh,
        db,
        nc,
        vn,
        gw,
        au,
        sm,
      ] = await Promise.all([
        apiFetch<OverviewSnapshot>('/api/v1/overview'),
        apiFetch<Asset[]>('/api/v1/assets'),
        apiFetch<PamUser[]>('/api/v1/users'),
        apiFetch<VaultItem[]>('/api/v1/vault'),
        apiFetch<RequestRecord[]>('/api/v1/access-requests'),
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
      setSessions(se);
      setBehaviors(bh);
      setDbActivities(db);
      setNetChanges(nc);
      setVendors(vn);
      setGateways(gw);
      setAuditEvents(au);
      setSiemData(sm);
      setApiConnected('Connected');
    } catch {
      setApiConnected('Unavailable');
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  function handleOperatorChange(nextSubject: string) {
    setApiOperator(nextSubject);
    setOperator(nextSubject);
    notify(`Switched active operator identity to ${nextSubject}.`, 'info');
  }

  function handleNavigate(mod: ModuleId) {
    setActive(mod);
    setMobileMenuOpen(false);
  }

  const meta = MODULE_TITLES[active];
  const pendingCount = requests.filter((r) => r.status === 'PENDING').length;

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

      <div className="px-4 py-3.5 border-t border-[#172338] text-[11px] text-slate-400 shrink-0">
        <div className="flex items-center justify-between">
          <span>API Status</span>
          <span className={apiConnected === 'Connected' ? 'text-emerald-400 font-medium' : 'text-amber-400 font-medium'}>
            {apiConnected}
          </span>
        </div>
        <div className="text-slate-500 mt-1">15 enterprise modules · R1–R7</div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#090e1a] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-[252px] shrink-0 bg-[#0b111e] border-r border-[#172338] sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-[268px] max-w-[85vw] bg-[#0b111e] border-r border-[#1e2d48] h-full">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb | Operator Selector | Primary Action */}
        <header className="sticky top-0 z-30 h-16 bg-[#090e1a]/95 backdrop-blur border-b border-[#172338] px-4 lg:px-7 flex items-center justify-between gap-4">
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

          <div className="flex items-center gap-2.5 shrink-0">
            <select
              value={operator}
              onChange={(e) => handleOperatorChange(e.target.value)}
              title="Switch active operator identity to test maker-checker separation of duties"
              className="hidden md:block px-2.5 py-1.5 text-xs bg-[#0f1625] border border-[#1e2d48] rounded-lg text-slate-200 max-w-[230px] truncate cursor-pointer focus:outline-none focus:border-blue-500"
            >
              {OPERATOR_PRESETS.map((p) => (
                <option key={p.subject} value={p.subject}>{p.label}</option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => {
                setActive('jit');
                setOpenJitModalSignal(true);
              }}
              className="px-3.5 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus size={14} /> New Request
            </button>
          </div>
        </header>

        {/* Active Module Workspace */}
        <main className="flex-1 p-4 lg:p-7 max-w-[1600px] w-full mx-auto space-y-5">
          <div>
            <h1 className="text-xl font-semibold text-white tracking-tight">{meta.title}</h1>
            <p className="text-xs text-slate-400 mt-1">{meta.subtitle}</p>
          </div>

          {active === 'overview' && <OverviewModule data={overview} onNavigate={handleNavigate} />}
          {active === 'identity' && <IdentityModule users={users} onRefresh={loadAll} onNotify={notify} />}
          {active === 'gateways' && <GatewayModule gateways={gateways} />}
          {active === 'vault' && <VaultModule items={vaultItems} onRefresh={loadAll} onNotify={notify} />}
          {active === 'jit' && (
            <JitModule
              requests={requests}
              assets={assets}
              currentOperator={operator}
              openNewModalSignal={openJitModalSignal}
              onClearNewModalSignal={() => setOpenJitModalSignal(false)}
              onRefresh={loadAll}
              onNotify={notify}
            />
          )}
          {active === 'sessions' && (
            <SessionRecordingModule sessions={sessions} onRefresh={loadAll} onNotify={notify} />
          )}
          {active === 'intelligence' && (
            <AiIntelligenceModule behaviors={behaviors} onRefresh={loadAll} onNotify={notify} />
          )}
          {active === 'assets' && <AssetsModule assets={assets} onRefresh={loadAll} onNotify={notify} />}
          {active === 'database' && <DatabaseAccessView activities={dbActivities} />}
          {active === 'network' && (
            <NetworkSecurityView changes={netChanges} onRefresh={loadAll} onNotify={notify} />
          )}
          {active === 'swift' && <SwiftProtectionView assets={assets} requests={requests} />}
          {active === 'vendors' && (
            <VendorAccessView vendors={vendors} onRefresh={loadAll} onNotify={notify} />
          )}
          {active === 'compliance' && <ComplianceAuditView events={auditEvents} onNotify={notify} />}
          {active === 'siem' && (
            <SiemResponseView
              connectors={siemData.connectors}
              containmentLog={siemData.containmentLog}
              onRefresh={loadAll}
              onNotify={notify}
            />
          )}
          {active === 'operations' && <OperationsHaView />}
        </main>
      </div>

      <ToastBanner
        message={toast?.message ?? null}
        tone={toast?.tone}
        onDismiss={() => setToast(null)}
      />
    </div>
  );
}
