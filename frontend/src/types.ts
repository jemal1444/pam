export type ModuleId =
  | 'overview'
  | 'identity'
  | 'gateways'
  | 'vault'
  | 'jit'
  | 'sessions'
  | 'intelligence'
  | 'assets'
  | 'database'
  | 'network'
  | 'swift'
  | 'vendors'
  | 'compliance'
  | 'siem'
  | 'operations';

export type Asset = {
  id: string;
  name: string;
  hostname: string;
  ip: string;
  category:
    | 'Core Banking'
    | 'Digital Banking'
    | 'Payment Systems'
    | 'SWIFT'
    | 'Database'
    | 'Application'
    | 'Infrastructure'
    | 'Network'
    | 'Security'
    | 'Identity'
    | 'Container'
    | 'Third-Party';
  protocol: string;
  environment: 'PROD' | 'UAT' | 'DR';
  criticality: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  ownerTeam: string;
  osVersion: string;
  compliance: 'Compliant' | 'Attention' | 'Non-Compliant';
  eolStatus: 'Supported' | 'EOSL Soon' | 'Unsupported';
  privilegedAccounts: number;
  lastScanned: string;
};

export type PamUser = {
  id: string;
  username: string;
  fullName: string;
  email: string;
  department: string;
  branch: string;
  roles: string[];
  source: 'AD / LDAPS' | 'Keycloak SSO' | 'Local Break-Glass' | 'Vendor IdP';
  mfaMethod: 'WebAuthn' | 'TOTP' | 'FIDO2 + TOTP' | 'Bypass Risk';
  status: 'Active' | 'Dormant' | 'Disabled' | 'Temporary';
  riskScore: number;
  lastLogin: string;
  createdAt: string;
  recertified: boolean;
};

export type VaultItem = {
  id: string;
  vaultName: string;
  accountName: string;
  targetHost: string;
  secretRef: string;
  credentialType: 'Password' | 'SSH Key' | 'DB Service' | 'API Token' | 'Network Secret' | 'Dynamic Lease';
  owner: string;
  rotationPolicy: string;
  lastRotated: string;
  nextRotation: string;
  rotationStatus: 'Compliant' | 'Due Soon' | 'Failed';
  checkedOutBy: string | null;
  checkoutExpires: string | null;
  accessCount30d: number;
  exposureDetected: boolean;
};

export type ApprovalStep = {
  stage: number;
  label: string;
  requiredRoles: string[];
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  approver: string | null;
  decidedAt: string | null;
  comment: string | null;
};

export type RequestRecord = {
  id: string;
  assetId: string;
  assetName: string;
  requester: string;
  department: string;
  justification: string;
  ticketReference: string;
  requestedMinutes: number;
  accessLevel: 'READ_ONLY' | 'STANDARD_ADMIN' | 'ELEVATED_ROOT' | 'BREAK_GLASS';
  approvalChain: string;
  approvalSteps: ApprovalStep[];
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'REVOKED' | 'EXPIRED';
  approver: string | null;
  comment: string | null;
  isBreakGlass: boolean;
  slaRemainingMins: number;
  slaExpiresAt: string | null;
  createdAt: string;
  expiresAt: string | null;
};

export type ScheduleFrequency = 'DAILY' | 'WEEKLY' | 'MONTHLY';

export type RecurringSchedule = {
  id: string;
  name: string;
  assetId: string;
  assetName: string;
  requester: string;
  department: string;
  ticketReference: string;
  justification: string;
  accessLevel: RequestRecord['accessLevel'];
  frequency: ScheduleFrequency;
  daysOfWeek: number[];
  dayOfMonth: number;
  startTimeUtc: string;
  durationMinutes: number;
  endDate: string | null;
  status: 'ACTIVE' | 'PAUSED';
  approvalStatus: 'PENDING' | 'APPROVED' | 'REJECTED';
  approvedBy: string | null;
  lastRunAt: string | null;
  nextRunAt: string;
  runCount: number;
  createdAt: string;
};

export type SessionCommand = {
  offsetSec: number;
  timestamp: string;
  command: string;
  output: string;
  flagged: boolean;
  flagReason?: string;
};

export type SessionBookmark = {
  id: string;
  offsetSec: number;
  timestamp: string;
  label: string;
  createdBy: string;
  createdAt: string;
};

export type RecordedSession = {
  id: string;
  user: string;
  role: string;
  target: string;
  assetCategory: string;
  protocol: string;
  sourceIp: string;
  gatewayNode: string;
  status: 'Live' | 'Recorded' | 'Terminated' | 'Flagged';
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  startedAt: string;
  durationSec: number;
  recordingHash: string;
  recordingStore: string;
  watermarked: boolean;
  fileTransfers: number;
  clipboardEvents: number;
  ticketRef: string;
  commands: SessionCommand[];
  bookmarks?: SessionBookmark[];
};

export type InfraConnector = {
  id: string;
  name: string;
  category: 'Identity' | 'Network & FW' | 'Core & SWIFT' | 'Servers & DB' | 'Cloud & API';
  vendor: string;
  protocol: string;
  endpoint: string;
  status: 'Connected' | 'Degraded' | 'Disconnected';
  latencyMs: number;
  syncedObjects: number;
  lastSync: string;
  lastTested: string;
  description: string;
};

export type AuditEvent = {
  id: number;
  eventId: string;
  actor: string;
  eventType: string;
  resourceType: string;
  resourceId: string;
  framework: string;
  summary: string;
  previousHash: string;
  eventHash: string;
  createdAt: string;
};

export type RiskBehaviorRecord = {
  id: string;
  timeUtc: string;
  user: string;
  department: string;
  role: string;
  eventName: string;
  resource: string;
  category: 'CBS' | 'SWIFT' | 'DB' | 'Network' | 'IAM' | 'Cloud';
  flags: {
    impossibleTravel: number;
    unusualIsp: number;
    unusualTime: number;
    rareAction: number;
    privEscalation: number;
    newDevice: number;
    burstActivity: number;
  };
  anomalyScore: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  reasons: string[];
  sourceIp: string;
  isp: string;
  device: string;
  disposition: 'OPEN' | 'INVESTIGATING' | 'MITIGATED';
};

export type VendorAccess = {
  id: string;
  vendorOrg: string;
  contactName: string;
  email: string;
  sponsor: string;
  contractRef: string;
  allowedIps: string[];
  targetSystems: string[];
  supportWindow: string;
  mfaEnforced: boolean;
  recordingEnforced: boolean;
  fileTransferBlocked: boolean;
  expiresAt: string;
  status: 'Active' | 'Pending' | 'Expired' | 'Revoked';
};

export type DatabaseActivity = {
  id: string;
  timestamp: string;
  dbaUser: string;
  dbName: string;
  engine: 'Oracle' | 'MySQL' | 'PostgreSQL';
  statementType: 'SELECT' | 'DDL' | 'DML' | 'EXPORT' | 'GRANT' | 'PROC';
  targetObject: string;
  rowsAffected: number;
  sensitiveTable: boolean;
  ticketRef: string;
  status: 'Allowed' | 'Flagged' | 'Blocked';
  snippet: string;
};

export type NetworkChange = {
  id: string;
  device: string;
  vendor: 'FortiGate' | 'FortiWeb' | 'Cisco' | 'IPS/IDS';
  operator: string;
  changeSummary: string;
  ticketRef: string;
  approvalStatus: 'Approved' | 'Pending' | 'Unauthorized';
  backupHash: string;
  diffPreview: string;
  timestamp: string;
};

export type GatewayNode = {
  id: string;
  name: string;
  region: string;
  protocols: string[];
  activeSessions: number;
  maxSessions: number;
  cpuPct: number;
  memPct: number;
  latencyMs: number;
  status: 'Healthy' | 'Degraded' | 'Failover';
  certExpiresDays: number;
  nlaEnforced: boolean;
  recordingReady: boolean;
};

export type SiemConnector = {
  id: string;
  name: string;
  category: string;
  endpoint: string;
  status: 'Connected' | 'Degraded' | 'Pending';
  events24h: number;
  lastSync: string;
  description: string;
};

export type ContainmentAction = {
  id: string;
  action: string;
  target: string;
  operator: string;
  incidentRef: string;
  status: 'Completed' | 'Awaiting Approval';
  timestamp: string;
};

export type OverviewSnapshot = {
  kpis: {
    totalAssets: number;
    criticalAssets: number;
    totalUsers: number;
    dormantAccounts: number;
    mfaBypassRisk: number;
    activeSessions: number;
    recordedCoveragePct: number;
    pendingApprovals: number;
    criticalAlerts: number;
    highAlerts: number;
    rotationCompliance: number;
    postureScore: number;
    blockedViolations24h: number;
    unmanagedAccounts: number;
  };
  assets: Asset[];
  recentSessions: RecordedSession[];
  pendingRequests: RequestRecord[];
  topAnomalies: RiskBehaviorRecord[];
  gateways: GatewayNode[];
  auditCount: number;
};

export type ScoreResult = {
  risk_score: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  reasons: string[];
  decision: 'REVIEW_REQUIRED' | 'ADVISORY_ONLY';
  autonomous_access_grant: boolean;
};

export const BANKING_ROLES = [
  { role: 'PAM Super Administrator', scope: 'Platform configuration & HA nodes', sod: 'Cannot approve own JIT grants or erase audit logs', users: 1 },
  { role: 'PAM Security Administrator', scope: 'Security policies, rotation rules & vault governance', sod: 'Separated from CBS/SWIFT operational execution', users: 2 },
  { role: 'IS Security Officer', scope: 'Security oversight & maker-checker policy authority', sod: 'Independent reviewer of high-risk requests', users: 2 },
  { role: 'System Administrator', scope: 'Authorized Linux, Windows & virtualization targets', sod: 'No direct vault secret reveal; JIT only', users: 8 },
  { role: 'Database Administrator', scope: 'Oracle, MySQL & PostgreSQL administrative access', sod: 'No financial transaction write bypass', users: 4 },
  { role: 'Network Administrator', scope: 'Cisco switches, routers, firewalls & VPN', sod: 'Firewall edits require ticket & peer review', users: 3 },
  { role: 'SWIFT Security Officer', scope: 'Dedicated SWIFT privileged access governance', sod: 'Mandatory dual custody with IS Security', users: 2 },
  { role: 'CBS Administrator', scope: 'Core banking app & middleware administration', sod: 'Cannot approve own production access', users: 5 },
  { role: 'Access Requester', scope: 'Submit time-bound JIT requests with ticket refs', sod: 'Explicitly blocked from self-approval', users: 18 },
  { role: 'Access Approver', scope: 'Approve or reject JIT access requests', sod: 'Must differ from requester identity', users: 6 },
  { role: 'Internal Auditor', scope: 'Read-only audit ledger, recordings & evidence', sod: 'No write, session launch, or vault access', users: 3 },
  { role: 'SOC Analyst', scope: 'Monitor UEBA alerts, SIEM correlation & containment', sod: 'Consequential user disable requires approval', users: 4 },
  { role: 'Vendor Administrator', scope: 'Restricted third-party support targets', sod: 'IP allowlisted, no outbound file transfers', users: 3 },
  { role: 'Executive Management', scope: 'Read-only posture score & compliance analytics', sod: 'No operational system access', users: 5 },
];

export const R1_R7_ROADMAP = [
  { release: 'R1', modules: 'Identity, MFA, RBAC, Assets', deliverable: 'Centralized identity governance & 12-category asset register', status: 'Active' },
  { release: 'R2', modules: 'SSH, RDP, Web, DB Gateways', deliverable: 'Secure connection broker with protocol policies & isolation', status: 'Active' },
  { release: 'R3', modules: 'Vault, Rotation, Credentials', deliverable: 'Zero-exposure secret references & automated rotation', status: 'Active' },
  { release: 'R4', modules: 'JIT, Approvals, Break-Glass', deliverable: 'Time-bound maker-checker workflow with SLA enforcement', status: 'Active' },
  { release: 'R5', modules: 'Recording, Audit, Evidence', deliverable: 'Full playback, WORM references & SHA-256 hash chain', status: 'Active' },
  { release: 'R6', modules: 'AI, UEBA, Risk Intelligence', deliverable: 'Explainable anomaly matrix & advisory risk scoring', status: 'Active' },
  { release: 'R7', modules: 'HA, DR, Compliance, SIEM, Ops', deliverable: 'Multi-node HA, Elastic SIEM/BESPM & regulatory reports', status: 'Active' },
];

export const OPERATOR_PRESETS = [
  { subject: 'sara.approver', label: 'Sara Mekonnen (IS Security Approver)' },
  { subject: 'abebe.cbs', label: 'Abebe Tadesse (CBS Admin / Requester)' },
  { subject: 'hiwot.swift', label: 'Hiwot Alemayehu (SWIFT Security Officer)' },
  { subject: 'mulu.soc', label: 'Mulugeta Kebede (SOC Analyst)' },
  { subject: 'tigist.audit', label: 'Tigist Hailu (Internal Auditor)' },
];
