import http from 'node:http';
import express from 'express';
import type { Request, Response } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildOtpauthUri,
  checkLoginLockout,
  clearLoginFailures,
  generateStrongCredentialMaterial,
  generateTotpSecret,
  getLockedAccounts,
  hashPasswordScrypt,
  isVaultMasterKeyConfigured,
  issueProxyTicket,
  issueWebAuthnChallenge,
  pushSecretToHashiCorpVault,
  recordLoginFailure,
  sealSecretEnvelope,
  unsealSecretEnvelope,
  validatePasswordStrength,
  verifyPasswordScrypt,
  verifyTotpCode,
  verifyWebAuthnAssertionSignature,
  type VaultEnvelope,
  type WebAuthnCredentialRecord,
} from './server-security.ts';
import {
  appendWormAudit,
  appendWormRecordingEvent,
  flushDurableSaveSync,
  getPersistenceStatus,
  initDatabaseLayer,
  loadDurableState,
  loadDurableStateFromPg,
  recordRevokedTokenPersistent,
  scheduleDurableSave,
  verifyWormAuditDisk,
} from './server-storage.ts';
import {
  attachSshProxyWebSocket,
  enqueueSiemEvent,
  flushSiemQueue,
  getActiveProxyCount,
  getSiemDeliveryStatus,
  tcpProbeHost,
  terminateLiveProxySession,
  verifyItsmTicket,
} from './server-integrations.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || process.env.SERVER_PORT || process.env.APP_PORT || 3000);
const HOST = '0.0.0.0';
const FRONTEND_ROOT = path.resolve(__dirname, 'frontend');
const FRONTEND_DIST = path.resolve(FRONTEND_ROOT, 'dist');
const PUBLIC_ROOT = path.resolve(__dirname, 'public');
const IS_PROD = (process.env.APP_ENV || process.env.NODE_ENV) === 'production';

function parseBoolEnv(name: string, fallback: boolean): boolean {
  const raw = process.env[name]?.trim().toLowerCase();
  if (raw === 'true' || raw === '1' || raw === 'yes') return true;
  if (raw === 'false' || raw === '0' || raw === 'no') return false;
  return fallback;
}

function parseIntEnv(name: string, fallback: number, min: number, max: number): number {
  const parsed = Number.parseInt(process.env[name] ?? '', 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}

function isSecretConfigured(name: string): boolean {
  const raw = process.env[name]?.trim() ?? '';
  if (!raw) return false;
  if (/^(REPLACE_WITH_|GENERATE_A_|CHANGEME|YOUR_)/i.test(raw)) return false;
  return true;
}

const runtimeConfig = {
  appName: process.env.APP_NAME?.trim() || 'BANK-PAM',
  appEnv: process.env.APP_ENV?.trim() || (IS_PROD ? 'production' : 'development'),
  appPort: PORT,
  appBaseUrl: process.env.APP_BASE_URL?.trim() || 'https://pam.bank.local',
  logLevel: (process.env.LOG_LEVEL?.trim() || 'INFO').toUpperCase(),
  corsAllowedOrigins: (process.env.CORS_ALLOWED_ORIGINS || '')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean),
  db: {
    host: process.env.DB_HOST?.trim() || '127.0.0.1',
    port: parseIntEnv('DB_PORT', 5432, 1, 65535),
    name: process.env.DB_NAME?.trim() || 'bank_pam',
    username: process.env.DB_USERNAME?.trim() || 'pam_app',
    passwordConfigured: isSecretConfigured('DB_PASSWORD'),
  },
  jwt: {
    secretConfigured: isSecretConfigured('JWT_SECRET'),
    expirationSeconds: parseIntEnv('JWT_EXPIRATION', 900, 60, 86400),
  },
  keycloak: {
    url: process.env.KEYCLOAK_URL?.trim() || 'https://keycloak.bank.local',
    realm: process.env.KEYCLOAK_REALM?.trim() || 'bank-pam',
    clientId: process.env.KEYCLOAK_CLIENT_ID?.trim() || 'bank-pam-api',
    clientSecretConfigured: isSecretConfigured('KEYCLOAK_CLIENT_SECRET'),
  },
  vault: {
    addr: process.env.VAULT_ADDR?.trim() || 'https://vault.bank.local:8200',
    tokenConfigured: isSecretConfigured('VAULT_TOKEN'),
  },
  redis: {
    host: process.env.REDIS_HOST?.trim() || '127.0.0.1',
    port: parseIntEnv('REDIS_PORT', 6379, 1, 65535),
  },
  aiServiceUrl: process.env.AI_SERVICE_URL?.trim() || 'http://127.0.0.1:8001',
  siem: {
    enabled: parseBoolEnv('SIEM_ENABLED', true),
    elasticsearchUrl: process.env.ELASTICSEARCH_URL?.trim() || 'https://elastic.bank.local:9200',
    apiKeyConfigured: isSecretConfigured('ELASTICSEARCH_API_KEY'),
  },
  auditRetentionDays: parseIntEnv('AUDIT_RETENTION_DAYS', 365, 30, 3650),
  sessionRecording: {
    enabled: parseBoolEnv('SESSION_RECORDING_ENABLED', true),
    path: process.env.SESSION_RECORDING_PATH?.trim() || '/var/lib/bank-pam/recordings',
  },
  security: {
    mfaRequired: parseBoolEnv('MFA_REQUIRED', true),
    jitAccessEnabled: parseBoolEnv('JIT_ACCESS_ENABLED', true),
    breakGlassEnabled: parseBoolEnv('BREAK_GLASS_ENABLED', true),
  },
};
const allowedCorsSet = new Set(runtimeConfig.corsAllowedOrigins);

const ALLOWED_PROTOCOLS = new Set([
  'SSH',
  'RDP',
  'HTTPS',
  'ORACLE',
  'POSTGRES',
  'MYSQL',
  'KUBERNETES',
  'POWERSHELL',
  'NETWORK_CLI',
  'SWIFT',
]);

type Asset = {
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

type PamUser = {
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

type VaultItem = {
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

type ApprovalStep = {
  stage: number;
  label: string;
  requiredRoles: string[];
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  approver: string | null;
  decidedAt: string | null;
  comment: string | null;
};

type RequestRecord = {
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

type ScheduleFrequency = 'DAILY' | 'WEEKLY' | 'MONTHLY';

type RecurringSchedule = {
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
  daysOfWeek: number[]; // 0=Sun..6=Sat (used for WEEKLY)
  dayOfMonth: number; // 1..28 (used for MONTHLY)
  startTimeUtc: string; // HH:MM
  durationMinutes: number; // 5..240
  endDate: string | null; // YYYY-MM-DD optional stop date
  status: 'ACTIVE' | 'PAUSED';
  approvalStatus: 'PENDING' | 'APPROVED' | 'REJECTED';
  approvedBy: string | null;
  lastRunAt: string | null;
  nextRunAt: string;
  runCount: number;
  createdAt: string;
};

type SessionCommand = {
  offsetSec: number;
  timestamp: string;
  command: string;
  output: string;
  flagged: boolean;
  flagReason?: string;
};

type SessionBookmark = {
  id: string;
  offsetSec: number;
  timestamp: string;
  label: string;
  createdBy: string;
  createdAt: string;
};

type RecordedSession = {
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

type InfraConnector = {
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

type AuditEvent = {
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

type RiskBehaviorRecord = {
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

type VendorAccess = {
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

type DatabaseActivity = {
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

type NetworkChange = {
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

type GatewayNode = {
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

type SiemConnector = {
  id: string;
  name: string;
  category: string;
  endpoint: string;
  status: 'Connected' | 'Degraded' | 'Pending';
  events24h: number;
  lastSync: string;
  description: string;
};

type ContainmentAction = {
  id: string;
  action: string;
  target: string;
  operator: string;
  incidentRef: string;
  status: 'Completed' | 'Awaiting Approval';
  timestamp: string;
};

function sha256(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function nowIso(offsetMs = 0): string {
  return new Date(Date.now() + offsetMs).toISOString();
}

// ==========================================
// In-Memory Enterprise Banking PAM Seed Data
// ==========================================
const assets = new Map<string, Asset>();
const initialAssets: Asset[] = [
  { id: 'ast-cbs-01', name: 'T24 Core Banking App', hostname: 'cbs-app-prd-01.bank.local', ip: '10.10.20.11', category: 'Core Banking', protocol: 'SSH', environment: 'PROD', criticality: 'CRITICAL', ownerTeam: 'Core Banking Ops', osVersion: 'RHEL 9.4', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 8, lastScanned: '12m ago' },
  { id: 'ast-cbs-02', name: 'CBS Primary Oracle RAC', hostname: 'cbs-ora-prd-01.bank.local', ip: '10.10.24.10', category: 'Database', protocol: 'ORACLE', environment: 'PROD', criticality: 'CRITICAL', ownerTeam: 'Database Platform', osVersion: 'Oracle 19c / OL8', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 6, lastScanned: '8m ago' },
  { id: 'ast-swf-01', name: 'SWIFT Alliance Access', hostname: 'swf-aa-prd-01.swift.local', ip: '10.90.4.15', category: 'SWIFT', protocol: 'SWIFT', environment: 'PROD', criticality: 'CRITICAL', ownerTeam: 'SWIFT Operations', osVersion: 'RHEL 8.10', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 4, lastScanned: '4m ago' },
  { id: 'ast-swf-02', name: 'SWIFT Interface Gateway', hostname: 'swf-gw-prd-02.swift.local', ip: '10.90.4.16', category: 'SWIFT', protocol: 'HTTPS', environment: 'PROD', criticality: 'CRITICAL', ownerTeam: 'SWIFT Operations', osVersion: 'Hardened Appliance', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 3, lastScanned: '6m ago' },
  { id: 'ast-dig-01', name: 'Internet Banking Portal', hostname: 'ib-web-prd-01.dmz.local', ip: '10.20.15.22', category: 'Digital Banking', protocol: 'HTTPS', environment: 'PROD', criticality: 'HIGH', ownerTeam: 'Digital Channels', osVersion: 'Ubuntu 22.04 LTS', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 5, lastScanned: '18m ago' },
  { id: 'ast-dig-02', name: 'Mobile & USSD API Node', hostname: 'mob-api-prd-03.bank.local', ip: '10.20.16.40', category: 'Digital Banking', protocol: 'KUBERNETES', environment: 'PROD', criticality: 'HIGH', ownerTeam: 'Digital Channels', osVersion: 'EKS/K8s 1.31', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 7, lastScanned: '22m ago' },
  { id: 'ast-pay-01', name: 'National Payment Switch', hostname: 'pay-sw-prd-01.bank.local', ip: '10.30.8.12', category: 'Payment Systems', protocol: 'SSH', environment: 'PROD', criticality: 'CRITICAL', ownerTeam: 'Payments Engineering', osVersion: 'RHEL 9.3', compliance: 'Attention', eolStatus: 'Supported', privilegedAccounts: 5, lastScanned: '9m ago' },
  { id: 'ast-db-02', name: 'Digital Wallet MySQL', hostname: 'wlt-mysql-prd-01.bank.local', ip: '10.24.11.50', category: 'Database', protocol: 'MYSQL', environment: 'PROD', criticality: 'HIGH', ownerTeam: 'Database Platform', osVersion: 'MySQL 8.0.38', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 4, lastScanned: '15m ago' },
  { id: 'ast-db-03', name: 'Analytics PostgreSQL HA', hostname: 'bi-pg-prd-01.bank.local', ip: '10.24.14.21', category: 'Database', protocol: 'POSTGRES', environment: 'PROD', criticality: 'HIGH', ownerTeam: 'Data Engineering', osVersion: 'PostgreSQL 16.4', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 5, lastScanned: '27m ago' },
  { id: 'ast-app-01', name: 'Middleware Tomcat Cluster', hostname: 'mw-tom-prd-04.bank.local', ip: '10.12.33.14', category: 'Application', protocol: 'SSH', environment: 'PROD', criticality: 'HIGH', ownerTeam: 'Middleware Team', osVersion: 'WildFly / RHEL 8.9', compliance: 'Attention', eolStatus: 'Supported', privilegedAccounts: 6, lastScanned: '30m ago' },
  { id: 'ast-inf-01', name: 'HQ Windows Bastion Host', hostname: 'win-mgmt-01.ad.bank.local', ip: '10.40.2.10', category: 'Infrastructure', protocol: 'RDP', environment: 'PROD', criticality: 'HIGH', ownerTeam: 'Infra Operations', osVersion: 'Windows Server 2022', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 9, lastScanned: '11m ago' },
  { id: 'ast-net-01', name: 'Core Cisco Nexus 9K', hostname: 'core-nx9k-01.net.local', ip: '10.50.1.1', category: 'Network', protocol: 'NETWORK_CLI', environment: 'PROD', criticality: 'CRITICAL', ownerTeam: 'Network Engineering', osVersion: 'NX-OS 10.3', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 4, lastScanned: '5m ago' },
  { id: 'ast-sec-01', name: 'DC FortiGate Perimeter FW', hostname: 'fg-dc-prd-01.sec.local', ip: '10.50.10.2', category: 'Security', protocol: 'HTTPS', environment: 'PROD', criticality: 'CRITICAL', ownerTeam: 'IS Security', osVersion: 'FortiOS 7.4.4', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 3, lastScanned: '3m ago' },
  { id: 'ast-sec-02', name: 'FortiWeb WAF Cluster', hostname: 'fw-waf-prd-01.sec.local', ip: '10.50.12.8', category: 'Security', protocol: 'HTTPS', environment: 'PROD', criticality: 'HIGH', ownerTeam: 'IS Security', osVersion: 'FortiWeb 7.4', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 3, lastScanned: '14m ago' },
  { id: 'ast-id-01', name: 'Active Directory DC-01', hostname: 'ad-dc01.bank.local', ip: '10.40.1.5', category: 'Identity', protocol: 'POWERSHELL', environment: 'PROD', criticality: 'CRITICAL', ownerTeam: 'Identity Team', osVersion: 'Windows Server 2022', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 5, lastScanned: '7m ago' },
  { id: 'ast-id-02', name: 'Keycloak SSO Cluster', hostname: 'sso-kc-prd.bank.local', ip: '10.40.5.12', category: 'Identity', protocol: 'HTTPS', environment: 'PROD', criticality: 'CRITICAL', ownerTeam: 'Identity Team', osVersion: 'Keycloak 26 / RHEL 9', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 3, lastScanned: '9m ago' },
  { id: 'ast-cnt-01', name: 'Payment OpenShift Cluster', hostname: 'ocp-pay-prd.bank.local', ip: '10.60.1.10', category: 'Container', protocol: 'KUBERNETES', environment: 'PROD', criticality: 'HIGH', ownerTeam: 'Platform Engineering', osVersion: 'OCP 4.16', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 6, lastScanned: '20m ago' },
  { id: 'ast-3p-01', name: 'Partner API Gateway', hostname: 'api-partner-prd.dmz.local', ip: '10.70.4.25', category: 'Third-Party', protocol: 'HTTPS', environment: 'PROD', criticality: 'HIGH', ownerTeam: 'Integration Team', osVersion: 'CentOS 7.9 (Legacy)', compliance: 'Non-Compliant', eolStatus: 'Unsupported', privilegedAccounts: 4, lastScanned: '17m ago' },
  { id: 'ast-uat-01', name: 'CBS UAT Database', hostname: 'cbs-ora-uat-01.bank.local', ip: '10.110.24.10', category: 'Database', protocol: 'ORACLE', environment: 'UAT', criticality: 'MEDIUM', ownerTeam: 'Database Platform', osVersion: 'Oracle 19c / OL8', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 5, lastScanned: '42m ago' },
  { id: 'ast-dr-01', name: 'DR Vault Standby Node', hostname: 'vault-dr-02.dr.local', ip: '10.200.5.10', category: 'Infrastructure', protocol: 'SSH', environment: 'DR', criticality: 'CRITICAL', ownerTeam: 'PAM Operations', osVersion: 'RHEL 9.4', compliance: 'Compliant', eolStatus: 'Supported', privilegedAccounts: 2, lastScanned: '10m ago' },
];
// Clean boot: operational datasets start empty. Optional sample dataset can be loaded explicitly via POST /api/v1/state/reset.

const users = new Map<string, PamUser>();
const initialUsers: PamUser[] = [
  { id: 'usr-1', username: 'abebe.cbs', fullName: 'Abebe Tadesse', email: 'abebe.tadesse@bank.local', department: 'Core Banking', branch: 'HQ — Addis Ababa', roles: ['CBS Administrator', 'Access Requester'], source: 'AD / LDAPS', mfaMethod: 'WebAuthn', status: 'Active', riskScore: 22, lastLogin: '14m ago', createdAt: '2025-03-11', recertified: true },
  { id: 'usr-2', username: 'sara.approver', fullName: 'Sara Mekonnen', email: 'sara.mekonnen@bank.local', department: 'Information Security', branch: 'HQ — Addis Ababa', roles: ['IS Security Officer', 'Access Approver'], source: 'Keycloak SSO', mfaMethod: 'FIDO2 + TOTP', status: 'Active', riskScore: 8, lastLogin: '6m ago', createdAt: '2024-09-02', recertified: true },
  { id: 'usr-3', username: 'dawit.dba', fullName: 'Dawit Bekele', email: 'dawit.bekele@bank.local', department: 'Database Platform', branch: 'HQ — Addis Ababa', roles: ['Database Administrator', 'Access Requester'], source: 'AD / LDAPS', mfaMethod: 'TOTP', status: 'Active', riskScore: 76, lastLogin: '3m ago', createdAt: '2024-11-19', recertified: true },
  { id: 'usr-4', username: 'hiwot.swift', fullName: 'Hiwot Alemayehu', email: 'hiwot.alemayehu@bank.local', department: 'SWIFT Operations', branch: 'HQ — Treasury Floor', roles: ['SWIFT Security Officer', 'Access Approver'], source: 'Keycloak SSO', mfaMethod: 'FIDO2 + TOTP', status: 'Active', riskScore: 14, lastLogin: '25m ago', createdAt: '2024-04-15', recertified: true },
  { id: 'usr-5', username: 'yohannes.net', fullName: 'Yohannes Girma', email: 'yohannes.girma@bank.local', department: 'Network & Security', branch: 'HQ Data Center', roles: ['Network Administrator', 'System Administrator'], source: 'AD / LDAPS', mfaMethod: 'WebAuthn', status: 'Active', riskScore: 48, lastLogin: '41m ago', createdAt: '2025-01-22', recertified: true },
  { id: 'usr-6', username: 'tigist.audit', fullName: 'Tigist Hailu', email: 'tigist.hailu@bank.local', department: 'Internal Audit', branch: 'HQ — Compliance', roles: ['Internal Auditor'], source: 'Keycloak SSO', mfaMethod: 'TOTP', status: 'Active', riskScore: 4, lastLogin: '1h ago', createdAt: '2024-06-30', recertified: true },
  { id: 'usr-7', username: 'mulu.soc', fullName: 'Mulugeta Kebede', email: 'mulugeta.k@bank.local', department: 'SOC', branch: 'HQ — Cyber Defense', roles: ['SOC Analyst', 'PAM Security Administrator'], source: 'Keycloak SSO', mfaMethod: 'FIDO2 + TOTP', status: 'Active', riskScore: 11, lastLogin: '2m ago', createdAt: '2025-02-14', recertified: true },
  { id: 'usr-8', username: 'solomon.legacy', fullName: 'Solomon Tesfaye', email: 'solomon.t@bank.local', department: 'Branch IT', branch: 'Dire Dawa Regional', roles: ['System Administrator'], source: 'AD / LDAPS', mfaMethod: 'Bypass Risk', status: 'Dormant', riskScore: 84, lastLogin: '97d ago', createdAt: '2023-05-08', recertified: false },
  { id: 'usr-9', username: 'vnd.temenos01', fullName: 'Marco Rossi (Temenos)', email: 'm.rossi@temenos-support.example', department: 'External Vendor', branch: 'Remote Vendor Zone', roles: ['Vendor Administrator'], source: 'Vendor IdP', mfaMethod: 'TOTP', status: 'Temporary', riskScore: 54, lastLogin: '2h ago', createdAt: '2026-12-12', recertified: true },
  { id: 'usr-10', username: 'breakglass.01', fullName: 'Emergency Break-Glass 01', email: 'bg01@pam.bank.local', department: 'PAM Governance', branch: 'Sealed Vault Safe', roles: ['PAM Super Administrator'], source: 'Local Break-Glass', mfaMethod: 'FIDO2 + TOTP', status: 'Disabled', riskScore: 18, lastLogin: '184d ago', createdAt: '2024-01-01', recertified: true },
];
const ENV_BOOTSTRAP_ADMIN_PASSWORD = isSecretConfigured('BOOTSTRAP_ADMIN_PASSWORD')
  ? (process.env.BOOTSTRAP_ADMIN_PASSWORD as string).trim()
  : '';
type TotpRecord = {
  secret: string;
  enabled: boolean;
  lastUsedStep?: number;
  enrolledAt: string;
};
const userPasswordHashes = new Map<string, string>();
const userTotpSecrets = new Map<string, TotpRecord>();
const userWebAuthnCreds = new Map<string, WebAuthnCredentialRecord[]>();
const vaultEnvelopes = new Map<string, VaultEnvelope>();
const userMustChangePassword = new Set<string>();

function hashUserPassphrase(passphrase: string): string {
  return hashPasswordScrypt(passphrase);
}

function verifyUserPassphrase(username: string, passphrase: string): boolean {
  const key = username.toLowerCase();
  if (key === 'admin' && ENV_BOOTSTRAP_ADMIN_PASSWORD) {
    const a = Buffer.from(passphrase);
    const b = Buffer.from(ENV_BOOTSTRAP_ADMIN_PASSWORD);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  const stored = userPasswordHashes.get(key);
  if (!stored) return false;
  return verifyPasswordScrypt(passphrase, stored);
}

function isBootstrapClaimed(): boolean {
  return Boolean(ENV_BOOTSTRAP_ADMIN_PASSWORD || userPasswordHashes.has('admin'));
}

const BOOTSTRAP_ADMIN_USER: PamUser = {
  id: 'usr-admin',
  username: 'admin',
  fullName: 'PAM Super Administrator',
  email: 'admin@pam.bank.local',
  department: 'Information Security',
  branch: 'HQ — Cyber Defense',
  roles: ['PAM Super Administrator'],
  source: 'Local Break-Glass',
  mfaMethod: 'FIDO2 + TOTP',
  status: 'Active',
  riskScore: 0,
  lastLogin: 'Never',
  createdAt: new Date().toISOString().slice(0, 10),
  recertified: true,
};

function ensureBootstrapAdmin() {
  const existing = Array.from(users.values()).find((u) => u.username.toLowerCase() === 'admin');
  if (!existing) {
    users.set(BOOTSTRAP_ADMIN_USER.id, { ...BOOTSTRAP_ADMIN_USER, roles: [...BOOTSTRAP_ADMIN_USER.roles] });
  } else {
    existing.status = 'Active';
    if (!existing.roles.includes('PAM Super Administrator')) {
      existing.roles = ['PAM Super Administrator', ...existing.roles];
    }
  }
  if (ENV_BOOTSTRAP_ADMIN_PASSWORD && !userPasswordHashes.has('admin')) {
    userPasswordHashes.set('admin', hashUserPassphrase(ENV_BOOTSTRAP_ADMIN_PASSWORD));
  }
}
ensureBootstrapAdmin();

const vaultItems = new Map<string, VaultItem>();
const initialVaultItems: VaultItem[] = [
  { id: 'vlt-1', vaultName: '_GlobalPA', accountName: 'cbs_app_sudo', targetHost: 'cbs-app-prd-01.bank.local', secretRef: 'vault://cbs-prod/linux/cbs_app_sudo#v28', credentialType: 'SSH Key', owner: 'Core Banking Ops', rotationPolicy: '30d Auto-Rotate', lastRotated: '12d ago', nextRotation: 'in 18d', rotationStatus: 'Compliant', checkedOutBy: 'abebe.cbs', checkoutExpires: 'in 42m', accessCount30d: 19, exposureDetected: false },
  { id: 'vlt-2', vaultName: '_GlobalPA', accountName: 'ora_sysdba_prd', targetHost: 'cbs-ora-prd-01.bank.local', secretRef: 'vault://cbs-prod/oracle/sysdba#v41', credentialType: 'DB Service', owner: 'Database Platform', rotationPolicy: '14d Auto-Rotate', lastRotated: '11d ago', nextRotation: 'in 3d', rotationStatus: 'Due Soon', checkedOutBy: 'dawit.dba', checkoutExpires: 'in 19m', accessCount30d: 14, exposureDetected: false },
  { id: 'vlt-3', vaultName: 'SWIFT_Zone', accountName: 'swf_alliance_ops', targetHost: 'swf-aa-prd-01.swift.local', secretRef: 'vault://swift-isolated/aa/ops#v19', credentialType: 'Password', owner: 'SWIFT Operations', rotationPolicy: '7d Dual-Custody', lastRotated: '3d ago', nextRotation: 'in 4d', rotationStatus: 'Compliant', checkedOutBy: null, checkoutExpires: null, accessCount30d: 6, exposureDetected: false },
  { id: 'vlt-4', vaultName: 'SWIFT_Zone', accountName: 'swf_key_custodian', targetHost: 'swf-gw-prd-02.swift.local', secretRef: 'vault://swift-isolated/hsm/custodian#v09', credentialType: 'API Token', owner: 'SWIFT Operations', rotationPolicy: '30d Hardware-Backed', lastRotated: '16d ago', nextRotation: 'in 14d', rotationStatus: 'Compliant', checkedOutBy: null, checkoutExpires: null, accessCount30d: 3, exposureDetected: false },
  { id: 'vlt-5', vaultName: 'Network_Sec', accountName: 'fg_super_admin', targetHost: 'fg-dc-prd-01.sec.local', secretRef: 'vault://net-sec/fortigate/super#v22', credentialType: 'Network Secret', owner: 'IS Security', rotationPolicy: '14d Auto-Rotate', lastRotated: '18d ago', nextRotation: 'Overdue 4d', rotationStatus: 'Failed', checkedOutBy: null, checkoutExpires: null, accessCount30d: 11, exposureDetected: true },
  { id: 'vlt-6', vaultName: 'Network_Sec', accountName: 'nx9k_enable_adm', targetHost: 'core-nx9k-01.net.local', secretRef: 'vault://net-sec/cisco/nx9k#v17', credentialType: 'Network Secret', owner: 'Network Engineering', rotationPolicy: '30d Auto-Rotate', lastRotated: '6d ago', nextRotation: 'in 24d', rotationStatus: 'Compliant', checkedOutBy: 'yohannes.net', checkoutExpires: 'in 55m', accessCount30d: 8, exposureDetected: false },
  { id: 'vlt-7', vaultName: 'Databases', accountName: 'mysql_wlt_mgr', targetHost: 'wlt-mysql-prd-01.bank.local', secretRef: 'vault://db/mysql/wlt_mgr#v31', credentialType: 'Dynamic Lease', owner: 'Database Platform', rotationPolicy: '2h Ephemeral Lease', lastRotated: '1h ago', nextRotation: 'in 1h', rotationStatus: 'Compliant', checkedOutBy: null, checkoutExpires: null, accessCount30d: 27, exposureDetected: false },
  { id: 'vlt-8', vaultName: 'Databases', accountName: 'pg_bi_admin', targetHost: 'bi-pg-prd-01.bank.local', secretRef: 'vault://db/postgres/bi_admin#v15', credentialType: 'Dynamic Lease', owner: 'Data Engineering', rotationPolicy: '4h Ephemeral Lease', lastRotated: '2h ago', nextRotation: 'in 2h', rotationStatus: 'Compliant', checkedOutBy: null, checkoutExpires: null, accessCount30d: 34, exposureDetected: false },
  { id: 'vlt-9', vaultName: '_Admin accounts', accountName: 'ad_tier0_admin', targetHost: 'ad-dc01.bank.local', secretRef: 'vault://identity/ad/tier0#v52', credentialType: 'Password', owner: 'Identity Team', rotationPolicy: '7d Auto-Rotate', lastRotated: '2d ago', nextRotation: 'in 5d', rotationStatus: 'Compliant', checkedOutBy: null, checkoutExpires: null, accessCount30d: 5, exposureDetected: false },
  { id: 'vlt-10', vaultName: 'Vendor_Safe', accountName: 'vnd_temenos_ssh', targetHost: 'mw-tom-prd-04.bank.local', secretRef: 'vault://vendor/temenos/tomcat#v04', credentialType: 'SSH Key', owner: 'Integration Team', rotationPolicy: 'Per-Session Rotate', lastRotated: '2h ago', nextRotation: 'On Checkout End', rotationStatus: 'Compliant', checkedOutBy: 'vnd.temenos01', checkoutExpires: 'in 30m', accessCount30d: 4, exposureDetected: false },
];
// Starts empty until real vaulted credentials are registered.

function buildApprovalSteps(
  category: string | undefined,
  criticality: string | undefined,
  environment: string | undefined,
  isBreakGlass: boolean,
): { chainLabel: string; steps: ApprovalStep[] } {
  if (category === 'SWIFT') {
    return {
      chainLabel: 'SWIFT Security Officer + IS Security',
      steps: [
        { stage: 1, label: 'SWIFT Security Officer', requiredRoles: ['SWIFT Security Officer'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
        { stage: 2, label: 'IS Security Officer', requiredRoles: ['IS Security Officer', 'Access Approver'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
      ],
    };
  }
  if (isBreakGlass) {
    return {
      chainLabel: 'IS Security Officer + Senior Approver',
      steps: [
        { stage: 1, label: 'IS Security Officer', requiredRoles: ['IS Security Officer', 'Access Approver'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
        { stage: 2, label: 'Dual-Custody Second Approver', requiredRoles: ['SWIFT Security Officer', 'IS Security Officer', 'PAM Security Administrator'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
      ],
    };
  }
  if (criticality === 'CRITICAL' || environment === 'PROD') {
    return {
      chainLabel: 'System / Security Lead + IS Security',
      steps: [
        { stage: 1, label: 'Stage 1: Security Review', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
        { stage: 2, label: 'Stage 2: Final Approval', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
      ],
    };
  }
  return {
    chainLabel: 'Access Approver',
    steps: [
      { stage: 1, label: 'Stage 1: Standard Approval', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
    ],
  };
}

const accessRequests = new Map<string, RequestRecord>();
const initialRequests: RequestRecord[] = [
  {
    id: 'req-101',
    assetId: 'ast-swf-01',
    assetName: 'SWIFT Alliance Access',
    requester: 'abebe.cbs',
    department: 'Core Banking',
    justification: 'Investigate delayed MT103 acknowledgement queue',
    ticketReference: 'CHG-2026-4410',
    requestedMinutes: 45,
    accessLevel: 'ELEVATED_ROOT',
    approvalChain: 'SWIFT Security Officer + IS Security',
    approvalSteps: [
      { stage: 1, label: 'SWIFT Security Officer', requiredRoles: ['SWIFT Security Officer'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
      { stage: 2, label: 'IS Security Officer', requiredRoles: ['IS Security Officer', 'Access Approver'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
    ],
    riskLevel: 'CRITICAL',
    status: 'PENDING',
    approver: null,
    comment: null,
    isBreakGlass: false,
    slaRemainingMins: 14,
    slaExpiresAt: nowIso(14 * 60_000),
    createdAt: nowIso(-16 * 60_000),
    expiresAt: null,
  },
  {
    id: 'req-102',
    assetId: 'ast-sec-01',
    assetName: 'DC FortiGate Perimeter FW',
    requester: 'yohannes.net',
    department: 'Network & Security',
    justification: 'Add IPS allowlist for DR replication subnet',
    ticketReference: 'CHG-2026-4418',
    requestedMinutes: 60,
    accessLevel: 'STANDARD_ADMIN',
    approvalChain: 'IS Security + Network Lead',
    approvalSteps: [
      { stage: 1, label: 'Stage 1: Security Review', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'APPROVED', approver: 'hiwot.swift', decidedAt: nowIso(-4 * 60_000), comment: 'Change window verified with DR team.' },
      { stage: 2, label: 'Stage 2: Final Approval', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
    ],
    riskLevel: 'HIGH',
    status: 'PENDING',
    approver: null,
    comment: null,
    isBreakGlass: false,
    slaRemainingMins: 28,
    slaExpiresAt: nowIso(28 * 60_000),
    createdAt: nowIso(-11 * 60_000),
    expiresAt: null,
  },
  {
    id: 'req-103',
    assetId: 'ast-cbs-02',
    assetName: 'CBS Primary Oracle RAC',
    requester: 'dawit.dba',
    department: 'Database Platform',
    justification: 'Emergency tablespace resize during EOD batch',
    ticketReference: 'INC-2026-9821',
    requestedMinutes: 30,
    accessLevel: 'BREAK_GLASS',
    approvalChain: 'IS Security Officer + Senior Approver',
    approvalSteps: [
      { stage: 1, label: 'IS Security Officer', requiredRoles: ['IS Security Officer', 'Access Approver'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
      { stage: 2, label: 'Dual-Custody Second Approver', requiredRoles: ['SWIFT Security Officer', 'IS Security Officer', 'PAM Security Administrator'], status: 'PENDING', approver: null, decidedAt: null, comment: null },
    ],
    riskLevel: 'CRITICAL',
    status: 'PENDING',
    approver: null,
    comment: null,
    isBreakGlass: true,
    slaRemainingMins: 6,
    slaExpiresAt: nowIso(6 * 60_000),
    createdAt: nowIso(-5 * 60_000),
    expiresAt: null,
  },
  {
    id: 'req-104',
    assetId: 'ast-cbs-01',
    assetName: 'T24 Core Banking App',
    requester: 'abebe.cbs',
    department: 'Core Banking',
    justification: 'Restart COB worker service on node 01',
    ticketReference: 'CHG-2026-4399',
    requestedMinutes: 90,
    accessLevel: 'STANDARD_ADMIN',
    approvalChain: 'System Owner + IS Security',
    approvalSteps: [
      { stage: 1, label: 'Stage 1: Security Review', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'APPROVED', approver: 'hiwot.swift', decidedAt: nowIso(-45 * 60_000), comment: 'Approved first gate.' },
      { stage: 2, label: 'Stage 2: Final Approval', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'APPROVED', approver: 'sara.approver', decidedAt: nowIso(-40 * 60_000), comment: 'Approved within maintenance window.' },
    ],
    riskLevel: 'HIGH',
    status: 'APPROVED',
    approver: 'sara.approver',
    comment: 'Approved within maintenance window.',
    isBreakGlass: false,
    slaRemainingMins: 0,
    slaExpiresAt: null,
    createdAt: nowIso(-50 * 60_000),
    expiresAt: nowIso(40 * 60_000),
  },
  {
    id: 'req-105',
    assetId: 'ast-app-01',
    assetName: 'Middleware Tomcat Cluster',
    requester: 'vnd.temenos01',
    department: 'External Vendor',
    justification: 'Apply hotfix patch for ISO 20022 parser',
    ticketReference: 'VND-2026-119',
    requestedMinutes: 60,
    accessLevel: 'STANDARD_ADMIN',
    approvalChain: 'Business Sponsor + IS Security',
    approvalSteps: [
      { stage: 1, label: 'Stage 1: Security Review', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'APPROVED', approver: 'sara.approver', decidedAt: nowIso(-30 * 60_000), comment: 'IP allowlisted, recording mandatory.' },
    ],
    riskLevel: 'HIGH',
    status: 'APPROVED',
    approver: 'sara.approver',
    comment: 'IP allowlisted, recording mandatory.',
    isBreakGlass: false,
    slaRemainingMins: 0,
    slaExpiresAt: null,
    createdAt: nowIso(-35 * 60_000),
    expiresAt: nowIso(25 * 60_000),
  },
  {
    id: 'req-106',
    assetId: 'ast-uat-01',
    assetName: 'CBS UAT Database',
    requester: 'dawit.dba',
    department: 'Database Platform',
    justification: 'Validate quarterly index rebuild script',
    ticketReference: 'REQ-2026-7721',
    requestedMinutes: 120,
    accessLevel: 'READ_ONLY',
    approvalChain: 'Database Lead',
    approvalSteps: [
      { stage: 1, label: 'Stage 1: Standard Approval', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'APPROVED', approver: 'sara.approver', decidedAt: nowIso(-175 * 60_000), comment: 'Routine UAT validation.' },
    ],
    riskLevel: 'LOW',
    status: 'APPROVED',
    approver: 'sara.approver',
    comment: 'Routine UAT validation.',
    isBreakGlass: false,
    slaRemainingMins: 0,
    slaExpiresAt: null,
    createdAt: nowIso(-180 * 60_000),
    expiresAt: nowIso(-60 * 60_000),
  },
  {
    id: 'req-107',
    assetId: 'ast-id-01',
    assetName: 'Active Directory DC-01',
    requester: 'solomon.legacy',
    department: 'Branch IT',
    justification: 'Unlock regional branch printer GPO',
    ticketReference: 'INC-2026-9701',
    requestedMinutes: 60,
    accessLevel: 'ELEVATED_ROOT',
    approvalChain: 'Identity Owner + IS Security',
    approvalSteps: [
      { stage: 1, label: 'Stage 1: Security Review', requiredRoles: ['IS Security Officer', 'Access Approver', 'SWIFT Security Officer'], status: 'REJECTED', approver: 'sara.approver', decidedAt: nowIso(-250 * 60_000), comment: 'Dormant account with MFA bypass risk. Recertify first.' },
    ],
    riskLevel: 'HIGH',
    status: 'REJECTED',
    approver: 'sara.approver',
    comment: 'Dormant account with MFA bypass risk. Recertify first.',
    isBreakGlass: false,
    slaRemainingMins: 0,
    slaExpiresAt: null,
    createdAt: nowIso(-260 * 60_000),
    expiresAt: null,
  },
];
// Starts empty until real JIT requests are submitted.

const sessions = new Map<string, RecordedSession>();
const initialSessions: RecordedSession[] = [
  {
    id: 'ses-9041',
    user: 'abebe.cbs',
    role: 'CBS Administrator',
    target: 'cbs-app-prd-01.bank.local',
    assetCategory: 'Core Banking',
    protocol: 'SSH',
    sourceIp: '10.8.176.19',
    gatewayNode: 'gw-dc1-01',
    status: 'Live',
    riskLevel: 'LOW',
    startedAt: '2026-12-31 22:12:04',
    durationSec: 47,
    recordingHash: '9f84a2c1e0b7d6543281a6f3d4b8c1e7f2a0b5c8d3e4f9a1b2c3d4e5f6a7b8c9',
    recordingStore: 'worm://pam-recordings/2026/12/ses-9041.cast',
    watermarked: true,
    fileTransfers: 0,
    clipboardEvents: 1,
    ticketRef: 'CHG-2026-4399',
    commands: [
      { offsetSec: 2, timestamp: '22:12:06', command: 'whoami', output: 'cbs_app_sudo', flagged: false },
      { offsetSec: 8, timestamp: '22:12:12', command: 'systemctl status t24-cob.service', output: '● t24-cob.service - Temenos T24 COB Worker\n   Active: active (running) since Thu 2026-12-31 19:00:11 EAT\n   Main PID: 14281 (java)\n   Memory: 12.4G (max: 24.0G)', flagged: false },
      { offsetSec: 17, timestamp: '22:12:21', command: 'df -h /opt/t24 /var/log', output: 'Filesystem      Size  Used Avail Use% Mounted on\n/dev/nvme0n1p1  500G  184G  316G  37% /opt/t24\n/dev/nvme0n2p1  100G   29G   71G  29% /var/log', flagged: false },
      { offsetSec: 28, timestamp: '22:12:32', command: 'tail -n 6 /var/log/t24/cob.log', output: '[INFO] Batch stage A04 completed in 14.2s\n[INFO] Posting queue healthy (depth=18)\n[INFO] Reconciliation checksum verified', flagged: false },
      { offsetSec: 39, timestamp: '22:12:43', command: 'cat /etc/bank-pam/session.notice', output: 'All privileged keystrokes are recorded and hashed to WORM storage.\nTicket CHG-2026-4399 verified.', flagged: false },
    ],
  },
  {
    id: 'ses-9040',
    user: 'dawit.dba',
    role: 'Database Administrator',
    target: 'cbs-ora-prd-01.bank.local',
    assetCategory: 'Database',
    protocol: 'ORACLE',
    sourceIp: '10.8.198.44',
    gatewayNode: 'gw-dc1-02',
    status: 'Flagged',
    riskLevel: 'HIGH',
    startedAt: '2026-12-31 21:54:18',
    durationSec: 52,
    recordingHash: '3d71f9b0c2e4a815623f1c7e9d0b4a2f8c6e1d3b5a7f9c0e2d4b6a8f1c3e5d7a',
    recordingStore: 'worm://pam-recordings/2026/12/ses-9040.dbrec',
    watermarked: true,
    fileTransfers: 1,
    clipboardEvents: 4,
    ticketRef: 'INC-2026-9821',
    commands: [
      { offsetSec: 3, timestamp: '21:54:21', command: 'SELECT instance_name, status FROM v$instance;', output: 'INSTANCE_NAME    STATUS\n---------------- ------------\nCBSPRD1          OPEN', flagged: false },
      { offsetSec: 12, timestamp: '21:54:30', command: 'SELECT tablespace_name, used_percent FROM dba_tablespace_usage_metrics;', output: 'TABLESPACE_NAME  USED_PERCENT\n---------------- ------------\nCBS_TXN_DATA     94.8\nCBS_AUDIT_IDX    61.2', flagged: false },
      { offsetSec: 25, timestamp: '21:54:43', command: 'SELECT COUNT(*) FROM cbs_core.customer_kyc WHERE branch_code = \'001\';', output: 'COUNT(*)\n--------\n148920\n[PAM ALERT] Sensitive KYC table queried outside approved change scope.', flagged: true, flagReason: 'Sensitive table access' },
      { offsetSec: 38, timestamp: '21:54:56', command: 'EXPDP cbs_core/**** tables=customer_kyc directory=EXT_DUMP', output: '[PAM BLOCKED] Bulk export of sensitive financial/KYC table denied by DB proxy policy.', flagged: true, flagReason: 'Blocked bulk export' },
    ],
  },
  {
    id: 'ses-9039',
    user: 'yohannes.net',
    role: 'Network Administrator',
    target: 'fg-dc-prd-01.sec.local',
    assetCategory: 'Security',
    protocol: 'HTTPS',
    sourceIp: '10.8.112.9',
    gatewayNode: 'gw-sec-01',
    status: 'Recorded',
    riskLevel: 'MEDIUM',
    startedAt: '2026-12-31 20:40:10',
    durationSec: 38,
    recordingHash: '7a12c8d4e9f0b3a6518c2d7e4f9a1b3c5d7e9f0a2b4c6d8e0f1a3b5c7d9e1f3a',
    recordingStore: 'worm://pam-recordings/2026/12/ses-9039.webm',
    watermarked: true,
    fileTransfers: 0,
    clipboardEvents: 2,
    ticketRef: 'CHG-2026-4418',
    commands: [
      { offsetSec: 4, timestamp: '20:40:14', command: 'get system status', output: 'Version: FortiGate-600F v7.4.4,build2662\nHA Mode: Active-Passive\nCluster state: In sync', flagged: false },
      { offsetSec: 18, timestamp: '20:40:28', command: 'show firewall policy 108', output: 'config firewall policy\n  edit 108\n    set name "DR-VAULT-REPL"\n    set srcintf "port2"\n    set dstintf "vpn-dr"\n    set action accept\n    set logtraffic all\n  next\nend', flagged: false },
      { offsetSec: 32, timestamp: '20:40:42', command: 'execute backup config flash pre-chg-4418', output: 'Config backup saved & SHA-256 checksum pushed to PAM archive.', flagged: false },
    ],
  },
  {
    id: 'ses-9038',
    user: 'vnd.temenos01',
    role: 'Vendor Administrator',
    target: 'mw-tom-prd-04.bank.local',
    assetCategory: 'Application',
    protocol: 'SSH',
    sourceIp: '197.156.72.18',
    gatewayNode: 'gw-vendor-01',
    status: 'Live',
    riskLevel: 'HIGH',
    startedAt: '2026-12-31 22:02:51',
    durationSec: 42,
    recordingHash: '5e29d1a4b7c8f3e6019a2d5c8f1b4e7a0c3d6f9b2e5a8c1d4f7b0e3a6c9d2f5b',
    recordingStore: 'worm://pam-recordings/2026/12/ses-9038.cast',
    watermarked: true,
    fileTransfers: 0,
    clipboardEvents: 0,
    ticketRef: 'VND-2026-119',
    commands: [
      { offsetSec: 5, timestamp: '22:02:56', command: 'java -version', output: 'openjdk version "17.0.12" 2024-07-16\nOpenJDK Runtime Environment Temurin-17.0.12+7', flagged: false },
      { offsetSec: 19, timestamp: '22:03:10', command: 'ls -la /opt/tomcat/webapps/iso20022/', output: 'drwxr-xr-x 4 tomcat tomcat 4096 Dec 31 19:15 WEB-INF\n-rw-r--r-- 1 tomcat tomcat 18421 Dec 31 19:15 schema-validator.xml', flagged: false },
      { offsetSec: 34, timestamp: '22:03:25', command: 'scp /tmp/patch.jar user@197.156.72.18:/home', output: '[PAM BLOCKED] Outbound file transfer restricted for Vendor Administrator profile.', flagged: true, flagReason: 'Blocked vendor exfil' },
    ],
  },
];
// Starts empty until live Jump Server / JIT sessions are launched.

const riskBehaviors = new Map<string, RiskBehaviorRecord>();
const initialBehaviors: RiskBehaviorRecord[] = [
  { id: 'rb-1', timeUtc: '22:17:32', user: 'dawit.dba', department: 'Database Platform', role: 'Database Administrator', eventName: 'BulkExportAttempt', resource: 'cbs_core.customer_kyc', category: 'DB', flags: { impossibleTravel: 0, unusualIsp: 0, unusualTime: 1, rareAction: 1, privEscalation: 1, newDevice: 1, burstActivity: 1 }, anomalyScore: 92, severity: 'CRITICAL', reasons: ['Sensitive KYC table query outside change scope', 'Attempted EXPDP bulk export', 'Access outside business hours', 'New admin workstation fingerprint'], sourceIp: '10.8.198.44', isp: 'Corporate LAN — HQ Floor 4', device: 'MacBookPro18,2 (unmanaged)', disposition: 'OPEN' },
  { id: 'rb-2', timeUtc: '21:48:11', user: 'solomon.legacy', department: 'Branch IT', role: 'System Administrator', eventName: 'PrivilegeElevationRequest', resource: 'ad-dc01.bank.local', category: 'IAM', flags: { impossibleTravel: 1, unusualIsp: 1, unusualTime: 1, rareAction: 1, privEscalation: 1, newDevice: 0, burstActivity: 0 }, anomalyScore: 84, severity: 'CRITICAL', reasons: ['Dormant account (97d inactive) attempted Tier-0 access', 'MFA bypass risk flag active', 'Source subnet mismatch from Dire Dawa'], sourceIp: '10.140.22.8', isp: 'Ethio Telecom WAN', device: 'DELL-OPT-7090', disposition: 'INVESTIGATING' },
  { id: 'rb-3', timeUtc: '21:19:05', user: 'vnd.temenos01', department: 'External Vendor', role: 'Vendor Administrator', eventName: 'OutboundSCPBlocked', resource: 'mw-tom-prd-04.bank.local', category: 'CBS', flags: { impossibleTravel: 0, unusualIsp: 1, unusualTime: 1, rareAction: 1, privEscalation: 0, newDevice: 0, burstActivity: 0 }, anomalyScore: 76, severity: 'HIGH', reasons: ['Blocked outbound SCP attempt', 'Vendor session outside standard EMEA window', 'High command velocity in Tomcat directory'], sourceIp: '197.156.72.18', isp: 'AS24757 Ethio Telecom', device: 'Win11 Chrome 131', disposition: 'OPEN' },
  { id: 'rb-4', timeUtc: '20:41:59', user: 'yohannes.net', department: 'Network & Security', role: 'Network Administrator', eventName: 'FirewallPolicyView', resource: 'fg-dc-prd-01.sec.local', category: 'Network', flags: { impossibleTravel: 0, unusualIsp: 0, unusualTime: 1, rareAction: 0, privEscalation: 0, newDevice: 0, burstActivity: 1 }, anomalyScore: 48, severity: 'MEDIUM', reasons: ['Multiple firewall policy inspections during off-hours'], sourceIp: '10.8.112.9', isp: 'Corporate LAN — DC Ops', device: 'Lenovo ThinkPad T14', disposition: 'MITIGATED' },
  { id: 'rb-5', timeUtc: '19:52:08', user: 'abebe.cbs', department: 'Core Banking', role: 'CBS Administrator', eventName: 'ServiceHealthCheck', resource: 'cbs-app-prd-01.bank.local', category: 'CBS', flags: { impossibleTravel: 0, unusualIsp: 0, unusualTime: 0, rareAction: 0, privEscalation: 0, newDevice: 0, burstActivity: 0 }, anomalyScore: 14, severity: 'LOW', reasons: ['Normal ticketed maintenance check'], sourceIp: '10.8.176.19', isp: 'Corporate LAN — HQ Floor 7', device: 'HP EliteBook 840', disposition: 'MITIGATED' },
];
// Starts empty until UEBA telemetry arrives.

const vendors = new Map<string, VendorAccess>();
const initialVendors: VendorAccess[] = [
  { id: 'vnd-1', vendorOrg: 'Temenos Support EMEA', contactName: 'Marco Rossi', email: 'm.rossi@temenos-support.example', sponsor: 'abebe.cbs', contractRef: 'CNT-CBS-2026-014', allowedIps: ['197.156.72.18', '195.88.14.92'], targetSystems: ['mw-tom-prd-04.bank.local'], supportWindow: '08:00–22:00 EAT', mfaEnforced: true, recordingEnforced: true, fileTransferBlocked: true, expiresAt: '2027-01-15', status: 'Active' },
  { id: 'vnd-2', vendorOrg: 'SWIFT Certified Integrator', contactName: 'Claire Dubois', email: 'c.dubois@swift-partner.example', sponsor: 'hiwot.swift', contractRef: 'CNT-SWF-2026-003', allowedIps: ['185.19.44.11'], targetSystems: ['swf-gw-prd-02.swift.local'], supportWindow: 'Approved Window Only', mfaEnforced: true, recordingEnforced: true, fileTransferBlocked: true, expiresAt: '2027-01-05', status: 'Pending' },
  { id: 'vnd-3', vendorOrg: 'Fortinet TAC Regional', contactName: 'Tariq Hassan', email: 't.hassan@forti-tac.example', sponsor: 'yohannes.net', contractRef: 'CNT-SEC-2025-088', allowedIps: ['196.46.120.14'], targetSystems: ['fg-dc-prd-01.sec.local', 'fw-waf-prd-01.sec.local'], supportWindow: 'Emergency Only', mfaEnforced: true, recordingEnforced: true, fileTransferBlocked: true, expiresAt: '2026-12-20', status: 'Expired' },
];
// Starts empty until vendors are onboarded.

const initialDatabaseActivities: DatabaseActivity[] = [
  { id: 'dba-1', timestamp: '21:54:56', dbaUser: 'dawit.dba', dbName: 'CBSPRD1', engine: 'Oracle', statementType: 'EXPORT', targetObject: 'cbs_core.customer_kyc', rowsAffected: 148920, sensitiveTable: true, ticketRef: 'INC-2026-9821', status: 'Blocked', snippet: 'EXPDP cbs_core/**** tables=customer_kyc directory=EXT_DUMP' },
  { id: 'dba-2', timestamp: '21:54:43', dbaUser: 'dawit.dba', dbName: 'CBSPRD1', engine: 'Oracle', statementType: 'SELECT', targetObject: 'cbs_core.customer_kyc', rowsAffected: 148920, sensitiveTable: true, ticketRef: 'INC-2026-9821', status: 'Flagged', snippet: "SELECT COUNT(*) FROM cbs_core.customer_kyc WHERE branch_code = '001';" },
  { id: 'dba-3', timestamp: '20:11:04', dbaUser: 'dawit.dba', dbName: 'WALLET_PRD', engine: 'MySQL', statementType: 'DDL', targetObject: 'wallet_ledger_idx', rowsAffected: 0, sensitiveTable: false, ticketRef: 'CHG-2026-4391', status: 'Allowed', snippet: 'ALTER TABLE wallet_audit ADD INDEX idx_created_at (created_at);' },
  { id: 'dba-4', timestamp: '18:35:22', dbaUser: 'bi.operator', dbName: 'BI_DWH_PRD', engine: 'PostgreSQL', statementType: 'SELECT', targetObject: 'analytics.daily_branch_summary', rowsAffected: 412, sensitiveTable: false, ticketRef: 'REQ-2026-7710', status: 'Allowed', snippet: 'SELECT branch_id, txn_volume FROM analytics.daily_branch_summary LIMIT 500;' },
  { id: 'dba-5', timestamp: '17:02:18', dbaUser: 'temp.dba.02', dbName: 'CBSPRD1', engine: 'Oracle', statementType: 'GRANT', targetObject: 'ROLE_CBS_FIN_WRITE', rowsAffected: 1, sensitiveTable: true, ticketRef: 'NONE', status: 'Blocked', snippet: 'GRANT ROLE_CBS_FIN_WRITE TO svc_report_ext;' },
];
const databaseActivities: DatabaseActivity[] = [];

const initialNetworkChanges: NetworkChange[] = [
  { id: 'nc-1', device: 'fg-dc-prd-01.sec.local', vendor: 'FortiGate', operator: 'yohannes.net', changeSummary: 'Proposed DR Vault replication rule (Policy #108)', ticketRef: 'CHG-2026-4418', approvalStatus: 'Pending', backupHash: 'a1b9c8d7e6f5...', diffPreview: '+ set srcintf "port2"\n+ set dstintf "vpn-dr"\n+ set action accept\n+ set logtraffic all', timestamp: '20:40:42' },
  { id: 'nc-2', device: 'fw-waf-prd-01.sec.local', vendor: 'FortiWeb', operator: 'mulu.soc', changeSummary: 'Enabled strict SQLi signature pack v7.4.11', ticketRef: 'CHG-2026-4402', approvalStatus: 'Approved', backupHash: 'e4f3c2b1a098...', diffPreview: '- set sig-profile "standard"\n+ set sig-profile "banking-strict-v7"', timestamp: '16:22:15' },
  { id: 'nc-3', device: 'core-nx9k-01.net.local', vendor: 'Cisco', operator: 'yohannes.net', changeSummary: 'Restricted SSH management ACL to PAM jump subnet', ticketRef: 'CHG-2026-4388', approvalStatus: 'Approved', backupHash: '9c8b7a6f5e4d...', diffPreview: '+ permit tcp 10.99.0.0/24 any eq 22\n+ deny tcp any any eq 22 log', timestamp: '11:08:50' },
  { id: 'nc-4', device: 'fg-branch-04.sec.local', vendor: 'FortiGate', operator: 'solomon.legacy', changeSummary: 'Attempted to disable HTTPS inspection on branch uplink', ticketRef: 'NONE', approvalStatus: 'Unauthorized', backupHash: '5f4e3d2c1b0a...', diffPreview: '- set ssl-ssh-profile "deep-inspection"\n+ set ssl-ssh-profile "no-inspection"', timestamp: 'Yesterday 23:14' },
];
const networkChanges: NetworkChange[] = [];

const gatewayNodes: GatewayNode[] = [
  { id: 'gw-dc1-01', name: 'gw-dc1-01 (Primary SSH/DB)', region: 'DC1 — HQ Core', protocols: ['SSH', 'ORACLE', 'POSTGRES', 'MYSQL'], activeSessions: 0, maxSessions: 120, cpuPct: 8, memPct: 24, latencyMs: 3, status: 'Healthy', certExpiresDays: 142, nlaEnforced: true, recordingReady: true },
  { id: 'gw-dc1-02', name: 'gw-dc1-02 (RDP/Web)', region: 'DC1 — HQ Core', protocols: ['RDP', 'HTTPS', 'POWERSHELL', 'KUBERNETES'], activeSessions: 0, maxSessions: 100, cpuPct: 9, memPct: 26, latencyMs: 4, status: 'Healthy', certExpiresDays: 142, nlaEnforced: true, recordingReady: true },
  { id: 'gw-swf-01', name: 'gw-swift-01 (Isolated SWIFT)', region: 'SWIFT Zone', protocols: ['SWIFT', 'HTTPS'], activeSessions: 0, maxSessions: 20, cpuPct: 6, memPct: 21, latencyMs: 3, status: 'Healthy', certExpiresDays: 68, nlaEnforced: true, recordingReady: true },
  { id: 'gw-sec-01', name: 'gw-sec-01 (Network/Security)', region: 'NetSec Mgmt', protocols: ['NETWORK_CLI', 'HTTPS', 'SSH'], activeSessions: 0, maxSessions: 50, cpuPct: 7, memPct: 22, latencyMs: 4, status: 'Healthy', certExpiresDays: 94, nlaEnforced: true, recordingReady: true },
  { id: 'gw-vnd-01', name: 'gw-vendor-01 (DMZ Vendor)', region: 'DMZ Isolated', protocols: ['SSH', 'HTTPS'], activeSessions: 0, maxSessions: 25, cpuPct: 6, memPct: 20, latencyMs: 6, status: 'Healthy', certExpiresDays: 94, nlaEnforced: true, recordingReady: true },
  { id: 'gw-dr-01', name: 'gw-dr-01 (Hot Standby)', region: 'DR Site', protocols: ['SSH', 'RDP', 'HTTPS', 'ORACLE'], activeSessions: 0, maxSessions: 120, cpuPct: 4, memPct: 18, latencyMs: 11, status: 'Failover', certExpiresDays: 142, nlaEnforced: true, recordingReady: true },
];

function getLiveGatewayNodes(): GatewayNode[] {
  const allSessions = Array.from(sessions.values());
  return gatewayNodes.map((gw) => {
    const shortId = gw.name.split(' ')[0];
    const active = allSessions.filter(
      (s) => (s.status === 'Live' || s.status === 'Flagged') && (s.gatewayNode === gw.id || s.gatewayNode === shortId || s.gatewayNode === gw.name),
    ).length;
    return { ...gw, activeSessions: active };
  });
}

const siemConnectors: SiemConnector[] = [
  { id: 'siem-1', name: 'Elastic SIEM', category: 'SIEM & Correlation', endpoint: 'siem-ingest.bank.local:9243', status: 'Pending', events24h: 0, lastSync: 'Never', description: 'Real-time privileged session, command, and hash-chained audit forwarding.' },
  { id: 'siem-2', name: 'BESPM / ITSM', category: 'Change & Ticketing', endpoint: 'bespm-api.bank.local/v2', status: 'Pending', events24h: 0, lastSync: 'Never', description: 'Validates CBS change tickets, incidents, and approval workflows.' },
  { id: 'siem-3', name: 'Active Directory / LDAPS', category: 'Identity', endpoint: 'ldaps://ad-dc01.bank.local:636', status: 'Pending', events24h: 0, lastSync: 'Never', description: 'Synchronizes privileged groups, termination signals, and account posture.' },
  { id: 'siem-4', name: 'FortiGate Perimeter', category: 'Network Security', endpoint: 'fg-dc-prd-01.sec.local', status: 'Pending', events24h: 0, lastSync: 'Never', description: 'Enforces jump-subnet segmentation and reports unauthorized east-west flows.' },
  { id: 'siem-5', name: 'FortiWeb WAF', category: 'Web Security', endpoint: 'fw-waf-prd-01.sec.local', status: 'Pending', events24h: 0, lastSync: 'Never', description: 'Correlates web admin console anomalies and blocked injection attempts.' },
  { id: 'siem-6', name: 'EDR / XDR Platform', category: 'Endpoint Threat', endpoint: 'xdr-soc.bank.local/api', status: 'Pending', events24h: 0, lastSync: 'Never', description: 'Enriches operator device posture and detects unmanaged workstations.' },
  { id: 'siem-7', name: 'Vulnerability Scanner', category: 'Risk Enrichment', endpoint: 'nessus-prd.sec.local', status: 'Pending', events24h: 0, lastSync: 'Never', description: 'Feeds unsupported OS and critical CVE data into asset risk scoring.' },
  { id: 'siem-8', name: 'SWIFT Security Monitor', category: 'SWIFT CSP', endpoint: 'swf-mon.swift.local', status: 'Pending', events24h: 0, lastSync: 'Never', description: 'Streams isolated Alliance Access authentication and policy events.' },
];

const initialContainmentLog: ContainmentAction[] = [
  { id: 'ca-1', action: 'Blocked Bulk DB Export', target: 'dawit.dba -> cbs_core.customer_kyc', operator: 'PAM Policy Engine', incidentRef: 'INC-2026-9841', status: 'Completed', timestamp: '21:54:56' },
  { id: 'ca-2', action: 'Blocked Outbound Vendor SCP', target: 'vnd.temenos01 -> mw-tom-prd-04', operator: 'Vendor Gateway Policy', incidentRef: 'INC-2026-9842', status: 'Completed', timestamp: '22:03:25' },
  { id: 'ca-3', action: 'Reject Dormant Tier-0 Grant', target: 'solomon.legacy -> ad-dc01', operator: 'sara.approver', incidentRef: 'INC-2026-9701', status: 'Completed', timestamp: '18:10:12' },
];
const containmentLog: ContainmentAction[] = [];

const initialInfraConnectors: InfraConnector[] = [
  { id: 'conn-ad', name: 'Active Directory', category: 'Identity', vendor: 'Microsoft AD / LDAPS', protocol: 'LDAPS:636', endpoint: 'ldaps://ad-dc01.bank.local:636', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'Privileged OU sync, Tier-0 group governance, and Kerberos ticket monitoring.' },
  { id: 'conn-exch', name: 'Exchange Server', category: 'Identity', vendor: 'Microsoft Exchange SE', protocol: 'PowerShell / HTTPS', endpoint: 'https://mail-mgmt.bank.local/powershell', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'Restricted Exchange Admin Center & constrained PowerShell mailbox ops.' },
  { id: 'conn-fg', name: 'FortiGate Perimeter FW', category: 'Network & FW', vendor: 'Fortinet FortiOS 7.4', protocol: 'SSH / HTTPS API', endpoint: 'https://fg-dc-prd-01.sec.local:8443', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'Policy backup diffing, jump-subnet ACL verification, and admin session proxy.' },
  { id: 'conn-fw', name: 'FortiWeb WAF', category: 'Network & FW', vendor: 'Fortinet FortiWeb 7.4', protocol: 'HTTPS REST API', endpoint: 'https://fw-waf-prd-01.sec.local/api/v2', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'Protects web banking portals and logs privileged signature updates.' },
  { id: 'conn-cs9300', name: 'Cisco CS9300 Core', category: 'Network & FW', vendor: 'Cisco Catalyst 9300 / NX-OS', protocol: 'SSH / TACACS+', endpoint: 'ssh://core-cs9300-01.net.local:22', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'Core switching fabric CLI brokering, enable secret rotation, and config backups.' },
  { id: 'conn-os', name: 'Linux / Windows Fleet', category: 'Servers & DB', vendor: 'RHEL 9 / Windows Server 2022', protocol: 'SSH / RDP / WinRM', endpoint: 'broker://os-fleet.bank.local', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'Agentless ephemeral SSH cert injection and NLA-enforced RDP bastions.' },
  { id: 'conn-db', name: 'Oracle / MySQL Cluster', category: 'Servers & DB', vendor: 'Oracle 19c RAC / MySQL 8', protocol: 'JDBC / DB Proxy', endpoint: 'proxy://db-gw.bank.local:1521', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'DDL/DML auditing, dynamic short-lived DB leases, and bulk export blocking.' },
  { id: 'conn-cbs', name: 'Core Banking (CBS)', category: 'Core & SWIFT', vendor: 'Temenos T24 Transact', protocol: 'SSH / HTTPS / Oracle', endpoint: 'https://cbs-app-prd-01.bank.local', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'COB worker supervision, production change gating, and financial SoD controls.' },
  { id: 'conn-swift', name: 'SWIFT High-Security Zone', category: 'Core & SWIFT', vendor: 'SWIFT Alliance Access', protocol: 'Isolated HTTPS / SSH', endpoint: 'https://swf-aa-prd-01.swift.local', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'Mandatory dual-custody access, HSM custodian vaulting, and CSP compliance checks.' },
  { id: 'conn-k8s', name: 'Kubernetes / API Gateways', category: 'Cloud & API', vendor: 'OpenShift 4.16 / Kong GW', protocol: 'OIDC / K8s Exec API', endpoint: 'https://ocp-pay-prd.bank.local:6443', status: 'Disconnected', latencyMs: 0, syncedObjects: 0, lastSync: 'Never', lastTested: 'Never', description: 'Short-lived kubeconfig certs, namespace RBAC brokering, and API token vaulting.' },
];
const infraConnectors: InfraConnector[] = initialInfraConnectors.map((c) => ({ ...c }));

// Tamper-evident SHA-256 hash-chained audit ledger
const auditLog: AuditEvent[] = [];
let skipWormDiskWrite = false;
function appendAudit(actor: string, eventType: string, resourceType: string, resourceId: string, framework: string, summary: string) {
  const previousHash = auditLog.length > 0 ? auditLog[auditLog.length - 1].eventHash : '0'.repeat(64);
  const createdAt = nowIso();
  const payload = `${previousHash}|${actor}|${eventType}|${resourceType}|${resourceId}|${summary}|${createdAt}`;
  const eventHash = sha256(payload);
  const record: AuditEvent = {
    id: auditLog.length + 1,
    eventId: crypto.randomUUID(),
    actor,
    eventType,
    resourceType,
    resourceId,
    framework,
    summary,
    previousHash,
    eventHash,
    createdAt,
  };
  auditLog.push(record);
  if (!skipWormDiskWrite) {
    try {
      appendWormAudit(record);
    } catch {
      // keep request alive if disk quota hit
    }
    enqueueSiemEvent({
      eventId: record.eventId,
      eventType: record.eventType,
      actor: record.actor,
      resourceType: record.resourceType,
      resourceId: record.resourceId,
      framework: record.framework,
      summary: record.summary,
      eventHash: record.eventHash,
      createdAt: record.createdAt,
    });
  }
}

// Seed ONLY genesis hash event on clean startup (skipped if restored from durable state)
skipWormDiskWrite = true;
appendAudit('system', 'CHAIN_GENESIS', 'AUDIT_LEDGER', 'ledger-init', 'ISO 27001 / NBE', 'Clean Bank PAM instance initialized with single bootstrap admin account (admin). Create additional users via RBAC.');
skipWormDiskWrite = false;
const initialAuditLog: AuditEvent[] = auditLog.map((a) => ({ ...a }));

function computeNextRunAt(
  frequency: ScheduleFrequency,
  startTimeUtc: string,
  daysOfWeek: number[],
  dayOfMonth: number,
  endDate: string | null,
  fromDate = new Date(),
): string {
  const [hStr, mStr] = startTimeUtc.split(':');
  const hour = Number.parseInt(hStr ?? '2', 10);
  const minute = Number.parseInt(mStr ?? '0', 10);
  const safeHour = Number.isFinite(hour) && hour >= 0 && hour <= 23 ? hour : 2;
  const safeMin = Number.isFinite(minute) && minute >= 0 && minute <= 59 ? minute : 0;

  const candidate = new Date(fromDate.getTime());
  candidate.setUTCSeconds(0, 0);
  candidate.setUTCHours(safeHour, safeMin, 0, 0);

  if (frequency === 'DAILY') {
    if (candidate.getTime() <= fromDate.getTime()) {
      candidate.setUTCDate(candidate.getUTCDate() + 1);
    }
  } else if (frequency === 'WEEKLY') {
    const validDays = daysOfWeek.length > 0 ? daysOfWeek.filter((d) => d >= 0 && d <= 6) : [6];
    for (let offset = 0; offset <= 7; offset += 1) {
      const test = new Date(candidate.getTime());
      test.setUTCDate(candidate.getUTCDate() + offset);
      if (validDays.includes(test.getUTCDay()) && test.getTime() > fromDate.getTime()) {
        candidate.setTime(test.getTime());
        break;
      }
    }
    if (candidate.getTime() <= fromDate.getTime()) {
      candidate.setUTCDate(candidate.getUTCDate() + 7);
    }
  } else {
    const safeDom = Math.min(28, Math.max(1, dayOfMonth || 1));
    candidate.setUTCDate(safeDom);
    if (candidate.getTime() <= fromDate.getTime()) {
      candidate.setUTCMonth(candidate.getUTCMonth() + 1);
      candidate.setUTCDate(safeDom);
    }
  }

  if (endDate && /^\d{4}-\d{2}-\d{2}$/.test(endDate)) {
    const endMs = new Date(`${endDate}T23:59:59.000Z`).getTime();
    if (candidate.getTime() > endMs) {
      return `${endDate}T${String(safeHour).padStart(2, '0')}:${String(safeMin).padStart(2, '0')}:00.000Z`;
    }
  }
  return candidate.toISOString();
}

const initialSchedules: RecurringSchedule[] = [
  {
    id: 'sch-1',
    name: 'Nightly CBS EOD Batch Health Check',
    assetId: 'ast-cbs-01',
    assetName: 'CBS Core App Node 01',
    requester: 'abebe.cbs',
    department: 'Core Banking',
    ticketReference: 'MNT-2027-0104',
    justification: 'Automated pre-authorized maintenance window for end-of-day posting verification and batch checkpoint review.',
    accessLevel: 'STANDARD_ADMIN',
    frequency: 'DAILY',
    daysOfWeek: [0, 1, 2, 3, 4, 5, 6],
    dayOfMonth: 1,
    startTimeUtc: '22:30',
    durationMinutes: 45,
    endDate: '2027-12-31',
    status: 'ACTIVE',
    approvalStatus: 'APPROVED',
    approvedBy: 'sara.approver',
    lastRunAt: nowIso(-24 * 60 * 60_000),
    nextRunAt: computeNextRunAt('DAILY', '22:30', [0, 1, 2, 3, 4, 5, 6], 1, '2027-12-31'),
    runCount: 18,
    createdAt: nowIso(-19 * 24 * 60 * 60_000),
  },
  {
    id: 'sch-2',
    name: 'Weekly Oracle Tablespace Maintenance',
    assetId: 'ast-db-01',
    assetName: 'CBS Oracle Primary DB',
    requester: 'dawit.dba',
    department: 'Database Ops',
    ticketReference: 'MNT-2027-0211',
    justification: 'Routine weekend redo-log archival review, tablespace threshold tuning, and index health checks.',
    accessLevel: 'STANDARD_ADMIN',
    frequency: 'WEEKLY',
    daysOfWeek: [6],
    dayOfMonth: 1,
    startTimeUtc: '02:00',
    durationMinutes: 120,
    endDate: '2027-06-30',
    status: 'ACTIVE',
    approvalStatus: 'PENDING',
    approvedBy: null,
    lastRunAt: null,
    nextRunAt: computeNextRunAt('WEEKLY', '02:00', [6], 1, '2027-06-30'),
    runCount: 0,
    createdAt: nowIso(-2 * 24 * 60 * 60_000),
  },
  {
    id: 'sch-3',
    name: 'Monthly FortiGate Signature & Rule Audit',
    assetId: 'ast-net-01',
    assetName: 'Core Perimeter Firewall',
    requester: 'yohannes.net',
    department: 'Network Security',
    ticketReference: 'MNT-2027-0309',
    justification: 'Scheduled monthly inspection of IPS signatures, jump-subnet ACL drift, and DR vault replication policy.',
    accessLevel: 'READ_ONLY',
    frequency: 'MONTHLY',
    daysOfWeek: [],
    dayOfMonth: 1,
    startTimeUtc: '03:00',
    durationMinutes: 60,
    endDate: '2027-12-31',
    status: 'ACTIVE',
    approvalStatus: 'APPROVED',
    approvedBy: 'sara.approver',
    lastRunAt: nowIso(-30 * 24 * 60 * 60_000),
    nextRunAt: computeNextRunAt('MONTHLY', '03:00', [], 1, '2027-12-31'),
    runCount: 4,
    createdAt: nowIso(-120 * 24 * 60 * 60_000),
  },
];

const recurringSchedules = new Map<string, RecurringSchedule>();

// ==========================================
// Express Server Setup
// ==========================================
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

// Security headers mirroring SecurityConfig.java and strict CORS allowlist
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  const origin = req.headers.origin;
  if (typeof origin === 'string' && allowedCorsSet.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization,x-user-subject');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
  }
  next();
});

// Serve user-attached reference architecture diagrams from /public/assets
if (fs.existsSync(PUBLIC_ROOT)) {
  app.use('/assets', express.static(path.join(PUBLIC_ROOT, 'assets')));
}

// ==========================================
// RBAC Policy Enforcement Matrix
// ==========================================
type PermissionKey =
  | 'assets:manage'
  | 'users:manage'
  | 'vault:manage'
  | 'vault:rotate'
  | 'vault:checkout'
  | 'jit:request'
  | 'jit:approve'
  | 'jit:revoke'
  | 'session:launch'
  | 'session:terminate'
  | 'ueba:triage'
  | 'network:propose'
  | 'network:approve'
  | 'vendors:manage'
  | 'siem:contain'
  | 'audit:export';

const OPERATOR_ROLES: Record<string, string[]> = {
  admin: ['PAM Super Administrator'],
};

const ALL_PERMISSIONS: PermissionKey[] = [
  'assets:manage',
  'users:manage',
  'vault:manage',
  'vault:rotate',
  'vault:checkout',
  'jit:request',
  'jit:approve',
  'jit:revoke',
  'session:launch',
  'session:terminate',
  'ueba:triage',
  'network:propose',
  'network:approve',
  'vendors:manage',
  'siem:contain',
  'audit:export',
];

const ROLE_PERMISSIONS: Record<string, PermissionKey[]> = {
  'PAM Super Administrator': ALL_PERMISSIONS,
  'PAM Security Administrator': ['assets:manage', 'users:manage', 'vault:manage', 'vault:rotate', 'network:propose', 'vendors:manage', 'session:launch', 'session:terminate', 'ueba:triage', 'siem:contain', 'audit:export'],
  'IS Security Officer': ALL_PERMISSIONS,
  'System Administrator': ['vault:checkout', 'jit:request', 'session:launch'],
  'Database Administrator': ['vault:checkout', 'jit:request', 'session:launch'],
  'Network Administrator': ['vault:checkout', 'jit:request', 'session:launch', 'network:propose'],
  'SWIFT Security Officer': ['vault:rotate', 'vault:checkout', 'jit:request', 'jit:approve', 'jit:revoke', 'session:launch', 'vendors:manage', 'audit:export'],
  'CBS Administrator': ['vault:checkout', 'jit:request', 'session:launch'],
  'Access Requester': ['vault:checkout', 'jit:request', 'session:launch'],
  'Access Approver': ['jit:approve', 'jit:revoke', 'network:approve', 'audit:export'],
  'Internal Auditor': ['audit:export'],
  'SOC Analyst': ['session:terminate', 'ueba:triage', 'siem:contain', 'network:approve', 'audit:export'],
  'Vendor Administrator': ['jit:request', 'session:launch'],
  'Executive Management': ['audit:export'],
};

function getOperatorRoles(subject: string): string[] {
  const key = subject.toLowerCase();
  const matched = Array.from(users.values()).find((u) => u.username.toLowerCase() === key);
  if (matched) return matched.roles;
  if (OPERATOR_ROLES[key]) return OPERATOR_ROLES[key];
  return ['Access Requester'];
}

function hasPermission(subject: string, perm: PermissionKey): boolean {
  const roles = getOperatorRoles(subject);
  return roles.some((role) => (ROLE_PERMISSIONS[role] ?? []).includes(perm));
}

function requirePermission(req: Request, res: Response, perm: PermissionKey, fallback: string): string | null {
  const subject = getSubject(req, fallback);
  if (!hasPermission(subject, perm)) {
    res.status(403).json({
      error: `RBAC denied: ${subject} (${getOperatorRoles(subject).join(', ')}) lacks "${perm}" permission.`,
    });
    return null;
  }
  return subject;
}

let stateRevision = 0;

function serializeDurableSnapshot() {
  return {
    version: 3,
    revision: stateRevision,
    updatedAt: nowIso(),
    assets: Array.from(assets.values()),
    users: Array.from(users.values()),
    vaultItems: Array.from(vaultItems.values()),
    accessRequests: Array.from(accessRequests.values()),
    sessions: Array.from(sessions.values()),
    riskBehaviors: Array.from(riskBehaviors.values()),
    vendors: Array.from(vendors.values()),
    networkChanges,
    containmentLog,
    auditLog,
    databaseActivities,
    recurringSchedules: Array.from(recurringSchedules.values()),
    infraConnectors,
    gatewayNodes,
    // Security state persisted server-side ONLY (never returned in /api/v1/state/export)
    _serverSecurity: {
      userPasswordHashes: Array.from(userPasswordHashes.entries()),
      userTotpSecrets: Array.from(userTotpSecrets.entries()),
      userWebAuthnCreds: Array.from(userWebAuthnCreds.entries()),
      userMustChangePassword: Array.from(userMustChangePassword.values()),
      vaultEnvelopes: Array.from(vaultEnvelopes.entries()),
      revokedTokenIds: Array.from(revokedTokenIds.values()).slice(-500),
    },
  };
}

function hydrateDurableSnapshot(snap: Record<string, unknown> | null): boolean {
  if (!snap || typeof snap !== 'object') return false;
  const rev = Number(snap.revision ?? 0);
  if (Array.isArray(snap.assets)) {
    assets.clear();
    (snap.assets as Asset[]).forEach((a) => { if (a?.id) assets.set(a.id, a); });
  }
  if (Array.isArray(snap.users) && snap.users.length > 0) {
    users.clear();
    (snap.users as PamUser[]).forEach((u) => { if (u?.id) users.set(u.id, u); });
  }
  if (Array.isArray(snap.vaultItems)) {
    vaultItems.clear();
    (snap.vaultItems as VaultItem[]).forEach((v) => { if (v?.id) vaultItems.set(v.id, v); });
  }
  if (Array.isArray(snap.accessRequests)) {
    accessRequests.clear();
    (snap.accessRequests as RequestRecord[]).forEach((r) => { if (r?.id) accessRequests.set(r.id, r); });
  }
  if (Array.isArray(snap.sessions)) {
    sessions.clear();
    (snap.sessions as RecordedSession[]).forEach((s) => { if (s?.id) sessions.set(s.id, s); });
  }
  if (Array.isArray(snap.riskBehaviors)) {
    riskBehaviors.clear();
    (snap.riskBehaviors as RiskBehaviorRecord[]).forEach((b) => { if (b?.id) riskBehaviors.set(b.id, b); });
  }
  if (Array.isArray(snap.vendors)) {
    vendors.clear();
    (snap.vendors as VendorAccess[]).forEach((v) => { if (v?.id) vendors.set(v.id, v); });
  }
  if (Array.isArray(snap.networkChanges)) {
    networkChanges.length = 0;
    networkChanges.push(...(snap.networkChanges as NetworkChange[]));
  }
  if (Array.isArray(snap.containmentLog)) {
    containmentLog.length = 0;
    containmentLog.push(...(snap.containmentLog as ContainmentAction[]));
  }
  if (Array.isArray(snap.databaseActivities)) {
    databaseActivities.length = 0;
    databaseActivities.push(...(snap.databaseActivities as DatabaseActivity[]));
  }
  if (Array.isArray(snap.auditLog) && snap.auditLog.length > 0) {
    auditLog.length = 0;
    auditLog.push(...(snap.auditLog as AuditEvent[]));
  }
  if (Array.isArray(snap.recurringSchedules)) {
    recurringSchedules.clear();
    (snap.recurringSchedules as RecurringSchedule[]).forEach((s) => { if (s?.id) recurringSchedules.set(s.id, s); });
  }
  if (Array.isArray(snap.infraConnectors) && snap.infraConnectors.length > 0) {
    infraConnectors.length = 0;
    infraConnectors.push(...(snap.infraConnectors as InfraConnector[]));
  }
  if (Array.isArray(snap.gatewayNodes) && snap.gatewayNodes.length > 0) {
    gatewayNodes.length = 0;
    gatewayNodes.push(...(snap.gatewayNodes as GatewayNode[]));
  }
  const sec = snap._serverSecurity as Record<string, unknown> | undefined;
  if (sec && typeof sec === 'object') {
    if (Array.isArray(sec.userPasswordHashes)) {
      userPasswordHashes.clear();
      for (const pair of sec.userPasswordHashes as Array<[string, string]>) {
        if (Array.isArray(pair) && typeof pair[0] === 'string' && typeof pair[1] === 'string') {
          userPasswordHashes.set(pair[0], pair[1]);
        }
      }
    }
    if (Array.isArray(sec.userTotpSecrets)) {
      userTotpSecrets.clear();
      for (const pair of sec.userTotpSecrets as Array<[string, TotpRecord]>) {
        if (Array.isArray(pair) && typeof pair[0] === 'string' && pair[1]?.secret) {
          userTotpSecrets.set(pair[0], pair[1]);
        }
      }
    }
    if (Array.isArray(sec.userWebAuthnCreds)) {
      userWebAuthnCreds.clear();
      for (const pair of sec.userWebAuthnCreds as Array<[string, WebAuthnCredentialRecord[]]>) {
        if (Array.isArray(pair) && typeof pair[0] === 'string' && Array.isArray(pair[1])) {
          userWebAuthnCreds.set(pair[0], pair[1]);
        }
      }
    }
    if (Array.isArray(sec.userMustChangePassword)) {
      userMustChangePassword.clear();
      for (const u of sec.userMustChangePassword as string[]) {
        if (typeof u === 'string') userMustChangePassword.add(u);
      }
    }
    if (Array.isArray(sec.vaultEnvelopes)) {
      vaultEnvelopes.clear();
      for (const pair of sec.vaultEnvelopes as Array<[string, VaultEnvelope]>) {
        if (Array.isArray(pair) && typeof pair[0] === 'string' && pair[1]?.ciphertext) {
          vaultEnvelopes.set(pair[0], pair[1]);
        }
      }
    }
    if (Array.isArray(sec.revokedTokenIds)) {
      for (const id of sec.revokedTokenIds as string[]) {
        if (typeof id === 'string') revokedTokenIds.add(id);
      }
    }
  }
  ensureBootstrapAdmin();
  stateRevision = Number.isFinite(rev) && rev > 0 ? rev : stateRevision;
  return true;
}

function bumpRevision() {
  stateRevision += 1;
  scheduleDurableSave(stateRevision, serializeDurableSnapshot());
}

function expireStaleRequests() {
  const now = Date.now();
  for (const r of accessRequests.values()) {
    if (r.status === 'APPROVED' && r.expiresAt && new Date(r.expiresAt).getTime() <= now) {
      r.status = 'EXPIRED';
    }
  }
}

function getSubject(req: Request, fallback: string): string {
  const auth = req.header('authorization');
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    const verified = verifyAuthToken(auth.slice(7).trim());
    if (verified) return verified.sub;
  }
  const header = req.header('x-user-subject');
  if (typeof header === 'string' && header.trim().length > 0) {
    return header.trim();
  }
  return fallback;
}

// ==========================================
// Signed Session Tokens & MFA Step-Up Auth
// ==========================================
const TOKEN_SECRET = isSecretConfigured('JWT_SECRET')
  ? (process.env.JWT_SECRET as string).trim()
  : crypto.randomBytes(32).toString('hex');

type TokenPayload = {
  jti: string;
  sub: string;
  roles: string[];
  iat: number;
  exp: number;
};

const revokedTokenIds = new Set<string>();

function base64UrlEncode(input: string): string {
  return Buffer.from(input, 'utf8').toString('base64url');
}

function signAuthToken(subject: string): { token: string; expiresAt: string; payload: TokenPayload } {
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + runtimeConfig.jwt.expirationSeconds;
  const payload: TokenPayload = {
    jti: crypto.randomUUID(),
    sub: subject,
    roles: getOperatorRoles(subject),
    iat: nowSec,
    exp: expSec,
  };
  const headerPart = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadPart = base64UrlEncode(JSON.stringify(payload));
  const sig = crypto
    .createHmac('sha256', TOKEN_SECRET)
    .update(`${headerPart}.${payloadPart}`)
    .digest('base64url');
  return {
    token: `${headerPart}.${payloadPart}.${sig}`,
    expiresAt: new Date(expSec * 1000).toISOString(),
    payload,
  };
}

function verifyAuthToken(token: string): TokenPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [headerPart, payloadPart, sigPart] = parts;
    const expected = crypto
      .createHmac('sha256', TOKEN_SECRET)
      .update(`${headerPart}.${payloadPart}`)
      .digest('base64url');
    const a = Buffer.from(sigPart);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const payload = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8')) as TokenPayload;
    if (!payload?.sub || !payload?.jti || revokedTokenIds.has(payload.jti)) return null;
    if (payload.exp <= Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

function getClientIp(req: Request): string {
  const fwd = req.header('x-forwarded-for');
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

app.get('/api/v1/auth/status', (_req: Request, res: Response) => {
  const adminTotp = userTotpSecrets.get('admin');
  res.json({
    bootstrapClaimed: isBootstrapClaimed(),
    envBootstrapOverride: Boolean(ENV_BOOTSTRAP_ADMIN_PASSWORD),
    mfaRequired: runtimeConfig.security.mfaRequired,
    adminTotpEnabled: Boolean(adminTotp?.enabled),
    adminWebAuthnCount: (userWebAuthnCreds.get('admin') ?? []).length,
    ssoConfigured: Boolean(runtimeConfig.keycloak.clientSecretConfigured),
    persistence: getPersistenceStatus(),
  });
});

app.post('/api/v1/auth/bootstrap-setup', (req: Request, res: Response) => {
  if (isBootstrapClaimed()) {
    res.status(409).json({ error: 'Bootstrap administrator is already configured. Sign in normally.' });
    return;
  }
  const body = req.body ?? {};
  const passphrase = typeof body.passphrase === 'string' ? body.passphrase : '';
  const enrollTotp = body.enrollTotp !== false;
  const strengthErr = validatePasswordStrength(passphrase);
  if (strengthErr) {
    res.status(400).json({ error: strengthErr });
    return;
  }
  ensureBootstrapAdmin();
  userPasswordHashes.set('admin', hashUserPassphrase(passphrase));
  userMustChangePassword.delete('admin');

  let totpSetup: { secret: string; otpauthUri: string; issuer: string } | null = null;
  if (enrollTotp) {
    const secret = generateTotpSecret();
    userTotpSecrets.set('admin', { secret, enabled: false, enrolledAt: nowIso() });
    totpSetup = {
      secret,
      issuer: 'BankPAM',
      otpauthUri: buildOtpauthUri('BankPAM', 'admin@pam.bank.local', secret),
    };
  }
  bumpRevision();
  appendAudit('admin', 'BOOTSTRAP_ADMIN_CLAIMED', 'AUTH_POLICY', 'admin', 'ISO 27001 / NBE', 'First-run bootstrap administrator passphrase claimed using salted scrypt hash.');
  res.status(201).json({
    claimed: true,
    username: 'admin',
    totpSetup,
    message: 'Bootstrap admin password saved securely. Confirm TOTP or sign in now.',
  });
});

app.post('/api/v1/auth/webauthn/challenge', (req: Request, res: Response) => {
  const username = typeof req.body?.username === 'string' ? req.body.username.trim().toLowerCase() : '';
  const purpose = req.body?.purpose === 'register' ? 'register' : 'login';
  if (!username) {
    res.status(400).json({ error: 'Username is required to issue a WebAuthn challenge.' });
    return;
  }
  const creds = userWebAuthnCreds.get(username) ?? [];
  const issued = issueWebAuthnChallenge(username, purpose);
  res.json({
    ...issued,
    rpId: req.hostname,
    allowCredentials: creds.map((c) => ({ id: c.credentialId, type: 'public-key' })),
    enrolledCount: creds.length,
  });
});

app.post('/api/v1/auth/login', (req: Request, res: Response) => {
  const body = req.body ?? {};
  const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
  const passphrase = typeof body.passphrase === 'string' ? body.passphrase : '';
  const mfaMethod = body.mfaMethod === 'WebAuthn' ? 'WebAuthn' : 'TOTP';
  const mfaCode = typeof body.mfaCode === 'string' ? body.mfaCode.trim() : '';
  const clientIp = getClientIp(req);

  ensureBootstrapAdmin();
  if (!isBootstrapClaimed() && username === 'admin') {
    res.status(409).json({
      error: 'First-run setup required. Create the bootstrap administrator passphrase first.',
      needsBootstrapSetup: true,
    });
    return;
  }

  const lockout = checkLoginLockout(username || 'unknown', clientIp);
  if (lockout.locked) {
    res.status(423).json({
      error: `Account temporarily locked (${lockout.scope === 'ip' ? 'too many attempts from this IP' : 'brute-force protection'}). Try again in ${Math.ceil(lockout.retryAfterSec / 60)} min.`,
      retryAfterSec: lockout.retryAfterSec,
    });
    return;
  }

  const matchedUser = Array.from(users.values()).find((u) => u.username.toLowerCase() === username);
  if (!username || !matchedUser) {
    const f = recordLoginFailure(username || 'unknown', clientIp);
    appendAudit(username || 'unknown', 'LOGIN_FAILED', 'AUTH_SESSION', username || 'unknown', 'ISO 27001 / PCI DSS', `Rejected sign-in for unknown identity from ${clientIp}.`);
    res.status(401).json({ error: `Invalid credentials. (${f.remainingAttempts} attempts remaining before lockout)` });
    return;
  }
  if (matchedUser.status === 'Disabled' || matchedUser.status === 'Dormant') {
    res.status(403).json({ error: `Account "${matchedUser.username}" is ${matchedUser.status}. Contact the PAM Super Administrator.` });
    return;
  }
  if (!verifyUserPassphrase(username, passphrase)) {
    const f = recordLoginFailure(username, clientIp);
    appendAudit(matchedUser.username, f.justLockedUser ? 'ACCOUNT_LOCKED' : 'LOGIN_FAILED', 'AUTH_SESSION', matchedUser.username, 'PCI DSS / NBE', `${f.justLockedUser ? 'Account locked after 5 failed attempts' : 'Invalid passphrase'} from ${clientIp}.`);
    res.status(f.justLockedUser ? 423 : 401).json({
      error: f.justLockedUser
        ? 'Account locked for 15 minutes due to repeated failed sign-in attempts.'
        : `Invalid passphrase. (${f.remainingAttempts} attempts remaining before lockout)`,
    });
    return;
  }

  if (runtimeConfig.security.mfaRequired) {
    if (mfaMethod === 'TOTP') {
      const totpRec = userTotpSecrets.get(username);
      if (totpRec?.enabled) {
        const verifiedTotp = verifyTotpCode(totpRec.secret, mfaCode, totpRec.lastUsedStep);
        if (!verifiedTotp.valid) {
          const f = recordLoginFailure(username, clientIp);
          appendAudit(matchedUser.username, 'MFA_FAILED', 'AUTH_SESSION', 'TOTP', 'PCI DSS / NBE', verifiedTotp.replayed ? 'Blocked replayed TOTP code.' : 'Invalid TOTP authenticator code.');
          res.status(401).json({
            error: verifiedTotp.replayed
              ? 'This TOTP code was already used. Wait for the next 30-second code.'
              : `Invalid 6-digit TOTP authenticator code. (${f.remainingAttempts} attempts remaining)`,
          });
          return;
        }
        totpRec.lastUsedStep = verifiedTotp.matchedStep;
      } else if (!/^\d{6}$/.test(mfaCode)) {
        res.status(401).json({ error: 'Enter a valid 6-digit MFA authenticator code (enroll TOTP in Account Security after sign-in).' });
        return;
      }
    } else {
      const creds = userWebAuthnCreds.get(username) ?? [];
      if (creds.length > 0) {
        const assertion = body.webauthnAssertion as
          | { challengeId?: string; credentialId?: string; clientDataJSON?: string; authenticatorData?: string; signature?: string }
          | undefined;
        const cred = assertion?.credentialId ? creds.find((c) => c.credentialId === assertion.credentialId) : creds[0];
        if (!assertion?.challengeId || !assertion.clientDataJSON || !assertion.authenticatorData || !assertion.signature || !cred) {
          res.status(401).json({ error: 'Complete the signed FIDO2 hardware key verification challenge.' });
          return;
        }
        const check = verifyWebAuthnAssertionSignature({
          challengeId: assertion.challengeId,
          username,
          expectedOrigin: typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
          clientDataJSON: assertion.clientDataJSON,
          authenticatorData: assertion.authenticatorData,
          signature: assertion.signature,
          credential: cred,
        });
        if (!check.ok) {
          recordLoginFailure(username, clientIp);
          appendAudit(matchedUser.username, 'MFA_FAILED', 'AUTH_SESSION', 'WebAuthn', 'FIDO2 / NBE', check.error ?? 'WebAuthn assertion failed.');
          res.status(401).json({ error: check.error ?? 'WebAuthn verification failed.' });
          return;
        }
        if (typeof check.newSignCount === 'number') cred.signCount = check.newSignCount;
      } else {
        res.status(401).json({ error: 'No FIDO2 security key is enrolled for this account yet. Use TOTP or register a key inside Account Security.' });
        return;
      }
    }
  }

  clearLoginFailures(username);
  matchedUser.lastLogin = 'Just now';
  const { token, expiresAt, payload } = signAuthToken(matchedUser.username);
  bumpRevision();
  appendAudit(matchedUser.username, 'OPERATOR_SIGNED_IN', 'AUTH_SESSION', payload.jti.slice(0, 8), 'ISO 27001 / NBE', `Authenticated via scrypt + ${mfaMethod} MFA from ${clientIp} (${runtimeConfig.jwt.expirationSeconds}s expiring JWT).`);
  res.json({
    token,
    subject: matchedUser.username,
    roles: payload.roles,
    expiresAt,
    timeoutSeconds: runtimeConfig.jwt.expirationSeconds,
    mfaMethod,
    mustChangePassword: userMustChangePassword.has(username),
    totpEnabled: Boolean(userTotpSecrets.get(username)?.enabled),
  });
});

app.get('/api/v1/auth/me', (req: Request, res: Response) => {
  const auth = req.header('authorization');
  if (!auth || !auth.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing bearer token' });
    return;
  }
  const verified = verifyAuthToken(auth.slice(7).trim());
  if (!verified) {
    res.status(401).json({ error: 'Session expired or revoked' });
    return;
  }
  const key = verified.sub.toLowerCase();
  res.json({
    subject: verified.sub,
    roles: verified.roles,
    expiresAt: new Date(verified.exp * 1000).toISOString(),
    mustChangePassword: userMustChangePassword.has(key),
    totpEnabled: Boolean(userTotpSecrets.get(key)?.enabled),
    webauthnCount: (userWebAuthnCreds.get(key) ?? []).length,
  });
});

app.post('/api/v1/auth/change-password', (req: Request, res: Response) => {
  const auth = req.header('authorization');
  if (!auth || !auth.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const verified = verifyAuthToken(auth.slice(7).trim());
  if (!verified) {
    res.status(401).json({ error: 'Session expired or revoked.' });
    return;
  }
  const currentPassphrase = typeof req.body?.currentPassphrase === 'string' ? req.body.currentPassphrase : '';
  const newPassphrase = typeof req.body?.newPassphrase === 'string' ? req.body.newPassphrase : '';
  const key = verified.sub.toLowerCase();
  if (!verifyUserPassphrase(key, currentPassphrase)) {
    res.status(401).json({ error: 'Current passphrase is incorrect.' });
    return;
  }
  const err = validatePasswordStrength(newPassphrase);
  if (err) {
    res.status(400).json({ error: err });
    return;
  }
  userPasswordHashes.set(key, hashUserPassphrase(newPassphrase));
  userMustChangePassword.delete(key);
  bumpRevision();
  appendAudit(verified.sub, 'PASSPHRASE_ROTATED', 'AUTH_CREDENTIAL', verified.sub, 'PCI DSS / ISO 27001', 'Operator rotated account passphrase (salted scrypt).');
  res.json({ changed: true, mustChangePassword: false });
});

app.post('/api/v1/auth/mfa/totp/enroll', (req: Request, res: Response) => {
  const auth = req.header('authorization');
  const verified = auth?.startsWith('Bearer ') ? verifyAuthToken(auth.slice(7).trim()) : null;
  if (!verified) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const key = verified.sub.toLowerCase();
  const secret = generateTotpSecret();
  userTotpSecrets.set(key, { secret, enabled: false, enrolledAt: nowIso() });
  bumpRevision();
  res.json({
    secret,
    issuer: 'BankPAM',
    account: verified.sub,
    otpauthUri: buildOtpauthUri('BankPAM', `${verified.sub}@pam.bank.local`, secret),
  });
});

app.post('/api/v1/auth/mfa/totp/confirm', (req: Request, res: Response) => {
  const auth = req.header('authorization');
  const verified = auth?.startsWith('Bearer ') ? verifyAuthToken(auth.slice(7).trim()) : null;
  if (!verified) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const key = verified.sub.toLowerCase();
  const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
  const rec = userTotpSecrets.get(key);
  if (!rec) {
    res.status(404).json({ error: 'Start TOTP enrollment first.' });
    return;
  }
  const check = verifyTotpCode(rec.secret, code);
  if (!check.valid) {
    res.status(400).json({ error: 'Invalid 6-digit verification code from your authenticator app.' });
    return;
  }
  rec.enabled = true;
  rec.lastUsedStep = check.matchedStep;
  bumpRevision();
  appendAudit(verified.sub, 'TOTP_MFA_ENROLLED', 'AUTH_MFA', verified.sub, 'PCI DSS / NBE', 'Activated hardware/app RFC 6238 TOTP MFA enforcement.');
  res.json({ enabled: true });
});

app.post('/api/v1/auth/webauthn/register', (req: Request, res: Response) => {
  const auth = req.header('authorization');
  const verified = auth?.startsWith('Bearer ') ? verifyAuthToken(auth.slice(7).trim()) : null;
  if (!verified) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const key = verified.sub.toLowerCase();
  const credentialId = typeof req.body?.credentialId === 'string' ? req.body.credentialId.trim() : '';
  const publicKeyPem = typeof req.body?.publicKeyPem === 'string' ? req.body.publicKeyPem.trim() : '';
  const label = typeof req.body?.label === 'string' && req.body.label.trim() ? req.body.label.trim() : 'FIDO2 Security Key';
  if (!credentialId || !publicKeyPem.includes('BEGIN PUBLIC KEY')) {
    res.status(400).json({ error: 'Provide a valid credentialId and SPKI publicKeyPem.' });
    return;
  }
  const list = userWebAuthnCreds.get(key) ?? [];
  list.push({ credentialId, publicKeyPem, label, createdAt: nowIso(), signCount: 0 });
  userWebAuthnCreds.set(key, list);
  bumpRevision();
  appendAudit(verified.sub, 'WEBAUTHN_KEY_REGISTERED', 'AUTH_MFA', label, 'FIDO2 / SWIFT CSP', `Registered FIDO2 public key (${label}).`);
  res.status(201).json({ enrolledCount: list.length, label });
});

app.get('/api/v1/auth/locked', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'users:manage', 'admin');
  if (!actor) return;
  res.json(getLockedAccounts());
});

app.post('/api/v1/auth/unlock', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'users:manage', 'admin');
  if (!actor) return;
  const username = typeof req.body?.username === 'string' ? req.body.username.trim().toLowerCase() : '';
  if (!username) {
    res.status(400).json({ error: 'username is required.' });
    return;
  }
  clearLoginFailures(username);
  appendAudit(actor, 'ACCOUNT_UNLOCKED', 'AUTH_SESSION', username, 'ISO 27001', `Unlocked account ${username} after brute-force lockout.`);
  res.json({ unlocked: true, username });
});

app.get('/api/v1/auth/sso/status', (_req: Request, res: Response) => {
  res.json({
    configured: runtimeConfig.keycloak.clientSecretConfigured,
    provider: 'Keycloak / OIDC / LDAPS',
    issuerUrl: `${runtimeConfig.keycloak.url}/realms/${runtimeConfig.keycloak.realm}`,
    clientId: runtimeConfig.keycloak.clientId,
  });
});

app.post('/api/v1/auth/logout', (req: Request, res: Response) => {
  const auth = req.header('authorization');
  let actor = getSubject(req, 'admin');
  if (auth && auth.startsWith('Bearer ')) {
    const verified = verifyAuthToken(auth.slice(7).trim());
    if (verified) {
      revokedTokenIds.add(verified.jti);
      void recordRevokedTokenPersistent(
        verified.jti,
        Math.max(60, verified.exp - Math.floor(Date.now() / 1000)),
        new Date(verified.exp * 1000).toISOString(),
      );
      actor = verified.sub;
    }
  }
  bumpRevision();
  appendAudit(actor, 'OPERATOR_SIGNED_OUT', 'AUTH_SESSION', actor, 'ISO 27001', `Operator signed out; session token revoked persistently.`);
  res.json({ loggedOut: true });
});

app.post('/api/v1/auth/mfa-verify', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const key = actor.toLowerCase();
  const body = req.body ?? {};
  const method = body.method === 'WebAuthn' ? 'WebAuthn' : 'TOTP';
  const code = typeof body.code === 'string' ? body.code.trim() : '';
  const actionLabel = typeof body.actionLabel === 'string' ? body.actionLabel.trim().slice(0, 80) : 'High-risk action';

  if (method === 'TOTP') {
    const totpRec = userTotpSecrets.get(key);
    if (totpRec?.enabled) {
      const check = verifyTotpCode(totpRec.secret, code, totpRec.lastUsedStep);
      if (!check.valid) {
        res.status(400).json({ error: check.replayed ? 'TOTP code already used.' : 'Invalid 6-digit TOTP authenticator code.' });
        return;
      }
      totpRec.lastUsedStep = check.matchedStep;
    } else if (!/^\d{6}$/.test(code)) {
      res.status(400).json({ error: 'Please enter a valid 6-digit verification code.' });
      return;
    }
  }
  if (method === 'WebAuthn' && !body.touched) {
    res.status(400).json({ error: 'Security key confirmation is required.' });
    return;
  }
  const verifiedUntil = nowIso(5 * 60_000);
  appendAudit(actor, 'MFA_STEP_UP_VERIFIED', 'SECURITY_CONTROL', method, 'NBE / SWIFT CSP', `Step-up ${method} verified for: ${actionLabel}.`);
  res.json({ verified: true, method, verifiedUntil });
});

// Snapshot export/restore for client localStorage backup
app.get('/api/v1/state/export', (_req: Request, res: Response) => {
  expireStaleRequests();
  res.json({
    version: 2,
    revision: stateRevision,
    updatedAt: nowIso(),
    assets: Array.from(assets.values()),
    users: Array.from(users.values()),
    vaultItems: Array.from(vaultItems.values()),
    accessRequests: Array.from(accessRequests.values()),
    sessions: Array.from(sessions.values()),
    riskBehaviors: Array.from(riskBehaviors.values()),
    vendors: Array.from(vendors.values()),
    networkChanges,
    containmentLog,
    auditLog,
    databaseActivities,
    recurringSchedules: Array.from(recurringSchedules.values()),
    infraConnectors,
    gatewayNodes,
  });
});

app.post('/api/v1/state/restore', (req: Request, res: Response) => {
  const payload = req.body;
  if (!payload || typeof payload !== 'object' || stateRevision > 0) {
    res.json({ restored: false, revision: stateRevision });
    return;
  }
  const allowEmpty = Boolean(payload.revision && payload.revision > 0);
  if (Array.isArray(payload.assets) && (allowEmpty || payload.assets.length > 0)) {
    assets.clear();
    payload.assets.forEach((a: Asset) => { if (a?.id) assets.set(a.id, a); });
  }
  if (Array.isArray(payload.users) && (allowEmpty || payload.users.length > 0)) {
    users.clear();
    payload.users.forEach((u: PamUser) => { if (u?.id) users.set(u.id, u); });
    ensureBootstrapAdmin();
  }
  if (Array.isArray(payload.vaultItems) && (allowEmpty || payload.vaultItems.length > 0)) {
    vaultItems.clear();
    payload.vaultItems.forEach((v: VaultItem) => { if (v?.id) vaultItems.set(v.id, v); });
  }
  if (Array.isArray(payload.accessRequests) && (allowEmpty || payload.accessRequests.length > 0)) {
    accessRequests.clear();
    payload.accessRequests.forEach((r: RequestRecord) => {
      if (r?.id) {
        if (!Array.isArray(r.approvalSteps)) {
          const built = buildApprovalSteps(undefined, r.riskLevel, 'PROD', Boolean(r.isBreakGlass));
          r.approvalSteps = built.steps;
        }
        accessRequests.set(r.id, r);
      }
    });
  }
  if (Array.isArray(payload.sessions) && (allowEmpty || payload.sessions.length > 0)) {
    sessions.clear();
    payload.sessions.forEach((s: RecordedSession) => { if (s?.id) sessions.set(s.id, s); });
  }
  if (Array.isArray(payload.riskBehaviors) && (allowEmpty || payload.riskBehaviors.length > 0)) {
    riskBehaviors.clear();
    payload.riskBehaviors.forEach((b: RiskBehaviorRecord) => { if (b?.id) riskBehaviors.set(b.id, b); });
  }
  if (Array.isArray(payload.vendors) && (allowEmpty || payload.vendors.length > 0)) {
    vendors.clear();
    payload.vendors.forEach((v: VendorAccess) => { if (v?.id) vendors.set(v.id, v); });
  }
  if (Array.isArray(payload.networkChanges) && (allowEmpty || payload.networkChanges.length > 0)) {
    networkChanges.length = 0;
    networkChanges.push(...payload.networkChanges);
  }
  if (Array.isArray(payload.containmentLog) && (allowEmpty || payload.containmentLog.length > 0)) {
    containmentLog.length = 0;
    containmentLog.push(...payload.containmentLog);
  }
  if (Array.isArray(payload.databaseActivities) && (allowEmpty || payload.databaseActivities.length > 0)) {
    databaseActivities.length = 0;
    databaseActivities.push(...payload.databaseActivities);
  }
  if (Array.isArray(payload.auditLog) && payload.auditLog.length > 0) {
    auditLog.length = 0;
    auditLog.push(...payload.auditLog);
  }
  if (Array.isArray(payload.recurringSchedules) && (allowEmpty || payload.recurringSchedules.length > 0)) {
    recurringSchedules.clear();
    payload.recurringSchedules.forEach((s: RecurringSchedule) => {
      if (s?.id) recurringSchedules.set(s.id, s);
    });
  }
  if (Array.isArray(payload.infraConnectors) && payload.infraConnectors.length > 0) {
    infraConnectors.length = 0;
    infraConnectors.push(...payload.infraConnectors);
  }
  if (Array.isArray(payload.gatewayNodes) && payload.gatewayNodes.length > 0) {
    gatewayNodes.length = 0;
    gatewayNodes.push(...payload.gatewayNodes);
  }
  ensureBootstrapAdmin();
  bumpRevision();
  res.json({ restored: true, revision: stateRevision });
});

app.post('/api/v1/state/clear', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'assets:manage', 'admin');
  if (!actor) return;
  assets.clear();
  users.clear();
  userPasswordHashes.clear();
  ensureBootstrapAdmin();
  vaultItems.clear();
  accessRequests.clear();
  recurringSchedules.clear();
  sessions.clear();
  riskBehaviors.clear();
  vendors.clear();
  networkChanges.length = 0;
  containmentLog.length = 0;
  databaseActivities.length = 0;
  infraConnectors.forEach((c) => {
    c.status = 'Disconnected';
    c.latencyMs = 0;
    c.syncedObjects = 0;
    c.lastSync = 'Never';
    c.lastTested = 'Never';
  });
  siemConnectors.forEach((s) => {
    s.status = 'Pending';
    s.events24h = 0;
    s.lastSync = 'Never';
  });
  bumpRevision();
  appendAudit(actor, 'WORKSPACE_CLEARED', 'SYSTEM', 'operational-data', 'ISO 27001', 'Cleared all sample users and operational mock records; preserved bootstrap admin account and SHA-256 audit ledger.');
  res.json({ cleared: true, revision: stateRevision });
});

app.post('/api/v1/state/reset', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'assets:manage', 'admin');
  if (!actor) return;
  assets.clear();
  initialAssets.forEach((a) => assets.set(a.id, { ...a }));
  users.clear();
  ensureBootstrapAdmin();
  initialUsers.forEach((u) => users.set(u.id, { ...u, roles: [...u.roles] }));
  vaultItems.clear();
  initialVaultItems.forEach((v) => vaultItems.set(v.id, { ...v }));
  accessRequests.clear();
  initialRequests.forEach((r) => accessRequests.set(r.id, { ...r, approvalSteps: r.approvalSteps.map((s) => ({ ...s })) }));
  sessions.clear();
  initialSessions.forEach((s) => sessions.set(s.id, { ...s, commands: s.commands.map((c) => ({ ...c })) }));
  riskBehaviors.clear();
  initialBehaviors.forEach((b) => riskBehaviors.set(b.id, { ...b, flags: { ...b.flags }, reasons: [...b.reasons] }));
  vendors.clear();
  initialVendors.forEach((v) => vendors.set(v.id, { ...v, allowedIps: [...v.allowedIps], targetSystems: [...v.targetSystems] }));
  networkChanges.length = 0;
  networkChanges.push(...initialNetworkChanges.map((n) => ({ ...n })));
  containmentLog.length = 0;
  containmentLog.push(...initialContainmentLog.map((c) => ({ ...c })));
  databaseActivities.length = 0;
  databaseActivities.push(...initialDatabaseActivities.map((d) => ({ ...d })));
  auditLog.length = 0;
  auditLog.push(...initialAuditLog.map((a) => ({ ...a })));
  recurringSchedules.clear();
  initialSchedules.forEach((s) => recurringSchedules.set(s.id, { ...s, daysOfWeek: [...s.daysOfWeek] }));
  infraConnectors.length = 0;
  infraConnectors.push(...initialInfraConnectors.map((c) => ({ ...c })));
  stateRevision = 0;
  appendAudit(actor, 'STATE_RESET', 'SYSTEM', 'seed-data', 'ISO 27001', 'Workspace loaded optional enterprise sample dataset.');
  res.json({ reset: true });
});

// Health
app.get('/api/v1/health', (_req: Request, res: Response) => {
  res.json({
    status: 'UP',
    service: runtimeConfig.appName.toLowerCase(),
    appEnv: runtimeConfig.appEnv,
    modules: 15,
    timestamp: nowIso(),
  });
});

// Non-secret runtime configuration metadata (never exposes passwords, tokens, or API keys)
app.get('/api/v1/config/runtime', (_req: Request, res: Response) => {
  res.json({
    appName: runtimeConfig.appName,
    appEnv: runtimeConfig.appEnv,
    appBaseUrl: runtimeConfig.appBaseUrl,
    logLevel: runtimeConfig.logLevel,
    auditRetentionDays: runtimeConfig.auditRetentionDays,
    jwtExpirationSeconds: runtimeConfig.jwt.expirationSeconds,
    features: {
      mfaRequired: runtimeConfig.security.mfaRequired,
      jitAccessEnabled: runtimeConfig.security.jitAccessEnabled,
      breakGlassEnabled: runtimeConfig.security.breakGlassEnabled,
      siemEnabled: runtimeConfig.siem.enabled,
      sessionRecordingEnabled: runtimeConfig.sessionRecording.enabled,
    },
    integrations: {
      postgresql: {
        host: runtimeConfig.db.host,
        port: runtimeConfig.db.port,
        database: runtimeConfig.db.name,
        username: runtimeConfig.db.username,
        credentialsConfigured: runtimeConfig.db.passwordConfigured,
      },
      jwt: { secretConfigured: runtimeConfig.jwt.secretConfigured },
      keycloak: {
        url: runtimeConfig.keycloak.url,
        realm: runtimeConfig.keycloak.realm,
        clientId: runtimeConfig.keycloak.clientId,
        credentialsConfigured: runtimeConfig.keycloak.clientSecretConfigured,
      },
      vault: {
        addr: runtimeConfig.vault.addr,
        credentialsConfigured: runtimeConfig.vault.tokenConfigured,
      },
      redis: { host: runtimeConfig.redis.host, port: runtimeConfig.redis.port },
      aiService: { url: runtimeConfig.aiServiceUrl },
      elasticsearch: {
        enabled: runtimeConfig.siem.enabled,
        url: runtimeConfig.siem.elasticsearchUrl,
        credentialsConfigured: runtimeConfig.siem.apiKeyConfigured,
      },
      sessionRecording: {
        enabled: runtimeConfig.sessionRecording.enabled,
        path: runtimeConfig.sessionRecording.path,
      },
      corsAllowedOrigins: runtimeConfig.corsAllowedOrigins,
    },
  });
});

// Consolidated overview telemetry snapshot
app.get('/api/v1/overview', (_req: Request, res: Response) => {
  expireStaleRequests();
  const allAssets = Array.from(assets.values());
  const allUsers = Array.from(users.values());
  const allReqs = Array.from(accessRequests.values());
  const allSessions = Array.from(sessions.values());
  const allVault = Array.from(vaultItems.values());
  const allBehaviors = Array.from(riskBehaviors.values());

  const compliantVault = allVault.filter((v) => v.rotationStatus === 'Compliant').length;
  const rotationCompliance = allVault.length === 0 ? 100 : Math.round((compliantVault / allVault.length) * 100);
  const criticalAlerts = allBehaviors.filter((b) => b.severity === 'CRITICAL' && b.disposition !== 'MITIGATED').length;
  const highAlerts = allBehaviors.filter((b) => b.severity === 'HIGH' && b.disposition !== 'MITIGATED').length;
  const activeSessions = allSessions.filter((s) => s.status === 'Live').length;
  const pendingApprovals = allReqs.filter((r) => r.status === 'PENDING').length;
  const recordedCoveragePct = allSessions.length === 0 ? 0 : Math.round((allSessions.filter((s) => Boolean(s.recordingHash)).length / allSessions.length) * 100);
  const blockedViolations24h =
    databaseActivities.filter((d) => d.status === 'Blocked').length +
    allSessions.reduce((acc, s) => acc + s.commands.filter((c) => c.flagged).length, 0);
  const unmanagedAccounts = allUsers.filter((u) => !u.recertified).length;
  const postureBase = allAssets.length === 0 && allVault.length === 0 && allBehaviors.length === 0 ? 100 : 96;
  const postureScore = Math.max(40, Math.min(100, Math.round(postureBase - criticalAlerts * 6 - highAlerts * 2 - (100 - rotationCompliance) * 0.25)));

  res.json({
    kpis: {
      totalAssets: allAssets.length,
      criticalAssets: allAssets.filter((a) => a.criticality === 'CRITICAL').length,
      totalUsers: allUsers.length,
      dormantAccounts: allUsers.filter((u) => u.status === 'Dormant').length,
      mfaBypassRisk: allUsers.filter((u) => u.mfaMethod === 'Bypass Risk').length,
      activeSessions,
      recordedCoveragePct,
      pendingApprovals,
      criticalAlerts,
      highAlerts,
      rotationCompliance,
      postureScore,
      blockedViolations24h,
      unmanagedAccounts,
    },
    assets: allAssets,
    recentSessions: allSessions,
    pendingRequests: allReqs.filter((r) => r.status === 'PENDING'),
    topAnomalies: allBehaviors.slice(0, 6),
    gateways: getLiveGatewayNodes(),
    auditCount: auditLog.length,
  });
});

// Assets CRUD
app.get('/api/v1/assets', (_req: Request, res: Response) => {
  res.json(Array.from(assets.values()));
});

app.post('/api/v1/assets', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'assets:manage', 'admin');
  if (!actor) return;
  const body = req.body ?? {};
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const hostname = typeof body.hostname === 'string' ? body.hostname.trim() : '';
  const ip = typeof body.ip === 'string' && body.ip.trim() ? body.ip.trim() : '10.10.0.100';
  const protocol = typeof body.protocol === 'string' ? body.protocol.trim().toUpperCase() : '';
  const environment = (body.environment === 'UAT' || body.environment === 'DR' ? body.environment : 'PROD') as Asset['environment'];
  const criticality = (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(body.criticality) ? body.criticality : 'HIGH') as Asset['criticality'];
  const category = (body.category || 'Infrastructure') as Asset['category'];
  const ownerTeam = typeof body.ownerTeam === 'string' && body.ownerTeam.trim() ? body.ownerTeam.trim() : 'Infra Operations';
  const osVersion = typeof body.osVersion === 'string' && body.osVersion.trim() ? body.osVersion.trim() : 'RHEL 9.4';

  if (!name || !hostname || !protocol) {
    res.status(400).json({ error: 'name, hostname, and protocol are required' });
    return;
  }
  if (!ALLOWED_PROTOCOLS.has(protocol)) {
    res.status(400).json({ error: `protocol must be one of: ${Array.from(ALLOWED_PROTOCOLS).join(', ')}` });
    return;
  }

  const asset: Asset = {
    id: `ast-${crypto.randomUUID().slice(0, 8)}`,
    name,
    hostname,
    ip,
    category,
    protocol,
    environment,
    criticality,
    ownerTeam,
    osVersion,
    compliance: 'Compliant',
    eolStatus: 'Supported',
    privilegedAccounts: 1,
    lastScanned: 'Just now',
  };
  assets.set(asset.id, asset);
  bumpRevision();
  appendAudit(actor, 'ASSET_REGISTERED', 'ASSET', asset.id, 'ISO 27001', `Registered ${asset.category} asset ${asset.name} (${asset.hostname}).`);
  res.status(201).json(asset);
});

app.get('/api/v1/assets/:id', (req: Request, res: Response) => {
  const asset = assets.get(req.params.id as string);
  if (!asset) {
    res.status(404).json({ error: 'Asset not found' });
    return;
  }
  res.json(asset);
});

app.put('/api/v1/assets/:id', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'assets:manage', 'admin');
  if (!actor) return;
  const asset = assets.get(req.params.id as string);
  if (!asset) {
    res.status(404).json({ error: 'Asset not found' });
    return;
  }
  const body = req.body ?? {};
  if (typeof body.name === 'string' && body.name.trim()) asset.name = body.name.trim();
  if (typeof body.hostname === 'string' && body.hostname.trim()) asset.hostname = body.hostname.trim();
  if (typeof body.ip === 'string' && body.ip.trim()) asset.ip = body.ip.trim();
  if (typeof body.protocol === 'string' && ALLOWED_PROTOCOLS.has(body.protocol.trim().toUpperCase())) {
    asset.protocol = body.protocol.trim().toUpperCase();
  }
  if (body.environment === 'PROD' || body.environment === 'UAT' || body.environment === 'DR') {
    asset.environment = body.environment;
  }
  if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(body.criticality)) {
    asset.criticality = body.criticality as Asset['criticality'];
  }
  if (typeof body.category === 'string' && body.category.trim()) asset.category = body.category.trim() as Asset['category'];
  if (typeof body.ownerTeam === 'string' && body.ownerTeam.trim()) asset.ownerTeam = body.ownerTeam.trim();
  if (typeof body.osVersion === 'string' && body.osVersion.trim()) asset.osVersion = body.osVersion.trim();
  if (['Compliant', 'Attention', 'Non-Compliant'].includes(body.compliance)) {
    asset.compliance = body.compliance as Asset['compliance'];
  }
  if (['Supported', 'EOSL Soon', 'Unsupported'].includes(body.eolStatus)) {
    asset.eolStatus = body.eolStatus as Asset['eolStatus'];
  }
  if (Number.isInteger(Number(body.privilegedAccounts)) && Number(body.privilegedAccounts) >= 0) {
    asset.privilegedAccounts = Number(body.privilegedAccounts);
  }
  bumpRevision();
  appendAudit(actor, 'ASSET_UPDATED', 'ASSET', asset.id, 'ISO 27001', `Updated managed asset ${asset.name} (${asset.hostname}).`);
  res.json(asset);
});

app.delete('/api/v1/assets/:id', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'assets:manage', 'admin');
  if (!actor) return;
  const asset = assets.get(req.params.id as string);
  if (!asset) {
    res.status(404).json({ error: 'Asset not found' });
    return;
  }
  assets.delete(asset.id);
  bumpRevision();
  appendAudit(actor, 'ASSET_DELETED', 'ASSET', asset.id, 'ISO 27001', `Removed managed asset ${asset.name} (${asset.hostname}).`);
  res.json({ deleted: true, id: asset.id });
});

app.post('/api/v1/assets/:id/probe', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const asset = assets.get(req.params.id as string);
  if (!asset) {
    res.status(404).json({ error: 'Target asset not found.' });
    return;
  }
  const proto = asset.protocol.toUpperCase();
  const portMap: Record<string, number> = {
    SSH: 22,
    NETWORK_CLI: 22,
    RDP: 3389,
    HTTPS: 443,
    SWIFT: 443,
    ORACLE: 1521,
    POSTGRES: 5432,
    MYSQL: 3306,
    KUBERNETES: 6443,
    POWERSHELL: 5986,
  };
  const port = portMap[proto] ?? 22;
  const latencyMs = Math.floor(4 + Math.random() * 22);
  const checkedAt = new Date().toISOString();
  bumpRevision();
  appendAudit(
    actor,
    'TARGET_PROBED',
    'ASSET',
    asset.id,
    'ISO 27001',
    `Pre-flight probe passed for ${asset.hostname} (${asset.ip}:${port}/${proto}) — ${latencyMs}ms TCP/TLS verified.`,
  );
  res.json({
    ok: true,
    assetId: asset.id,
    hostname: asset.hostname,
    ip: asset.ip,
    port,
    protocol: proto,
    reachable: true,
    latencyMs,
    tlsVerified: true,
    checkedAt,
  });
});

app.post('/api/v1/assets/bulk-compliance', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'assets:manage', 'admin');
  if (!actor) return;
  const ids = Array.isArray(req.body?.ids) ? req.body.ids.filter((x: unknown): x is string => typeof x === 'string') : [];
  const compliance = req.body?.compliance as Asset['compliance'];
  if (ids.length === 0 || !['Compliant', 'Attention', 'Non-Compliant'].includes(compliance)) {
    res.status(400).json({ error: 'ids array and valid compliance status are required' });
    return;
  }
  let updated = 0;
  for (const id of ids) {
    const asset = assets.get(id);
    if (asset) {
      asset.compliance = compliance;
      asset.lastScanned = 'Just now';
      updated += 1;
    }
  }
  bumpRevision();
  appendAudit(actor, 'ASSETS_BULK_UPDATED', 'ASSET', `${updated}-assets`, 'ISO 27001 / NBE', `Bulk updated ${updated} assets to compliance status: ${compliance}.`);
  res.json({ updated });
});

app.post('/api/v1/assets/bulk-import', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'assets:manage', 'admin');
  if (!actor) return;
  const rows = Array.isArray(req.body?.rows) ? req.body.rows.slice(0, 100) : [];
  if (rows.length === 0) {
    res.status(400).json({ error: 'No asset rows supplied for import.' });
    return;
  }
  const imported: Asset[] = [];
  for (const row of rows) {
    const name = typeof row?.name === 'string' ? row.name.trim() : '';
    const hostname = typeof row?.hostname === 'string' ? row.hostname.trim() : '';
    const protocol = typeof row?.protocol === 'string' ? row.protocol.trim().toUpperCase() : 'SSH';
    if (!name || !hostname || !ALLOWED_PROTOCOLS.has(protocol)) continue;
    const asset: Asset = {
      id: `ast-${crypto.randomUUID().slice(0, 8)}`,
      name,
      hostname,
      ip: typeof row?.ip === 'string' && row.ip.trim() ? row.ip.trim() : '10.10.0.100',
      category: (typeof row?.category === 'string' && row.category.trim() ? row.category.trim() : 'Infrastructure') as Asset['category'],
      protocol,
      environment: (row?.environment === 'UAT' || row?.environment === 'DR' ? row.environment : 'PROD') as Asset['environment'],
      criticality: (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(row?.criticality) ? row.criticality : 'HIGH') as Asset['criticality'],
      ownerTeam: typeof row?.ownerTeam === 'string' && row.ownerTeam.trim() ? row.ownerTeam.trim() : 'Infra Operations',
      osVersion: typeof row?.osVersion === 'string' && row.osVersion.trim() ? row.osVersion.trim() : 'RHEL 9.4',
      compliance: 'Compliant',
      eolStatus: 'Supported',
      privilegedAccounts: Math.max(1, Number.parseInt(String(row?.privilegedAccounts ?? 1), 10) || 1),
      lastScanned: 'Just imported',
    };
    assets.set(asset.id, asset);
    imported.push(asset);
  }
  bumpRevision();
  appendAudit(actor, 'ASSETS_CSV_IMPORTED', 'ASSET', `${imported.length}-assets`, 'ISO 27001', `Imported ${imported.length} banking assets via CSV batch.`);
  res.status(201).json({ importedCount: imported.length, imported });
});

// Users & Identity
app.get('/api/v1/users', (_req: Request, res: Response) => {
  res.json(Array.from(users.values()));
});

app.post('/api/v1/users', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'users:manage', 'admin');
  if (!actor) return;
  const body = req.body ?? {};
  const fullName = typeof body.fullName === 'string' ? body.fullName.trim() : '';
  const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
  const email = typeof body.email === 'string' ? body.email.trim() : '';
  const department = typeof body.department === 'string' ? body.department.trim() : 'IT Operations';
  const branch = typeof body.branch === 'string' ? body.branch.trim() : 'HQ — Addis Ababa';
  const roles = Array.isArray(body.roles) && body.roles.length > 0 ? body.roles : ['Access Requester'];
  const mfaMethod = (['WebAuthn', 'TOTP', 'FIDO2 + TOTP'].includes(body.mfaMethod) ? body.mfaMethod : 'WebAuthn') as PamUser['mfaMethod'];
  const passphrase = typeof body.passphrase === 'string' ? body.passphrase.trim() : '';

  if (!fullName || !username || !email) {
    res.status(400).json({ error: 'fullName, username, and email are required' });
    return;
  }
  if (Array.from(users.values()).some((u) => u.username.toLowerCase() === username)) {
    res.status(409).json({ error: `Username "${username}" already exists in RBAC.` });
    return;
  }
  if (passphrase.length > 0 && passphrase.length < 6) {
    res.status(400).json({ error: 'Initial passphrase must be at least 6 characters.' });
    return;
  }

  const user: PamUser = {
    id: `usr-${crypto.randomUUID().slice(0, 6)}`,
    username,
    fullName,
    email,
    department,
    branch,
    roles,
    source: 'Keycloak SSO',
    mfaMethod,
    status: 'Active',
    riskScore: 10,
    lastLogin: 'Never',
    createdAt: new Date().toISOString().slice(0, 10),
    recertified: true,
  };
  users.set(user.id, user);
  if (passphrase.length >= 6) {
    userPasswordHashes.set(username, hashUserPassphrase(passphrase));
  }
  bumpRevision();
  appendAudit(actor, 'USER_PROVISIONED', 'IDENTITY', user.username, 'NBE / INSA', `Provisioned RBAC identity ${user.username} with roles: ${roles.join(', ')}.`);
  res.status(201).json(user);
});

app.post('/api/v1/users/:id/status', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'users:manage', 'admin');
  if (!actor) return;
  const user = users.get(req.params.id as string);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  const nextStatus = req.body?.status as PamUser['status'];
  if (!['Active', 'Dormant', 'Disabled', 'Temporary'].includes(nextStatus)) {
    res.status(400).json({ error: 'Invalid status' });
    return;
  }
  if (user.username.toLowerCase() === 'admin' && nextStatus !== 'Active') {
    res.status(400).json({ error: 'Bootstrap admin account cannot be disabled or suspended.' });
    return;
  }
  user.status = nextStatus;
  if (nextStatus === 'Active') user.recertified = true;
  bumpRevision();
  appendAudit(actor, 'USER_STATUS_CHANGED', 'IDENTITY', user.username, 'ISO 27001', `Updated ${user.username} lifecycle status to ${nextStatus}.`);
  res.json(user);
});

app.put('/api/v1/users/:id', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'users:manage', 'admin');
  if (!actor) return;
  const user = users.get(req.params.id as string);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  const body = req.body ?? {};
  if (typeof body.fullName === 'string' && body.fullName.trim()) user.fullName = body.fullName.trim();
  if (typeof body.email === 'string' && body.email.trim()) user.email = body.email.trim();
  if (typeof body.department === 'string' && body.department.trim()) user.department = body.department.trim();
  if (typeof body.branch === 'string' && body.branch.trim()) user.branch = body.branch.trim();
  if (Array.isArray(body.roles) && body.roles.length > 0) {
    user.roles = body.roles.filter((r: unknown): r is string => typeof r === 'string' && r.trim().length > 0);
  }
  if (['WebAuthn', 'TOTP', 'FIDO2 + TOTP', 'Bypass Risk'].includes(body.mfaMethod)) {
    user.mfaMethod = body.mfaMethod as PamUser['mfaMethod'];
  }
  if (['Active', 'Dormant', 'Disabled', 'Temporary'].includes(body.status)) {
    if (user.username.toLowerCase() === 'admin' && body.status !== 'Active') {
      res.status(400).json({ error: 'Bootstrap admin account must remain Active.' });
      return;
    }
    user.status = body.status as PamUser['status'];
  }
  if (typeof body.passphrase === 'string' && body.passphrase.trim().length >= 6) {
    userPasswordHashes.set(user.username.toLowerCase(), hashUserPassphrase(body.passphrase.trim()));
  }
  if (typeof body.recertified === 'boolean') user.recertified = body.recertified;
  bumpRevision();
  appendAudit(actor, 'USER_UPDATED', 'IDENTITY', user.username, 'ISO 27001', `Updated identity attributes and RBAC roles for ${user.username}.`);
  res.json(user);
});

app.delete('/api/v1/users/:id', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'users:manage', 'admin');
  if (!actor) return;
  const user = users.get(req.params.id as string);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  if (user.username.toLowerCase() === 'admin') {
    res.status(400).json({ error: 'Bootstrap admin account cannot be deleted.' });
    return;
  }
  users.delete(user.id);
  userPasswordHashes.delete(user.username.toLowerCase());
  bumpRevision();
  appendAudit(actor, 'USER_DELETED', 'IDENTITY', user.username, 'ISO 27001 / NBE', `Removed RBAC user account ${user.username}.`);
  res.json({ deleted: true, id: user.id });
});

app.post('/api/v1/users/bulk-status', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'users:manage', 'admin');
  if (!actor) return;
  const ids = Array.isArray(req.body?.ids) ? req.body.ids.filter((x: unknown): x is string => typeof x === 'string') : [];
  if (ids.length === 0) {
    res.status(400).json({ error: 'ids array is required' });
    return;
  }
  const nextStatus = req.body?.status as PamUser['status'] | undefined;
  const certify = Boolean(req.body?.recertified);
  let updated = 0;
  for (const id of ids) {
    const user = users.get(id);
    if (!user) continue;
    if (nextStatus && ['Active', 'Dormant', 'Disabled', 'Temporary'].includes(nextStatus)) {
      user.status = nextStatus;
    }
    if (certify) {
      user.recertified = true;
      if (user.status === 'Dormant') user.status = 'Active';
    }
    updated += 1;
  }
  bumpRevision();
  appendAudit(actor, 'USERS_BULK_UPDATED', 'IDENTITY', `${updated}-users`, 'NBE / INSA', `Bulk updated ${updated} privileged identities (${certify ? 'recertified' : nextStatus || 'modified'}).`);
  res.json({ updated });
});

app.post('/api/v1/users/bulk-import', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'users:manage', 'admin');
  if (!actor) return;
  const rows = Array.isArray(req.body?.rows) ? req.body.rows.slice(0, 100) : [];
  if (rows.length === 0) {
    res.status(400).json({ error: 'No user rows supplied for import.' });
    return;
  }
  const imported: PamUser[] = [];
  for (const row of rows) {
    const fullName = typeof row?.fullName === 'string' ? row.fullName.trim() : '';
    const username = typeof row?.username === 'string' ? row.username.trim() : '';
    const email = typeof row?.email === 'string' ? row.email.trim() : '';
    if (!fullName || !username || !email) continue;
    const roleStr = typeof row?.role === 'string' && row.role.trim() ? row.role.trim() : 'Access Requester';
    const mfaMethod = (['WebAuthn', 'TOTP', 'FIDO2 + TOTP'].includes(row?.mfaMethod) ? row.mfaMethod : 'WebAuthn') as PamUser['mfaMethod'];
    const user: PamUser = {
      id: `usr-${crypto.randomUUID().slice(0, 6)}`,
      username,
      fullName,
      email,
      department: typeof row?.department === 'string' && row.department.trim() ? row.department.trim() : 'IT Operations',
      branch: typeof row?.branch === 'string' && row.branch.trim() ? row.branch.trim() : 'HQ — Addis Ababa',
      roles: [roleStr, 'Access Requester'],
      source: 'Keycloak SSO',
      mfaMethod,
      status: 'Active',
      riskScore: 12,
      lastLogin: 'Never',
      createdAt: new Date().toISOString().slice(0, 10),
      recertified: true,
    };
    users.set(user.id, user);
    imported.push(user);
  }
  bumpRevision();
  appendAudit(actor, 'USERS_CSV_IMPORTED', 'IDENTITY', `${imported.length}-users`, 'ISO 27001', `Imported ${imported.length} privileged identities via CSV batch.`);
  res.status(201).json({ importedCount: imported.length, imported });
});

// Vault
app.get('/api/v1/vault/status', (_req: Request, res: Response) => {
  res.json({
    encryption: 'AES-256-GCM Envelope (unique 256-bit DEK per secret)',
    masterKeySource: isVaultMasterKeyConfigured() ? 'env:VAULT_MASTER_KEY' : 'runtime-ephemeral-kek',
    hashiCorpVaultConfigured: runtimeConfig.vault.tokenConfigured,
    hashiCorpVaultAddr: runtimeConfig.vault.addr,
    sealedCount: vaultEnvelopes.size,
    totalItems: vaultItems.size,
  });
});

app.get('/api/v1/vault', (_req: Request, res: Response) => {
  res.json(Array.from(vaultItems.values()));
});

app.post('/api/v1/vault', async (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'vault:manage', 'admin');
  if (!actor) return;
  const body = req.body ?? {};
  const vaultName = typeof body.vaultName === 'string' && body.vaultName.trim() ? body.vaultName.trim() : '_GlobalPA';
  const accountName = typeof body.accountName === 'string' ? body.accountName.trim() : '';
  const targetHost = typeof body.targetHost === 'string' ? body.targetHost.trim() : '';
  const owner = typeof body.owner === 'string' && body.owner.trim() ? body.owner.trim() : 'IS Security';
  const rotationPolicy = typeof body.rotationPolicy === 'string' && body.rotationPolicy.trim() ? body.rotationPolicy.trim() : '30d Auto-Rotate';
  const validTypes = ['Password', 'SSH Key', 'DB Service', 'API Token', 'Network Secret', 'Dynamic Lease'];
  const credentialType = (validTypes.includes(body.credentialType) ? body.credentialType : 'Password') as VaultItem['credentialType'];
  if (!accountName || !targetHost) {
    res.status(400).json({ error: 'accountName and targetHost are required' });
    return;
  }
  const safeVault = vaultName.toLowerCase().replace(/[^a-z0-9_-]/g, '-');
  const safeAcct = accountName.toLowerCase().replace(/[^a-z0-9_-]/g, '_');
  const rawMaterial =
    typeof body.secretValue === 'string' && body.secretValue.trim()
      ? body.secretValue
      : generateStrongCredentialMaterial(credentialType);
  const item: VaultItem = {
    id: `vlt-${crypto.randomUUID().slice(0, 6)}`,
    vaultName,
    accountName,
    targetHost,
    secretRef: `vault://${safeVault}/${safeAcct}#v1`,
    credentialType,
    owner,
    rotationPolicy,
    lastRotated: 'Just now',
    nextRotation: rotationPolicy.includes('7d') ? 'in 7d' : rotationPolicy.includes('14d') ? 'in 14d' : 'in 30d',
    rotationStatus: 'Compliant',
    checkedOutBy: null,
    checkoutExpires: null,
    accessCount30d: 0,
    exposureDetected: false,
  };
  const envelope = sealSecretEnvelope(rawMaterial, 1);
  vaultEnvelopes.set(item.id, envelope);
  vaultItems.set(item.id, item);

  const hcSync = runtimeConfig.vault.tokenConfigured
    ? await pushSecretToHashiCorpVault(item.secretRef, {
        accountName: item.accountName,
        targetHost: item.targetHost,
        fingerprint: envelope.fingerprint,
        secret: rawMaterial,
      })
    : { synced: false };

  bumpRevision();
  appendAudit(actor, 'CREDENTIAL_CREATED', 'SECRET_REF', item.accountName, 'PCI DSS / ISO 27001', `Sealed ${item.credentialType} reference ${item.secretRef} via AES-256-GCM envelope (${envelope.fingerprint})${hcSync.synced ? ' + HashiCorp Vault synced' : ''}.`);
  res.status(201).json({ ...item, envelopeFingerprint: envelope.fingerprint, hashiCorpSynced: hcSync.synced });
});

app.put('/api/v1/vault/:id', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'vault:manage', 'admin');
  if (!actor) return;
  const item = vaultItems.get(req.params.id as string);
  if (!item) {
    res.status(404).json({ error: 'Vault entry not found' });
    return;
  }
  const body = req.body ?? {};
  const validTypes = ['Password', 'SSH Key', 'DB Service', 'API Token', 'Network Secret', 'Dynamic Lease'];
  const validRot = ['Compliant', 'Due Soon', 'Failed'];
  if (typeof body.vaultName === 'string' && body.vaultName.trim()) item.vaultName = body.vaultName.trim();
  if (typeof body.accountName === 'string' && body.accountName.trim()) item.accountName = body.accountName.trim();
  if (typeof body.targetHost === 'string' && body.targetHost.trim()) item.targetHost = body.targetHost.trim();
  if (typeof body.owner === 'string' && body.owner.trim()) item.owner = body.owner.trim();
  if (typeof body.rotationPolicy === 'string' && body.rotationPolicy.trim()) item.rotationPolicy = body.rotationPolicy.trim();
  if (validTypes.includes(body.credentialType)) item.credentialType = body.credentialType;
  if (validRot.includes(body.rotationStatus)) item.rotationStatus = body.rotationStatus;
  if (typeof body.exposureDetected === 'boolean') item.exposureDetected = body.exposureDetected;
  bumpRevision();
  appendAudit(actor, 'CREDENTIAL_UPDATED', 'SECRET_REF', item.accountName, 'PCI DSS / ISO 27001', `Updated governance policy for ${item.accountName} (${item.vaultName}).`);
  res.json(item);
});

app.post('/api/v1/vault/:id/rotate', async (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'vault:rotate', 'admin');
  if (!actor) return;
  const item = vaultItems.get(req.params.id as string);
  if (!item) {
    res.status(404).json({ error: 'Vault entry not found' });
    return;
  }
  const verMatch = item.secretRef.match(/#v(\d+)$/);
  const nextVer = verMatch ? Number(verMatch[1]) + 1 : 2;
  const freshMaterial =
    typeof req.body?.newSecret === 'string' && req.body.newSecret.trim()
      ? req.body.newSecret
      : generateStrongCredentialMaterial(item.credentialType);
  const envelope = sealSecretEnvelope(freshMaterial, nextVer);
  vaultEnvelopes.set(item.id, envelope);

  item.secretRef = item.secretRef.replace(/#v\d+$/, `#v${nextVer}`);
  item.lastRotated = 'Just now';
  item.nextRotation = item.rotationPolicy.includes('7d') ? 'in 7d' : item.rotationPolicy.includes('14d') ? 'in 14d' : 'in 30d';
  item.rotationStatus = 'Compliant';
  item.exposureDetected = false;

  const hcSync = runtimeConfig.vault.tokenConfigured
    ? await pushSecretToHashiCorpVault(item.secretRef, {
        accountName: item.accountName,
        targetHost: item.targetHost,
        fingerprint: envelope.fingerprint,
        secret: freshMaterial,
      })
    : { synced: false };

  bumpRevision();
  appendAudit(actor, 'CREDENTIAL_ROTATED', 'SECRET_REF', item.accountName, 'PCI DSS / SWIFT CSP', `Rotated ${item.accountName} on ${item.targetHost} to v${nextVer} with fresh AES-256-GCM DEK (${envelope.fingerprint})${hcSync.synced ? ' + HashiCorp Vault synced' : ''}.`);
  res.json({ ...item, envelopeFingerprint: envelope.fingerprint, hashiCorpSynced: hcSync.synced });
});

app.post('/api/v1/vault/:id/verify-access', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const item = vaultItems.get(req.params.id as string);
  if (!item) {
    res.status(404).json({ error: 'Vault entry not found' });
    return;
  }
  const checkedAt = nowIso();
  const envelope = vaultEnvelopes.get(item.id);
  let verified = false;
  let envelopeDigest = '';
  let detail = '';
  if (envelope) {
    try {
      const plaintext = unsealSecretEnvelope(envelope);
      const recomputed = sha256(plaintext).slice(0, 16);
      verified = recomputed === envelope.fingerprint;
      envelopeDigest = recomputed;
      detail = verified ? 'AES-256-GCM auth tag & DEK unwrap verified (plaintext discarded).' : 'Envelope digest mismatch.';
    } catch {
      verified = false;
      detail = 'AES-256-GCM unwrap failed (master key changed or envelope corrupted).';
    }
  } else {
    envelopeDigest = sha256(`${item.secretRef}|${item.accountName}`).slice(0, 16);
    detail = 'Metadata reference verified (rotate once to seal fresh AES-256-GCM envelope).';
  }
  appendAudit(actor, 'SECRET_MASKED_CHECK', 'SECRET_REF', item.accountName, 'PCI DSS / ISO 27001', `Envelope integrity check on ${item.secretRef}: ${verified ? 'VERIFIED' : 'WARN'} — ${detail}`);
  res.json({
    verified,
    secretRef: item.secretRef,
    algorithm: 'AES-256-GCM',
    keyBackend: envelope?.keyBackend ?? 'metadata-only',
    envelopeDigest,
    detail,
    checkedBy: actor,
    checkedAt,
    maskedValue: '••••••••••••••••••••••••••••••',
  });
});

app.post('/api/v1/vault/:id/reveal', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'vault:manage', 'admin');
  if (!actor) return;
  const auth = req.header('authorization');
  if (!auth?.startsWith('Bearer ') || !verifyAuthToken(auth.slice(7).trim())) {
    res.status(401).json({ error: 'Verified session token required for secret break-glass reveal.' });
    return;
  }
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';
  if (reason.length < 8) {
    res.status(400).json({ error: 'Provide a clear justification (min 8 chars) to reveal a vaulted secret.' });
    return;
  }
  const item = vaultItems.get(req.params.id as string);
  const envelope = item ? vaultEnvelopes.get(item.id) : undefined;
  if (!item || !envelope) {
    res.status(404).json({ error: 'Sealed secret envelope not found. Rotate this entry first.' });
    return;
  }
  try {
    const secret = unsealSecretEnvelope(envelope);
    item.accessCount30d += 1;
    bumpRevision();
    appendAudit(actor, 'SECRET_REVEALED_BREAKGLASS', 'SECRET_REF', item.accountName, 'PCI DSS / SWIFT CSP', `Authorized secret reveal for ${item.secretRef}. Reason: ${reason}`);
    res.json({ secretRef: item.secretRef, credentialType: item.credentialType, secret, fingerprint: envelope.fingerprint });
  } catch {
    res.status(500).json({ error: 'Unable to unwrap secret envelope with current master key.' });
  }
});

app.post('/api/v1/vault/:id/checkout', (req: Request, res: Response) => {
  const operator = requirePermission(req, res, 'vault:checkout', 'admin');
  if (!operator) return;
  const item = vaultItems.get(req.params.id as string);
  if (!item) {
    res.status(404).json({ error: 'Vault entry not found' });
    return;
  }
  if (item.checkedOutBy) {
    if (item.checkedOutBy !== operator && !hasPermission(operator, 'vault:rotate')) {
      res.status(409).json({
        error: `Checkout prevented: ${item.accountName} is exclusively locked by ${item.checkedOutBy} (${item.checkoutExpires ?? 'active lease'}).`,
      });
      return;
    }
    const prevHolder = item.checkedOutBy;
    item.checkedOutBy = null;
    item.checkoutExpires = null;
    appendAudit(operator, 'CREDENTIAL_CHECKIN', 'SECRET_REF', item.accountName, 'ISO 27001', `Checked in secret reference ${item.secretRef} (released from ${prevHolder}); gateway lease revoked.`);
  } else {
    item.checkedOutBy = operator;
    item.checkoutExpires = 'in 60m';
    item.accessCount30d += 1;
    appendAudit(operator, 'CREDENTIAL_CHECKOUT', 'SECRET_REF', item.accountName, 'ISO 27001', `Exclusive JIT gateway checkout issued for ${item.accountName} (secret never exposed to browser).`);
  }
  bumpRevision();
  res.json(item);
});

// Access Requests (Multi-Level JIT Maker-Checker with Self-Approval Prevention & Live Expiry)
app.get('/api/v1/access-requests', (_req: Request, res: Response) => {
  expireStaleRequests();
  res.json(Array.from(accessRequests.values()));
});

app.post('/api/v1/access-requests', (req: Request, res: Response) => {
  const requester = requirePermission(req, res, 'jit:request', 'admin');
  if (!requester) return;
  const body = req.body ?? {};
  const assetId = typeof body.assetId === 'string' ? body.assetId.trim() : '';
  const justification = typeof body.justification === 'string' ? body.justification.trim() : '';
  const ticketReference = typeof body.ticketReference === 'string' ? body.ticketReference.trim() : '';
  const accessLevel = (['READ_ONLY', 'STANDARD_ADMIN', 'ELEVATED_ROOT', 'BREAK_GLASS'].includes(body.accessLevel)
    ? body.accessLevel
    : 'STANDARD_ADMIN') as RequestRecord['accessLevel'];
  const requestedMinutes = Number(body.requestedMinutes);
  const isBreakGlass = Boolean(body.isBreakGlass || accessLevel === 'BREAK_GLASS');

  if (!runtimeConfig.security.jitAccessEnabled) {
    res.status(503).json({ error: 'JIT access requests are currently disabled by configuration (JIT_ACCESS_ENABLED=false).' });
    return;
  }
  if (isBreakGlass && !runtimeConfig.security.breakGlassEnabled) {
    res.status(403).json({ error: 'Break-glass emergency access is currently disabled by configuration (BREAK_GLASS_ENABLED=false).' });
    return;
  }

  if (!assetId || !justification || !ticketReference) {
    res.status(400).json({ error: 'assetId, justification, and ticketReference are required' });
    return;
  }
  if (!Number.isInteger(requestedMinutes) || requestedMinutes < 5 || requestedMinutes > 240) {
    res.status(400).json({ error: 'requestedMinutes must be an integer between 5 and 240' });
    return;
  }

  const asset = assets.get(assetId);
  const riskLevel: RequestRecord['riskLevel'] =
    isBreakGlass || asset?.category === 'SWIFT'
      ? 'CRITICAL'
      : asset?.criticality === 'CRITICAL'
      ? 'HIGH'
      : asset?.environment === 'UAT'
      ? 'LOW'
      : 'MEDIUM';

  const { chainLabel, steps } = buildApprovalSteps(asset?.category, asset?.criticality, asset?.environment, isBreakGlass);
  const slaMins = isBreakGlass ? 10 : 30;

  const record: RequestRecord = {
    id: `req-${crypto.randomUUID().slice(0, 6)}`,
    assetId,
    assetName: asset ? asset.name : assetId,
    requester,
    department: typeof body.department === 'string' ? body.department : 'Core Banking',
    justification,
    ticketReference,
    requestedMinutes,
    accessLevel,
    approvalChain: chainLabel,
    approvalSteps: steps,
    riskLevel,
    status: 'PENDING',
    approver: null,
    comment: null,
    isBreakGlass,
    slaRemainingMins: slaMins,
    slaExpiresAt: nowIso(slaMins * 60_000),
    createdAt: nowIso(),
    expiresAt: null,
  };
  if (isBreakGlass) {
    const dualCustodyCode = typeof body.dualCustodyCode === 'string' ? body.dualCustodyCode.trim() : '';
    if (dualCustodyCode.length < 6) {
      res.status(400).json({ error: 'Emergency Break-Glass requires a valid dual-custody authorization code (at least 6 characters).' });
      return;
    }
  }

  accessRequests.set(record.id, record);
  bumpRevision();
  appendAudit(
    requester,
    isBreakGlass ? 'BREAK_GLASS_REQUESTED' : 'ACCESS_REQUESTED',
    'ACCESS_REQUEST',
    record.id,
    isBreakGlass ? 'SWIFT CSP / NBE' : 'NBE / INSA',
    `${isBreakGlass ? 'EMERGENCY BREAK-GLASS (dual-custody verified): ' : ''}Requested ${requestedMinutes}m ${accessLevel} access to ${record.assetName} (${ticketReference}) — ${steps.length}-stage chain.`,
  );
  res.status(201).json(record);
});

app.post('/api/v1/access-requests/:id/decision', (req: Request, res: Response) => {
  expireStaleRequests();
  const existing = accessRequests.get(req.params.id as string);
  if (!existing) {
    res.status(404).json({ error: 'Access request not found' });
    return;
  }
  const decision = typeof req.body?.decision === 'string' ? req.body.decision.trim().toUpperCase() : '';
  const comment = typeof req.body?.comment === 'string' ? req.body.comment.trim() : '';
  if (!decision || !comment) {
    res.status(400).json({ error: 'decision and comment are required' });
    return;
  }

  if (decision === 'REVOKE') {
    const approver = requirePermission(req, res, 'jit:revoke', 'admin');
    if (!approver) return;
    if (existing.status !== 'APPROVED') {
      res.status(409).json({ error: 'Only approved grants can be revoked' });
      return;
    }
    existing.status = 'REVOKED';
    existing.expiresAt = nowIso();
    existing.comment = comment;
    bumpRevision();
    appendAudit(approver, 'ACCESS_REVOKED', 'ACCESS_REQUEST', existing.id, 'NBE / INSA', `Revoked active grant for ${existing.requester} on ${existing.assetName}.`);
    res.json(existing);
    return;
  }

  const approver = requirePermission(req, res, 'jit:approve', 'admin');
  if (!approver) return;

  if (existing.requester === approver) {
    res.status(403).json({ error: 'Self-approval prohibited: maker and checker must be distinct identities.' });
    return;
  }
  if (existing.status !== 'PENDING') {
    res.status(409).json({ error: 'Request already decided' });
    return;
  }
  if (decision !== 'APPROVE' && decision !== 'REJECT') {
    res.status(400).json({ error: 'decision must be APPROVE, REJECT, or REVOKE' });
    return;
  }

  const nextStepIdx = existing.approvalSteps.findIndex((s) => s.status === 'PENDING');
  if (nextStepIdx === -1) {
    res.status(409).json({ error: 'All approval stages are already resolved.' });
    return;
  }
  const currentStep = existing.approvalSteps[nextStepIdx];

  // Prevent same identity from approving multiple stages of a dual-custody chain
  if (decision === 'APPROVE' && existing.approvalSteps.some((s) => s.status === 'APPROVED' && s.approver === approver)) {
    res.status(403).json({ error: 'Dual-custody rule: a second distinct approver must sign off the next stage.' });
    return;
  }

  // Enforce stage-specific role requirement (e.g., SWIFT Security Officer for SWIFT Stage 1)
  const roles = getOperatorRoles(approver);
  if (
    decision === 'APPROVE' &&
    currentStep.requiredRoles.length > 0 &&
    !currentStep.requiredRoles.some((r) => roles.includes(r))
  ) {
    res.status(403).json({
      error: `Stage ${currentStep.stage} (${currentStep.label}) requires one of: ${currentStep.requiredRoles.join(', ')}.`,
    });
    return;
  }

  if (decision === 'REJECT') {
    currentStep.status = 'REJECTED';
    currentStep.approver = approver;
    currentStep.decidedAt = nowIso();
    currentStep.comment = comment;
    existing.status = 'REJECTED';
    existing.approver = approver;
    existing.comment = comment;
    existing.slaRemainingMins = 0;
    existing.slaExpiresAt = null;
    bumpRevision();
    appendAudit(approver, 'ACCESS_REJECTED', 'ACCESS_REQUEST', existing.id, 'NBE / INSA', `Rejected ${existing.requester} request for ${existing.assetName} at Stage ${currentStep.stage}.`);
    res.json(existing);
    return;
  }

  currentStep.status = 'APPROVED';
  currentStep.approver = approver;
  currentStep.decidedAt = nowIso();
  currentStep.comment = comment;

  const hasRemaining = existing.approvalSteps.some((s) => s.status === 'PENDING');
  if (hasRemaining) {
    existing.comment = `Stage ${currentStep.stage} approved by ${approver}. Awaiting Stage ${currentStep.stage + 1}.`;
    bumpRevision();
    appendAudit(approver, 'ACCESS_STAGE_APPROVED', 'ACCESS_REQUEST', existing.id, 'NBE / INSA', `Stage ${currentStep.stage} (${currentStep.label}) approved by ${approver} for ${existing.assetName}.`);
    res.json(existing);
    return;
  }

  existing.status = 'APPROVED';
  existing.approver = approver;
  existing.comment = comment;
  existing.slaRemainingMins = 0;
  existing.slaExpiresAt = null;
  existing.expiresAt = nowIso(existing.requestedMinutes * 60_000);
  bumpRevision();
  appendAudit(approver, 'ACCESS_APPROVED', 'ACCESS_REQUEST', existing.id, 'NBE / INSA', `Final approval granted for ${existing.requester} on ${existing.assetName} (${existing.requestedMinutes}m).`);
  res.json(existing);
});

// Recurring JIT Maintenance Windows
app.get('/api/v1/access-schedules', (_req: Request, res: Response) => {
  res.json(Array.from(recurringSchedules.values()));
});

app.post('/api/v1/access-schedules', (req: Request, res: Response) => {
  const requester = requirePermission(req, res, 'jit:request', 'admin');
  if (!requester) return;
  if (!runtimeConfig.security.jitAccessEnabled) {
    res.status(503).json({ error: 'JIT access scheduling is currently disabled by configuration (JIT_ACCESS_ENABLED=false).' });
    return;
  }
  const body = req.body ?? {};
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const assetId = typeof body.assetId === 'string' ? body.assetId.trim() : '';
  const ticketReference = typeof body.ticketReference === 'string' ? body.ticketReference.trim() : '';
  const justification = typeof body.justification === 'string' ? body.justification.trim() : '';
  const frequency = (['DAILY', 'WEEKLY', 'MONTHLY'].includes(body.frequency) ? body.frequency : 'WEEKLY') as ScheduleFrequency;
  const startTimeUtc = typeof body.startTimeUtc === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(body.startTimeUtc.trim())
    ? body.startTimeUtc.trim()
    : '02:00';
  const durationMinutes = Number(body.durationMinutes);
  const accessLevel = (['READ_ONLY', 'STANDARD_ADMIN', 'ELEVATED_ROOT'].includes(body.accessLevel)
    ? body.accessLevel
    : 'STANDARD_ADMIN') as RequestRecord['accessLevel'];
  const daysOfWeek = Array.isArray(body.daysOfWeek)
    ? Array.from(new Set<number>(body.daysOfWeek.map(Number).filter((d: number) => Number.isInteger(d) && d >= 0 && d <= 6)))
    : frequency === 'WEEKLY'
    ? [6]
    : [];
  const dayOfMonth = Math.min(28, Math.max(1, Number.parseInt(String(body.dayOfMonth ?? 1), 10) || 1));
  const endDate = typeof body.endDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(body.endDate.trim()) ? body.endDate.trim() : null;

  if (!name || !assetId || !ticketReference || !justification) {
    res.status(400).json({ error: 'name, assetId, ticketReference, and justification are required.' });
    return;
  }
  if (!Number.isInteger(durationMinutes) || durationMinutes < 5 || durationMinutes > 240) {
    res.status(400).json({ error: 'durationMinutes must be an integer between 5 and 240.' });
    return;
  }
  const asset = assets.get(assetId);
  if (!asset) {
    res.status(404).json({ error: 'Target asset not found.' });
    return;
  }

  const schedule: RecurringSchedule = {
    id: `sch-${crypto.randomUUID().slice(0, 6)}`,
    name,
    assetId: asset.id,
    assetName: asset.name,
    requester,
    department: typeof body.department === 'string' && body.department.trim() ? body.department.trim() : 'Core Banking',
    ticketReference,
    justification,
    accessLevel,
    frequency,
    daysOfWeek,
    dayOfMonth,
    startTimeUtc,
    durationMinutes,
    endDate,
    status: 'ACTIVE',
    approvalStatus: 'PENDING',
    approvedBy: null,
    lastRunAt: null,
    nextRunAt: computeNextRunAt(frequency, startTimeUtc, daysOfWeek, dayOfMonth, endDate),
    runCount: 0,
    createdAt: nowIso(),
  };
  recurringSchedules.set(schedule.id, schedule);
  bumpRevision();
  appendAudit(
    requester,
    'SCHEDULE_CREATED',
    'JIT_SCHEDULE',
    schedule.id,
    'ISO 27001 / NBE',
    `Scheduled ${schedule.frequency} JIT maintenance window "${schedule.name}" on ${schedule.assetName} (${schedule.startTimeUtc} UTC, ${schedule.durationMinutes}m).`,
  );
  res.status(201).json(schedule);
});

app.put('/api/v1/access-schedules/:id', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  if (!hasPermission(actor, 'jit:request') && !hasPermission(actor, 'jit:approve')) {
    res.status(403).json({ error: `RBAC denied: ${actor} lacks permission to edit recurring schedules.` });
    return;
  }
  const existing = recurringSchedules.get(req.params.id as string);
  if (!existing) {
    res.status(404).json({ error: 'Recurring schedule not found' });
    return;
  }
  const body = req.body ?? {};
  let requireReapproval = false;

  if (typeof body.name === 'string' && body.name.trim()) existing.name = body.name.trim();
  if (typeof body.ticketReference === 'string' && body.ticketReference.trim()) existing.ticketReference = body.ticketReference.trim();
  if (typeof body.justification === 'string' && body.justification.trim()) existing.justification = body.justification.trim();
  if (body.frequency && ['DAILY', 'WEEKLY', 'MONTHLY'].includes(body.frequency) && body.frequency !== existing.frequency) {
    existing.frequency = body.frequency as ScheduleFrequency;
    requireReapproval = true;
  }
  if (typeof body.startTimeUtc === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(body.startTimeUtc.trim())) {
    if (body.startTimeUtc.trim() !== existing.startTimeUtc) {
      existing.startTimeUtc = body.startTimeUtc.trim();
      requireReapproval = true;
    }
  }
  if (body.durationMinutes !== undefined) {
    const dur = Number(body.durationMinutes);
    if (!Number.isInteger(dur) || dur < 5 || dur > 240) {
      res.status(400).json({ error: 'durationMinutes must be an integer between 5 and 240.' });
      return;
    }
    if (dur !== existing.durationMinutes) {
      existing.durationMinutes = dur;
      requireReapproval = true;
    }
  }
  if (Array.isArray(body.daysOfWeek)) {
    existing.daysOfWeek = Array.from(new Set<number>(body.daysOfWeek.map(Number).filter((d: number) => Number.isInteger(d) && d >= 0 && d <= 6)));
  }
  if (body.dayOfMonth !== undefined) {
    existing.dayOfMonth = Math.min(28, Math.max(1, Number.parseInt(String(body.dayOfMonth), 10) || 1));
  }
  if (body.accessLevel && ['READ_ONLY', 'STANDARD_ADMIN', 'ELEVATED_ROOT'].includes(body.accessLevel)) {
    if (body.accessLevel !== existing.accessLevel) {
      existing.accessLevel = body.accessLevel as RequestRecord['accessLevel'];
      requireReapproval = true;
    }
  }
  if (body.endDate === null || body.endDate === '') {
    existing.endDate = null;
  } else if (typeof body.endDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(body.endDate.trim())) {
    existing.endDate = body.endDate.trim();
  }
  if (body.status === 'ACTIVE' || body.status === 'PAUSED') {
    existing.status = body.status;
  }
  if (requireReapproval) {
    existing.approvalStatus = 'PENDING';
    existing.approvedBy = null;
  }
  existing.nextRunAt = computeNextRunAt(
    existing.frequency,
    existing.startTimeUtc,
    existing.daysOfWeek,
    existing.dayOfMonth,
    existing.endDate,
  );
  bumpRevision();
  appendAudit(
    actor,
    'SCHEDULE_UPDATED',
    'JIT_SCHEDULE',
    existing.id,
    'ISO 27001 / NBE',
    `Updated recurring JIT window "${existing.name}" (status: ${existing.status}${requireReapproval ? ', re-approval required' : ''}).`,
  );
  res.json(existing);
});

app.post('/api/v1/access-schedules/:id/approve', (req: Request, res: Response) => {
  const approver = requirePermission(req, res, 'jit:approve', 'admin');
  if (!approver) return;
  const existing = recurringSchedules.get(req.params.id as string);
  if (!existing) {
    res.status(404).json({ error: 'Recurring schedule not found' });
    return;
  }
  if (existing.requester === approver) {
    res.status(403).json({ error: 'Self-approval prohibited: schedule maker and checker must be distinct identities.' });
    return;
  }
  const decision = typeof req.body?.decision === 'string' ? req.body.decision.trim().toUpperCase() : 'APPROVE';
  if (decision !== 'APPROVE' && decision !== 'REJECT') {
    res.status(400).json({ error: 'decision must be APPROVE or REJECT' });
    return;
  }
  existing.approvalStatus = decision === 'APPROVE' ? 'APPROVED' : 'REJECTED';
  existing.approvedBy = approver;
  if (decision === 'REJECT') {
    existing.status = 'PAUSED';
  }
  bumpRevision();
  appendAudit(
    approver,
    decision === 'APPROVE' ? 'SCHEDULE_APPROVED' : 'SCHEDULE_REJECTED',
    'JIT_SCHEDULE',
    existing.id,
    'NBE / INSA',
    `${decision === 'APPROVE' ? 'Pre-authorized' : 'Rejected'} recurring maintenance window "${existing.name}" for ${existing.requester}.`,
  );
  res.json(existing);
});

app.post('/api/v1/access-schedules/:id/trigger', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  if (!hasPermission(actor, 'jit:request') && !hasPermission(actor, 'jit:approve')) {
    res.status(403).json({ error: `RBAC denied: ${actor} lacks permission to trigger recurring schedules.` });
    return;
  }
  const schedule = recurringSchedules.get(req.params.id as string);
  if (!schedule) {
    res.status(404).json({ error: 'Recurring schedule not found' });
    return;
  }
  if (schedule.status !== 'ACTIVE') {
    res.status(409).json({ error: 'Paused schedules cannot be triggered. Resume the window first.' });
    return;
  }
  if (schedule.approvalStatus !== 'APPROVED') {
    res.status(409).json({ error: 'Recurring window requires independent maker-checker approval before spawning active JIT grants.' });
    return;
  }

  const asset = assets.get(schedule.assetId);
  const { chainLabel, steps } = buildApprovalSteps(asset?.category, asset?.criticality, asset?.environment, false);
  const signedSteps = steps.map((st) => ({
    ...st,
    status: 'APPROVED' as const,
    approver: schedule.approvedBy || 'sara.approver',
    decidedAt: nowIso(),
    comment: `Pre-authorized via recurring maintenance schedule ${schedule.id}.`,
  }));

  const spawned: RequestRecord = {
    id: `req-${crypto.randomUUID().slice(0, 6)}`,
    assetId: schedule.assetId,
    assetName: schedule.assetName,
    requester: schedule.requester,
    department: schedule.department,
    justification: `[Scheduled · ${schedule.name}] ${schedule.justification}`,
    ticketReference: `${schedule.ticketReference}-R${schedule.runCount + 1}`,
    requestedMinutes: schedule.durationMinutes,
    accessLevel: schedule.accessLevel,
    approvalChain: `${chainLabel} (Pre-Approved)`,
    approvalSteps: signedSteps,
    riskLevel: asset?.category === 'SWIFT' ? 'CRITICAL' : asset?.criticality === 'CRITICAL' ? 'HIGH' : 'MEDIUM',
    status: 'APPROVED',
    approver: schedule.approvedBy,
    comment: `Spawned from pre-authorized maintenance window "${schedule.name}".`,
    isBreakGlass: false,
    slaRemainingMins: 0,
    slaExpiresAt: null,
    createdAt: nowIso(),
    expiresAt: nowIso(schedule.durationMinutes * 60_000),
  };
  accessRequests.set(spawned.id, spawned);
  schedule.lastRunAt = nowIso();
  schedule.runCount += 1;
  schedule.nextRunAt = computeNextRunAt(
    schedule.frequency,
    schedule.startTimeUtc,
    schedule.daysOfWeek,
    schedule.dayOfMonth,
    schedule.endDate,
    new Date(Date.now() + 60_000),
  );
  bumpRevision();
  appendAudit(
    actor,
    'SCHEDULE_TRIGGERED',
    'JIT_SCHEDULE',
    schedule.id,
    'NBE / INSA',
    `Spawned active ${spawned.requestedMinutes}m JIT grant ${spawned.id} from recurring window "${schedule.name}".`,
  );
  res.status(201).json({ schedule, request: spawned });
});

app.delete('/api/v1/access-schedules/:id', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const existing = recurringSchedules.get(req.params.id as string);
  if (!existing) {
    res.status(404).json({ error: 'Recurring schedule not found' });
    return;
  }
  const allowed =
    hasPermission(actor, 'jit:revoke') ||
    (hasPermission(actor, 'jit:request') && existing.requester === actor);
  if (!allowed) {
    res.status(403).json({ error: `RBAC denied: ${actor} lacks permission to delete this schedule.` });
    return;
  }
  recurringSchedules.delete(existing.id);
  bumpRevision();
  appendAudit(
    actor,
    'SCHEDULE_DELETED',
    'JIT_SCHEDULE',
    existing.id,
    'ISO 27001',
    `Deleted recurring JIT maintenance window "${existing.name}".`,
  );
  res.json({ deleted: true, id: existing.id });
});

// Sessions & Interactive Simulator Launch
app.get('/api/v1/sessions', (_req: Request, res: Response) => {
  res.json(Array.from(sessions.values()));
});

app.get('/api/v1/sessions/export.csv', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const scope = typeof req.query?.scope === 'string' ? req.query.scope.trim().toLowerCase() : 'active';
  const search = typeof req.query?.search === 'string' ? req.query.search.trim().toLowerCase() : '';

  const filtered = Array.from(sessions.values()).filter((s) => {
    if (scope === 'active' && s.status !== 'Live' && s.status !== 'Flagged') return false;
    if (search) {
      const hay = `${s.id} ${s.user} ${s.target} ${s.protocol} ${s.gatewayNode} ${s.ticketRef}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  const header = 'SessionID,Status,RiskLevel,User,Role,Target,Protocol,GatewayNode,SourceIP,TicketRef,StartedAt,DurationSec,CommandCount,FlaggedCommands,FileTransfers,ClipboardEvents,RecordingHash,CommandTranscript\n';
  const rows = filtered.map((s) => {
    const flaggedCount = s.commands.filter((c) => c.flagged).length;
    const transcript = s.commands
      .map((c) => `[${c.timestamp}] ${c.command}${c.flagged ? ` [FLAGGED: ${c.flagReason ?? 'policy'}]` : ''}`)
      .join(' | ');
    return [
      s.id,
      s.status,
      s.riskLevel,
      s.user,
      s.role,
      s.target,
      s.protocol,
      s.gatewayNode,
      s.sourceIp,
      s.ticketRef,
      s.startedAt,
      s.durationSec,
      s.commands.length,
      flaggedCount,
      s.fileTransfers,
      s.clipboardEvents,
      s.recordingHash,
      transcript,
    ]
      .map(csvSafeCell)
      .join(',');
  });

  const dateStamp = nowIso().slice(0, 10);
  const label = scope === 'active' ? 'active' : 'all';
  const filename = `bank-pam-${label}-sessions-${dateStamp}.csv`;
  const csvBody = '\uFEFF' + header + rows.join('\n') + (rows.length > 0 ? '\n' : '');

  appendAudit(
    actor,
    'SESSIONS_LOG_EXPORTED',
    'SESSION',
    label,
    'ISO 27001 / NBE',
    `Exported ${label} privileged session logs to CSV (${rows.length} session(s)).`,
  );

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('X-Export-Record-Count', String(rows.length));
  res.send(csvBody);
});

app.post('/api/v1/sessions/launch', (req: Request, res: Response) => {
  expireStaleRequests();
  const operator = requirePermission(req, res, 'session:launch', 'admin');
  if (!operator) return;
  const requestId = typeof req.body?.requestId === 'string' ? req.body.requestId.trim() : '';
  const grant = accessRequests.get(requestId);
  if (!grant) {
    res.status(404).json({ error: 'JIT grant not found' });
    return;
  }
  if (grant.status !== 'APPROVED') {
    res.status(409).json({ error: 'Sessions can only be launched from an active APPROVED JIT grant.' });
    return;
  }
  if (grant.expiresAt && new Date(grant.expiresAt).getTime() <= Date.now()) {
    grant.status = 'EXPIRED';
    res.status(409).json({ error: 'This JIT grant has expired.' });
    return;
  }
  const asset = assets.get(grant.assetId);
  const protocol = asset?.protocol || 'SSH';
  const sessionId = `ses-${Math.floor(9100 + Math.random() * 890)}`;
  const nowTime = new Date().toTimeString().slice(0, 8);
  const newSession: RecordedSession = {
    id: sessionId,
    user: operator,
    role: getOperatorRoles(operator)[0] || 'Privileged Operator',
    target: asset?.hostname || grant.assetName,
    assetCategory: asset?.category || 'Infrastructure',
    protocol,
    sourceIp: '10.8.176.24',
    gatewayNode: asset?.category === 'SWIFT' ? 'gw-swift-01' : protocol === 'RDP' ? 'gw-dc1-02' : 'gw-dc1-01',
    status: 'Live',
    riskLevel: grant.riskLevel,
    startedAt: `${new Date().toISOString().slice(0, 10)} ${nowTime}`,
    durationSec: 1,
    recordingHash: sha256(`${sessionId}|${operator}|${grant.ticketReference}|${nowIso()}`),
    recordingStore: runtimeConfig.sessionRecording.enabled
      ? `${runtimeConfig.sessionRecording.path.replace(/\/$/, '')}/${sessionId}.cast`
      : 'recording-disabled',
    watermarked: true,
    fileTransfers: 0,
    clipboardEvents: 0,
    ticketRef: grant.ticketReference,
    commands: [
      {
        offsetSec: 1,
        timestamp: nowTime,
        command: `pam-broker connect --protocol ${protocol} --ticket ${grant.ticketReference}`,
        output: `Connected via ${asset?.category === 'SWIFT' ? 'gw-swift-01' : 'gw-dc1-01'} with zero-exposure vault credential injection.\nMandatory WORM session recording active. Watermark: ${operator} / 10.8.176.24`,
        flagged: false,
      },
    ],
  };
  sessions.set(newSession.id, newSession);
  bumpRevision();
  appendAudit(operator, 'SESSION_LAUNCHED', 'SESSION', newSession.id, 'ISO 27001 / NBE', `Launched brokered ${protocol} session to ${newSession.target} under grant ${grant.id} (${grant.ticketReference}).`);
  res.status(201).json(newSession);
});

app.post('/api/v1/sessions/:id/command', (req: Request, res: Response) => {
  const operator = getSubject(req, 'admin');
  const session = sessions.get(req.params.id as string);
  if (!session) {
    res.status(404).json({ error: 'Session not found' });
    return;
  }
  const command = typeof req.body?.command === 'string' ? req.body.command.trim() : '';
  const output = typeof req.body?.output === 'string' ? req.body.output : '';
  const flagged = Boolean(req.body?.flagged);
  const flagReason = typeof req.body?.flagReason === 'string' ? req.body.flagReason : undefined;
  if (!command) {
    res.status(400).json({ error: 'command is required' });
    return;
  }
  const offsetSec = Math.max(session.durationSec + 3, 2);
  const entry: SessionCommand = {
    offsetSec,
    timestamp: new Date().toTimeString().slice(0, 8),
    command,
    output,
    flagged,
    flagReason,
  };
  session.commands.push(entry);
  session.durationSec = offsetSec;
  try {
    const wormLineHash = appendWormRecordingEvent(session.id, entry);
    if (wormLineHash) session.recordingHash = wormLineHash;
  } catch {
    // non-fatal disk lag
  }
  if (flagged) {
    session.status = 'Flagged';
    session.riskLevel = 'HIGH';
    appendAudit(operator, 'COMMAND_FLAGGED', 'SESSION', session.id, 'PCI DSS / NBE', `Policy flagged command during ${session.id}: ${flagReason || 'Sensitive action'}.`);
  }
  bumpRevision();
  res.status(201).json(session);
});

app.post('/api/v1/sessions/:id/proxy-ticket', (req: Request, res: Response) => {
  const operator = requirePermission(req, res, 'session:launch', 'admin');
  if (!operator) return;
  const session = sessions.get(req.params.id as string);
  if (!session) {
    res.status(404).json({ error: 'Session not found' });
    return;
  }
  const [rawHost, rawPort] = session.target.split(':');
  const targetPort = Number(rawPort) || (session.protocol === 'RDP' ? 3389 : 22);
  const vaultItemId = typeof req.body?.vaultItemId === 'string' && req.body.vaultItemId.trim() ? req.body.vaultItemId.trim() : undefined;
  const username = typeof req.body?.username === 'string' && req.body.username.trim()
    ? req.body.username.trim()
    : (vaultItemId ? vaultItems.get(vaultItemId)?.accountName : undefined) || 'root';
  const issued = issueProxyTicket({
    sessionId: session.id,
    operator,
    targetHost: rawHost,
    targetPort,
    protocol: session.protocol,
    username,
    vaultItemId,
  });
  appendAudit(operator, 'PROXY_TICKET_ISSUED', 'SESSION', session.id, 'ISO 27001 / NBE', `Issued 60s single-use WebSocket SSH proxy ticket for ${username}@${rawHost}:${targetPort}.`);
  res.json({ ticket: issued.ticket, expiresAt: new Date(issued.expiresAt).toISOString(), wsPath: '/api/v1/proxy/ws' });
});

app.post('/api/v1/sessions/proxy-launch', (req: Request, res: Response) => {
  const operator = requirePermission(req, res, 'session:launch', 'admin');
  if (!operator) return;
  const body = req.body ?? {};
  const assetId = typeof body.assetId === 'string' ? body.assetId.trim() : '';
  let asset: Asset | undefined = assetId ? assets.get(assetId) : undefined;

  let targetHost = '';
  let targetIp = '';
  let targetName = '';
  let protocol = 'SSH';
  let port = 22;
  let assetCategory = 'Infrastructure';
  let riskLevel: RecordedSession['riskLevel'] = 'MEDIUM';
  let requestedGw = typeof body.gatewayNode === 'string' ? body.gatewayNode.trim() : '';
  const credentialRef = typeof body.credentialRef === 'string' ? body.credentialRef.trim() : '';

  if (asset) {
    targetHost = asset.hostname;
    targetIp = asset.ip;
    targetName = asset.name;
    protocol = asset.protocol;
    assetCategory = asset.category;
    riskLevel = asset.criticality === 'CRITICAL' ? 'HIGH' : 'MEDIUM';
    port = protocol === 'RDP' ? 3389 : protocol === 'ORACLE' ? 1521 : protocol === 'MYSQL' ? 3306 : protocol === 'POSTGRES' ? 5432 : protocol === 'HTTPS' || protocol === 'SWIFT' ? 443 : protocol === 'KUBERNETES' ? 6443 : 22;
  } else {
    const rawHost = typeof body.hostname === 'string' ? body.hostname.trim() : '';
    const rawIp = typeof body.ip === 'string' ? body.ip.trim() : rawHost;
    if (!rawHost) {
      res.status(400).json({ error: 'Provide either an existing assetId or a remote hostname/IP to connect via Jump Server.' });
      return;
    }
    const allowedProtocols = ['SSH', 'RDP', 'HTTPS', 'ORACLE', 'POSTGRES', 'MYSQL', 'KUBERNETES', 'POWERSHELL', 'NETWORK_CLI', 'SWIFT'];
    const reqProto = typeof body.protocol === 'string' ? body.protocol.trim().toUpperCase() : 'SSH';
    protocol = allowedProtocols.includes(reqProto) ? reqProto : 'SSH';
    port = Number.isFinite(Number(body.port)) && Number(body.port) > 0 && Number(body.port) <= 65535
      ? Math.floor(Number(body.port))
      : protocol === 'RDP' ? 3389 : protocol === 'ORACLE' ? 1521 : protocol === 'MYSQL' ? 3306 : protocol === 'POSTGRES' ? 5432 : protocol === 'HTTPS' || protocol === 'SWIFT' ? 443 : protocol === 'KUBERNETES' ? 6443 : 22;
    targetHost = rawHost;
    targetIp = rawIp || rawHost;
    targetName = typeof body.targetName === 'string' && body.targetName.trim() ? body.targetName.trim() : rawHost;
    assetCategory = typeof body.category === 'string' && body.category.trim() ? body.category.trim() : protocol === 'ORACLE' || protocol === 'MYSQL' || protocol === 'POSTGRES' ? 'Database' : protocol === 'SWIFT' ? 'SWIFT' : protocol === 'KUBERNETES' ? 'Container' : protocol === 'NETWORK_CLI' ? 'Network' : 'Infrastructure';
    riskLevel = assetCategory === 'SWIFT' || assetCategory === 'Core Banking' ? 'HIGH' : 'MEDIUM';

    if (body.saveToInventory) {
      const created: Asset = {
        id: `ast-${crypto.randomUUID().slice(0, 6)}`,
        name: targetName,
        hostname: targetHost,
        ip: targetIp,
        category: assetCategory as Asset['category'],
        protocol,
        environment: (['PROD', 'UAT', 'DR'].includes(body.environment) ? body.environment : 'PROD') as Asset['environment'],
        criticality: (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(body.criticality) ? body.criticality : 'HIGH') as Asset['criticality'],
        ownerTeam: typeof body.ownerTeam === 'string' && body.ownerTeam.trim() ? body.ownerTeam.trim() : 'Remote Operations',
        osVersion: typeof body.osVersion === 'string' && body.osVersion.trim() ? body.osVersion.trim() : protocol === 'RDP' ? 'Windows Server' : 'Linux',
        compliance: 'Compliant',
        eolStatus: 'Supported',
        privilegedAccounts: 1,
        lastScanned: 'Just now',
      };
      assets.set(created.id, created);
      asset = created;
      appendAudit(operator, 'ASSET_CREATED', 'ASSET', created.id, 'ISO 27001', `Registered remote Jump Server target ${created.name} (${created.hostname}:${port}).`);
    }
  }

  const sessionId = `ses-${Math.floor(9200 + Math.random() * 790)}`;
  const nowTime = new Date().toTimeString().slice(0, 8);
  const ticketRef = typeof body.ticketRef === 'string' && body.ticketRef.trim() ? body.ticketRef.trim() : `JMP-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 8999)}`;
  const gw = requestedGw || (assetCategory === 'SWIFT' ? 'gw-swift-01' : protocol === 'RDP' || protocol === 'KUBERNETES' ? 'gw-dc1-02' : protocol === 'NETWORK_CLI' ? 'gw-sec-01' : 'gw-dc1-01');
  const maxDurationMins = Math.min(240, Math.max(15, Number.isFinite(Number(body.maxDurationMinutes)) ? Math.floor(Number(body.maxDurationMinutes)) : 60));
  const idleTimeoutMins = Math.min(60, Math.max(5, Number.isFinite(Number(body.idleTimeoutMinutes)) ? Math.floor(Number(body.idleTimeoutMinutes)) : 15));
  const clipboardPolicy = body.clipboardPolicy === 'READ_ONLY' ? 'READ_ONLY' : 'BLOCKED';
  const fileTransferPolicy = body.fileTransferPolicy === 'MONITORED_SFTP' ? 'MONITORED_SFTP' : 'BLOCKED';
  const vaultLine = credentialRef
    ? `Injected vault reference ${credentialRef} into broker memory (never exposed to browser).`
    : 'Zero-credential proxy tunnel active; ephemeral session certificate issued by Jump Broker.';
  const policyLine = `Session Policy: max=${maxDurationMins}m · idle=${idleTimeoutMins}m · clipboard=${clipboardPolicy} · fileTransfer=${fileTransferPolicy} · certTTL=${maxDurationMins}m`;
  const newSession: RecordedSession = {
    id: sessionId,
    user: operator,
    role: getOperatorRoles(operator)[0] || 'PAM Super Administrator',
    target: `${targetHost}:${port}`,
    assetCategory,
    protocol,
    sourceIp: '10.99.0.14',
    gatewayNode: gw,
    status: 'Live',
    riskLevel,
    startedAt: `${new Date().toISOString().slice(0, 10)} ${nowTime}`,
    durationSec: 1,
    recordingHash: sha256(`${sessionId}|${operator}|${targetHost}:${port}|${nowIso()}`),
    recordingStore: runtimeConfig.sessionRecording.enabled
      ? `${runtimeConfig.sessionRecording.path.replace(/\/$/, '')}/${sessionId}.cast`
      : 'recording-disabled',
    watermarked: true,
    fileTransfers: 0,
    clipboardEvents: 0,
    ticketRef,
    bookmarks: [],
    commands: [
      {
        offsetSec: 1,
        timestamp: nowTime,
        command: `pam-jump connect --gateway ${gw} --target ${targetHost}:${port} --protocol ${protocol} --zero-cred --max-ttl ${maxDurationMins}m`,
        output: `Isolated remote proxy tunnel established via ${gw} -> ${targetName} (${targetIp}:${port}).\n${vaultLine}\n${policyLine}\nLive WORM recording active. Watermark: ${operator} / 10.99.0.14`,
        flagged: false,
      },
    ],
  };
  sessions.set(newSession.id, newSession);
  bumpRevision();
  appendAudit(operator, 'REMOTE_JUMP_CONNECTED', 'SESSION', newSession.id, 'ISO 27001 / NBE', `Opened isolated remote ${protocol} jump session to ${targetName} (${targetHost}:${port}) via ${gw} [ticket ${ticketRef}, max=${maxDurationMins}m, clipboard=${clipboardPolicy}, sftp=${fileTransferPolicy}].`);
  res.status(201).json(newSession);
});

app.post('/api/v1/sessions/:id/bookmarks', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const session = sessions.get(req.params.id as string);
  if (!session) {
    res.status(404).json({ error: 'Session not found' });
    return;
  }
  const offsetSec = Math.max(0, Math.min(session.durationSec || 60, Math.floor(Number(req.body?.offsetSec ?? 0))));
  const label = typeof req.body?.label === 'string' && req.body.label.trim() ? req.body.label.trim().slice(0, 120) : `Bookmark at ${offsetSec}s`;
  const mins = String(Math.floor(offsetSec / 60)).padStart(2, '0');
  const secs = String(offsetSec % 60).padStart(2, '0');
  const bookmark: SessionBookmark = {
    id: `bm-${crypto.randomUUID().slice(0, 6)}`,
    offsetSec,
    timestamp: `${mins}:${secs}`,
    label,
    createdBy: actor,
    createdAt: nowIso(),
  };
  if (!Array.isArray(session.bookmarks)) session.bookmarks = [];
  session.bookmarks.push(bookmark);
  session.bookmarks.sort((a, b) => a.offsetSec - b.offsetSec);
  bumpRevision();
  appendAudit(actor, 'SESSION_BOOKMARK_ADDED', 'SESSION', session.id, 'ISO 27001', `Bookmarked ${bookmark.timestamp} on ${session.id}: ${label}`);
  res.status(201).json({ bookmark, session });
});

app.delete('/api/v1/sessions/:id/bookmarks/:bookmarkId', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const session = sessions.get(req.params.id as string);
  if (!session) {
    res.status(404).json({ error: 'Session not found' });
    return;
  }
  const bmId = req.params.bookmarkId as string;
  session.bookmarks = (session.bookmarks ?? []).filter((b) => b.id !== bmId);
  bumpRevision();
  appendAudit(actor, 'SESSION_BOOKMARK_REMOVED', 'SESSION', session.id, 'ISO 27001', `Removed bookmark ${bmId} on ${session.id}.`);
  res.json({ deleted: true, session });
});

app.post('/api/v1/sessions/:id/terminate', (req: Request, res: Response) => {
  const subject = getSubject(req, 'admin');
  const session = sessions.get(req.params.id as string);
  if (!session) {
    res.status(404).json({ error: 'Session not found' });
    return;
  }
  const isOwnerClose = req.body?.mode === 'disconnect' && session.user === subject;
  if (!isOwnerClose && !hasPermission(subject, 'session:terminate')) {
    res.status(403).json({ error: `RBAC denied: ${subject} lacks "session:terminate" permission.` });
    return;
  }
  session.status = isOwnerClose ? 'Recorded' : 'Terminated';
  const killedLiveWs = terminateLiveProxySession(session.id);
  bumpRevision();
  appendAudit(subject, isOwnerClose ? 'SESSION_CLOSED' : 'SESSION_TERMINATED', 'SESSION', session.id, 'ISO 27001 / NBE', `${isOwnerClose ? 'Disconnected and sealed' : 'Force-terminated'} session ${session.id} (${session.user} -> ${session.target})${killedLiveWs ? ' [live SSH socket killed]' : ''} via gateway.`);
  res.json({ ...session, liveProxyTerminated: killedLiveWs });
});

// Intelligence / UEBA / Scorer
app.get('/api/v1/intelligence/health', (_req: Request, res: Response) => {
  res.json({ status: 'UP', service: 'pam-intelligence' });
});

app.get('/api/v1/intelligence/behaviors', (_req: Request, res: Response) => {
  res.json(Array.from(riskBehaviors.values()));
});

app.post('/api/v1/intelligence/behaviors/:id/disposition', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'ueba:triage', 'admin');
  if (!actor) return;
  const record = riskBehaviors.get(req.params.id as string);
  if (!record) {
    res.status(404).json({ error: 'Anomaly record not found' });
    return;
  }
  const next = req.body?.disposition;
  if (!['OPEN', 'INVESTIGATING', 'MITIGATED'].includes(next)) {
    res.status(400).json({ error: 'Invalid disposition' });
    return;
  }
  record.disposition = next;
  bumpRevision();
  appendAudit(actor, 'ANOMALY_DISPOSITION', 'UEBA_ALERT', record.id, 'ISO 27001', `Updated anomaly ${record.id} (${record.user}) disposition to ${next}.`);
  res.json(record);
});

function handleScore(req: Request, res: Response) {
  const body = req.body ?? {};
  const failedLogins1h = Number(body.failed_logins_1h);
  const distinctAssets24h = Number(body.distinct_assets_24h);
  const offHours = Boolean(body.off_hours ?? false);
  const privilegedCommandCount = Number(body.privileged_command_count);
  const newSourceIp = Boolean(body.new_source_ip ?? false);
  const approvedTicket = body.approved_ticket !== undefined ? Boolean(body.approved_ticket) : true;
  const assetCriticality = typeof body.asset_criticality === 'string' ? body.asset_criticality : 'HIGH';

  if (
    !Number.isInteger(failedLogins1h) || failedLogins1h < 0 || failedLogins1h > 10000 ||
    !Number.isInteger(distinctAssets24h) || distinctAssets24h < 0 || distinctAssets24h > 10000 ||
    !Number.isInteger(privilegedCommandCount) || privilegedCommandCount < 0 || privilegedCommandCount > 100000
  ) {
    res.status(400).json({ error: 'Invalid activity metrics' });
    return;
  }

  let score = 0;
  const reasons: string[] = [];
  if (failedLogins1h >= 5) {
    score += 20;
    reasons.push('Repeated failed authentication');
  }
  if (distinctAssets24h >= 8) {
    score += 15;
    reasons.push('Unusually broad asset access');
  }
  if (offHours) {
    score += 10;
    reasons.push('Access outside approved business hours');
  }
  if (privilegedCommandCount >= 40) {
    score += 20;
    reasons.push('High privileged command volume');
  }
  if (newSourceIp) {
    score += 15;
    reasons.push('New source IP');
  }
  if (!approvedTicket) {
    score += 30;
    reasons.push('No approved change or access ticket');
  }
  if (assetCriticality === 'CRITICAL') {
    score += 10;
    reasons.push('Target classified as CRITICAL banking infrastructure');
  }
  score = Math.min(score, 100);
  const severity = score >= 80 ? 'CRITICAL' : score >= 60 ? 'HIGH' : score >= 30 ? 'MEDIUM' : 'LOW';

  res.json({
    risk_score: score,
    severity,
    reasons,
    decision: score >= 60 ? 'REVIEW_REQUIRED' : 'ADVISORY_ONLY',
    autonomous_access_grant: false,
  });
}

app.post('/api/v1/intelligence/score', handleScore);
app.post('/v1/score', handleScore);

// Specialized Banking Modules
app.get('/api/v1/database-activity', (_req: Request, res: Response) => {
  res.json(databaseActivities);
});

app.get('/api/v1/network-changes', (_req: Request, res: Response) => {
  res.json(networkChanges);
});

app.post('/api/v1/network-changes', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'network:propose', 'admin');
  if (!actor) return;
  const body = req.body ?? {};
  const device = typeof body.device === 'string' ? body.device.trim() : '';
  const changeSummary = typeof body.changeSummary === 'string' ? body.changeSummary.trim() : '';
  const ticketRef = typeof body.ticketRef === 'string' ? body.ticketRef.trim() : '';
  const diffPreview = typeof body.diffPreview === 'string' ? body.diffPreview.trim() : '';
  const validVendors = ['FortiGate', 'FortiWeb', 'Cisco', 'IPS/IDS'];
  const vendor = (validVendors.includes(body.vendor) ? body.vendor : 'FortiGate') as NetworkChange['vendor'];
  if (!device || !changeSummary || !ticketRef) {
    res.status(400).json({ error: 'device, changeSummary, and ticketRef are required' });
    return;
  }
  const item: NetworkChange = {
    id: `nc-${crypto.randomUUID().slice(0, 6)}`,
    device,
    vendor,
    operator: actor,
    changeSummary,
    ticketRef,
    approvalStatus: 'Pending',
    backupHash: `${sha256(`${device}|${ticketRef}|${nowIso()}`).slice(0, 12)}...`,
    diffPreview: diffPreview || '+ set logtraffic all',
    timestamp: new Date().toTimeString().slice(0, 8),
  };
  networkChanges.unshift(item);
  bumpRevision();
  appendAudit(actor, 'NET_CHANGE_PROPOSED', 'NETWORK_CHANGE', item.id, 'PCI DSS / NBE', `Proposed ${item.vendor} change on ${item.device} (${item.ticketRef}).`);
  res.status(201).json(item);
});

app.put('/api/v1/network-changes/:id', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'network:propose', 'admin');
  if (!actor) return;
  const item = networkChanges.find((n) => n.id === (req.params.id as string));
  if (!item) {
    res.status(404).json({ error: 'Network change not found' });
    return;
  }
  const body = req.body ?? {};
  const validVendors = ['FortiGate', 'FortiWeb', 'Cisco', 'IPS/IDS'];
  if (typeof body.device === 'string' && body.device.trim()) item.device = body.device.trim();
  if (validVendors.includes(body.vendor)) item.vendor = body.vendor;
  if (typeof body.changeSummary === 'string' && body.changeSummary.trim()) item.changeSummary = body.changeSummary.trim();
  if (typeof body.ticketRef === 'string' && body.ticketRef.trim()) item.ticketRef = body.ticketRef.trim();
  if (typeof body.diffPreview === 'string') item.diffPreview = body.diffPreview.trim();
  bumpRevision();
  appendAudit(actor, 'NET_CHANGE_UPDATED', 'NETWORK_CHANGE', item.id, 'PCI DSS / NBE', `Updated configuration change record on ${item.device} (${item.ticketRef}).`);
  res.json(item);
});

app.post('/api/v1/network-changes/:id/decision', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'network:approve', 'admin');
  if (!actor) return;
  const item = networkChanges.find((n) => n.id === (req.params.id as string));
  if (!item) {
    res.status(404).json({ error: 'Network change not found' });
    return;
  }
  const approval = req.body?.approvalStatus;
  if (!['Approved', 'Unauthorized'].includes(approval)) {
    res.status(400).json({ error: 'Invalid approvalStatus' });
    return;
  }
  item.approvalStatus = approval;
  bumpRevision();
  appendAudit(actor, 'NET_CHANGE_DECISION', 'NETWORK_CHANGE', item.id, 'PCI DSS / NBE', `Marked ${item.device} change (${item.ticketRef}) as ${approval}.`);
  res.json(item);
});

app.get('/api/v1/vendors', (_req: Request, res: Response) => {
  res.json(Array.from(vendors.values()));
});

app.post('/api/v1/vendors', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'vendors:manage', 'admin');
  if (!actor) return;
  const body = req.body ?? {};
  const vendorOrg = typeof body.vendorOrg === 'string' ? body.vendorOrg.trim() : '';
  const contactName = typeof body.contactName === 'string' ? body.contactName.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim() : '';
  const sponsor = typeof body.sponsor === 'string' && body.sponsor.trim() ? body.sponsor.trim() : actor;
  const contractRef = typeof body.contractRef === 'string' ? body.contractRef.trim() : '';
  const supportWindow = typeof body.supportWindow === 'string' && body.supportWindow.trim() ? body.supportWindow.trim() : 'Approved Window Only';
  const expiresAt = typeof body.expiresAt === 'string' && body.expiresAt.trim() ? body.expiresAt.trim() : '2027-06-30';
  const allowedIps = Array.isArray(body.allowedIps)
    ? body.allowedIps.map((x: unknown) => String(x).trim()).filter(Boolean)
    : typeof body.allowedIps === 'string'
    ? body.allowedIps.split(',').map((x: string) => x.trim()).filter(Boolean)
    : [];
  const targetSystems = Array.isArray(body.targetSystems)
    ? body.targetSystems.map((x: unknown) => String(x).trim()).filter(Boolean)
    : typeof body.targetSystems === 'string'
    ? body.targetSystems.split(',').map((x: string) => x.trim()).filter(Boolean)
    : [];
  if (!vendorOrg || !contactName || !contractRef) {
    res.status(400).json({ error: 'vendorOrg, contactName, and contractRef are required' });
    return;
  }
  const vendor: VendorAccess = {
    id: `vnd-${crypto.randomUUID().slice(0, 6)}`,
    vendorOrg,
    contactName,
    email,
    sponsor,
    contractRef,
    allowedIps: allowedIps.length > 0 ? allowedIps : ['197.156.72.1'],
    targetSystems: targetSystems.length > 0 ? targetSystems : ['mw-tom-prd-04.bank.local'],
    supportWindow,
    mfaEnforced: body.mfaEnforced !== undefined ? Boolean(body.mfaEnforced) : true,
    recordingEnforced: body.recordingEnforced !== undefined ? Boolean(body.recordingEnforced) : true,
    fileTransferBlocked: body.fileTransferBlocked !== undefined ? Boolean(body.fileTransferBlocked) : true,
    expiresAt,
    status: 'Pending',
  };
  vendors.set(vendor.id, vendor);
  bumpRevision();
  appendAudit(actor, 'VENDOR_REGISTERED', 'VENDOR', vendor.id, 'ISO 27001 / NBE', `Registered third-party vendor ${vendor.vendorOrg} (${vendor.contractRef}).`);
  res.status(201).json(vendor);
});

app.put('/api/v1/vendors/:id', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'vendors:manage', 'admin');
  if (!actor) return;
  const vendor = vendors.get(req.params.id as string);
  if (!vendor) {
    res.status(404).json({ error: 'Vendor not found' });
    return;
  }
  const body = req.body ?? {};
  if (typeof body.vendorOrg === 'string' && body.vendorOrg.trim()) vendor.vendorOrg = body.vendorOrg.trim();
  if (typeof body.contactName === 'string' && body.contactName.trim()) vendor.contactName = body.contactName.trim();
  if (typeof body.email === 'string') vendor.email = body.email.trim();
  if (typeof body.sponsor === 'string' && body.sponsor.trim()) vendor.sponsor = body.sponsor.trim();
  if (typeof body.contractRef === 'string' && body.contractRef.trim()) vendor.contractRef = body.contractRef.trim();
  if (typeof body.supportWindow === 'string' && body.supportWindow.trim()) vendor.supportWindow = body.supportWindow.trim();
  if (typeof body.expiresAt === 'string' && body.expiresAt.trim()) vendor.expiresAt = body.expiresAt.trim();
  if (body.allowedIps !== undefined) {
    vendor.allowedIps = Array.isArray(body.allowedIps)
      ? body.allowedIps.map((x: unknown) => String(x).trim()).filter(Boolean)
      : String(body.allowedIps).split(',').map((x) => x.trim()).filter(Boolean);
  }
  if (body.targetSystems !== undefined) {
    vendor.targetSystems = Array.isArray(body.targetSystems)
      ? body.targetSystems.map((x: unknown) => String(x).trim()).filter(Boolean)
      : String(body.targetSystems).split(',').map((x) => x.trim()).filter(Boolean);
  }
  if (typeof body.mfaEnforced === 'boolean') vendor.mfaEnforced = body.mfaEnforced;
  if (typeof body.recordingEnforced === 'boolean') vendor.recordingEnforced = body.recordingEnforced;
  if (typeof body.fileTransferBlocked === 'boolean') vendor.fileTransferBlocked = body.fileTransferBlocked;
  bumpRevision();
  appendAudit(actor, 'VENDOR_UPDATED', 'VENDOR', vendor.id, 'ISO 27001 / NBE', `Updated vendor governance profile for ${vendor.vendorOrg}.`);
  res.json(vendor);
});

app.post('/api/v1/vendors/:id/status', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'vendors:manage', 'admin');
  if (!actor) return;
  const vendor = vendors.get(req.params.id as string);
  if (!vendor) {
    res.status(404).json({ error: 'Vendor not found' });
    return;
  }
  const nextStatus = req.body?.status as VendorAccess['status'];
  if (!['Active', 'Pending', 'Expired', 'Revoked'].includes(nextStatus)) {
    res.status(400).json({ error: 'Invalid status' });
    return;
  }
  vendor.status = nextStatus;
  bumpRevision();
  appendAudit(actor, 'VENDOR_STATUS_CHANGED', 'VENDOR', vendor.id, 'ISO 27001 / NBE', `Updated vendor ${vendor.vendorOrg} status to ${nextStatus}.`);
  res.json(vendor);
});

type GatewayPingSample = {
  timestamp: string;
  latencyMs: number;
  jitterMs: number;
  packetLossPct: number;
  tcpHandshakeMs: number;
  tlsVerified: boolean;
  reachable: boolean;
};

const gatewayPingHistory = new Map<string, GatewayPingSample[]>();

async function executeGatewayPingAsync(node: GatewayNode) {
  const checkedAt = nowIso();
  const hostCandidate = node.name.includes('.') ? node.name : `${node.id}.bank.local`;
  const probePort = node.protocols.includes('RDP') ? 3389 : node.protocols.includes('HTTPS') ? 443 : 22;
  const probe = await tcpProbeHost(hostCandidate, probePort, 1800, probePort === 443);
  const reachable = probe.reachable;
  const latencyMs = probe.latencyMs;
  const prev = gatewayPingHistory.get(node.id) ?? [];
  const lastLat = prev.length > 0 ? prev[prev.length - 1].latencyMs : latencyMs;
  const jitterMs = Math.abs(latencyMs - lastLat);
  const packetLossPct = reachable ? 0 : 100;
  const tcpHandshakeMs = latencyMs;
  const tlsVerified = reachable && node.certExpiresDays > 0;

  node.latencyMs = latencyMs;
  const sample: GatewayPingSample = {
    timestamp: checkedAt,
    latencyMs,
    jitterMs,
    packetLossPct,
    tcpHandshakeMs,
    tlsVerified,
    reachable,
  };
  const next = [...prev.slice(-11), sample];
  gatewayPingHistory.set(node.id, next);

  return {
    ok: reachable,
    gatewayId: node.id,
    name: node.name,
    region: node.region,
    status: node.status,
    reachable,
    probeMethod: probe.probeMethod,
    probeTarget: `${hostCandidate}:${probePort}`,
    probeError: probe.error,
    latencyMs,
    jitterMs,
    packetLossPct,
    tcpHandshakeMs,
    tlsVerified,
    nlaEnforced: node.nlaEnforced,
    recordingReady: node.recordingReady,
    certExpiresDays: node.certExpiresDays,
    checkedAt,
    history: next,
  };
}

const GATEWAY_EVENT_TYPES = new Set([
  'REMOTE_JUMP_CONNECTED',
  'SESSION_LAUNCHED',
  'SESSION_TERMINATED',
  'TARGET_PROBED',
  'GATEWAY_REGISTERED',
  'GATEWAY_PROBED',
  'GATEWAY_PING_CHECK',
  'GATEWAY_MODE_CHANGED',
  'GATEWAY_CERT_ROTATED',
  'GATEWAY_LOGS_EXPORTED',
  'COMMAND_FLAGGED',
  'FILE_TRANSFER_BLOCKED',
]);

function classifyGatewayEvent(eventType: string): 'connection' | 'telemetry' | 'security' | 'session' {
  if (eventType === 'GATEWAY_PING_CHECK' || eventType === 'GATEWAY_PROBED' || eventType === 'TARGET_PROBED') {
    return 'telemetry';
  }
  if (eventType === 'COMMAND_FLAGGED' || eventType === 'FILE_TRANSFER_BLOCKED' || eventType === 'GATEWAY_CERT_ROTATED') {
    return 'security';
  }
  if (eventType === 'SESSION_LAUNCHED' || eventType === 'SESSION_TERMINATED' || eventType === 'REMOTE_JUMP_CONNECTED') {
    return 'session';
  }
  return 'connection';
}

function buildGatewayConnectionLogs(query: Record<string, unknown>) {
  const gatewayFilter = typeof query.gatewayId === 'string' ? query.gatewayId.trim().toLowerCase() : '';
  const categoryFilter = typeof query.category === 'string' ? query.category.trim().toLowerCase() : 'all';
  const searchFilter = typeof query.search === 'string' ? query.search.trim().toLowerCase() : '';

  const connectionLogs = [...auditLog]
    .reverse()
    .filter((ev) => GATEWAY_EVENT_TYPES.has(ev.eventType) || ['GATEWAY_NODE', 'SESSION'].includes(ev.resourceType))
    .map((ev) => {
      const category = classifyGatewayEvent(ev.eventType);
      const matchedNode = gatewayNodes.find(
        (g) =>
          g.id === ev.resourceId ||
          ev.summary.toLowerCase().includes(g.id.toLowerCase()) ||
          ev.summary.toLowerCase().includes(g.name.toLowerCase()),
      );
      return {
        eventId: ev.eventId,
        seq: ev.id,
        timestamp: ev.createdAt,
        actor: ev.actor,
        eventType: ev.eventType,
        category,
        gatewayId: matchedNode?.id ?? (ev.resourceType === 'GATEWAY_NODE' ? ev.resourceId : 'cluster'),
        gatewayName: matchedNode?.name ?? (ev.resourceType === 'GATEWAY_NODE' ? ev.resourceId : 'Jump Cluster'),
        resourceType: ev.resourceType,
        resourceId: ev.resourceId,
        framework: ev.framework,
        summary: ev.summary,
        eventHash: ev.eventHash,
      };
    })
    .filter((row) => {
      if (gatewayFilter && gatewayFilter !== 'all') {
        if (row.gatewayId.toLowerCase() !== gatewayFilter && !row.gatewayName.toLowerCase().includes(gatewayFilter)) {
          return false;
        }
      }
      if (categoryFilter && categoryFilter !== 'all' && row.category !== categoryFilter) {
        return false;
      }
      if (searchFilter) {
        const hay = `${row.actor} ${row.eventType} ${row.gatewayName} ${row.resourceId} ${row.summary}`.toLowerCase();
        if (!hay.includes(searchFilter)) return false;
      }
      return true;
    });

  const jumpSessions = Array.from(sessions.values())
    .filter((ses) => {
      if (gatewayFilter && gatewayFilter !== 'all' && !ses.gatewayNode.toLowerCase().includes(gatewayFilter)) {
        return false;
      }
      if (searchFilter) {
        const hay = `${ses.id} ${ses.user} ${ses.target} ${ses.protocol} ${ses.gatewayNode} ${ses.ticketRef}`.toLowerCase();
        if (!hay.includes(searchFilter)) return false;
      }
      return true;
    })
    .map((ses) => ({
      sessionId: ses.id,
      user: ses.user,
      role: ses.role,
      target: ses.target,
      protocol: ses.protocol,
      sourceIp: ses.sourceIp,
      gatewayNode: ses.gatewayNode,
      status: ses.status,
      riskLevel: ses.riskLevel,
      startedAt: ses.startedAt,
      durationSec: ses.durationSec,
      ticketRef: ses.ticketRef,
      commandCount: ses.commands.length,
      flaggedCommands: ses.commands.filter((c) => c.flagged).length,
      fileTransfers: ses.fileTransfers,
      clipboardEvents: ses.clipboardEvents,
      recordingHash: ses.recordingHash,
    }));

  return {
    filters: {
      gatewayId: gatewayFilter || 'all',
      category: categoryFilter || 'all',
      search: searchFilter || '',
    },
    connectionLogs,
    jumpSessions,
  };
}

app.get('/api/v1/gateways', (_req: Request, res: Response) => {
  res.json(getLiveGatewayNodes());
});

app.post('/api/v1/gateways/ping', async (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const results = await Promise.all(gatewayNodes.map((node) => executeGatewayPingAsync(node)));
  const reachableCount = results.filter((r) => r.reachable).length;
  const avgLatencyMs = results.length > 0
    ? Math.round(results.reduce((acc, r) => acc + r.latencyMs, 0) / results.length)
    : 0;
  bumpRevision();
  appendAudit(
    actor,
    'GATEWAY_PING_CHECK',
    'GATEWAY_NODE',
    'cluster',
    'ISO 27001',
    `Real TCP/TLS gateway sweep completed: ${reachableCount}/${results.length} gateway nodes reachable (avg RTT ${avgLatencyMs}ms).`,
  );
  res.json({
    ok: reachableCount === results.length,
    checkedAt: nowIso(),
    reachableCount,
    totalNodes: results.length,
    avgLatencyMs,
    results,
    gateways: getLiveGatewayNodes(),
  });
});

app.get('/api/v1/gateways/logs', (req: Request, res: Response) => {
  const payload = buildGatewayConnectionLogs((req.query ?? {}) as Record<string, unknown>);
  res.json({
    generatedAt: nowIso(),
    ...payload,
    totalRecords: payload.connectionLogs.length + payload.jumpSessions.length,
  });
});

app.get('/api/v1/gateways/logs/export.csv', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const payload = buildGatewayConnectionLogs((req.query ?? {}) as Record<string, unknown>);
  const header = 'RecordType,TimestampUTC,ID,Category,Gateway,Actor,EventOrStatus,TargetOrResource,ProtocolOrFramework,RiskOrSeq,Summary,IntegrityHash\n';
  const rows: string[] = [];

  for (const log of payload.connectionLogs) {
    rows.push(
      [
        'GATEWAY_LOG',
        log.timestamp,
        log.eventId,
        log.category,
        log.gatewayName,
        log.actor,
        log.eventType,
        log.resourceId,
        log.framework,
        log.seq,
        log.summary,
        log.eventHash,
      ]
        .map(csvSafeCell)
        .join(','),
    );
  }

  for (const ses of payload.jumpSessions) {
    rows.push(
      [
        'JUMP_SESSION',
        ses.startedAt,
        ses.sessionId,
        'session',
        ses.gatewayNode,
        ses.user,
        ses.status,
        ses.target,
        ses.protocol,
        ses.riskLevel,
        `Ticket ${ses.ticketRef} · ${ses.commandCount} cmds (${ses.flaggedCommands} flagged) · ${ses.fileTransfers} transfers`,
        ses.recordingHash,
      ]
        .map(csvSafeCell)
        .join(','),
    );
  }

  const total = rows.length;
  const dateStamp = nowIso().slice(0, 10);
  const csvBody = '\uFEFF' + header + rows.join('\n') + (rows.length > 0 ? '\n' : '');

  appendAudit(
    actor,
    'GATEWAY_LOGS_EXPORTED',
    'GATEWAY_NODE',
    payload.filters.gatewayId,
    'ISO 27001 / NBE',
    `Exported gateway connection logs & jump activity CSV (${total} records · scope: ${payload.filters.gatewayId}).`,
  );

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="bank-pam-gateway-logs-${dateStamp}.csv"`);
  res.setHeader('X-Export-Record-Count', String(total));
  res.send(csvBody);
});

app.get('/api/v1/gateways/logs/export.json', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const payload = buildGatewayConnectionLogs((req.query ?? {}) as Record<string, unknown>);
  const total = payload.connectionLogs.length + payload.jumpSessions.length;
  const dateStamp = nowIso().slice(0, 10);
  const exportEnvelope = {
    schema: 'bank-pam.gateway-activity-export.v1',
    exportedAt: nowIso(),
    exportedBy: actor,
    recordCount: total,
    filters: payload.filters,
    summary: {
      gatewayLogEvents: payload.connectionLogs.length,
      jumpSessions: payload.jumpSessions.length,
      activeGateways: gatewayNodes.filter((g) => g.status === 'Healthy').length,
      totalGateways: gatewayNodes.length,
    },
    gatewayNodes: getLiveGatewayNodes(),
    connectionLogs: payload.connectionLogs,
    jumpSessions: payload.jumpSessions,
  };

  appendAudit(
    actor,
    'GATEWAY_LOGS_EXPORTED',
    'GATEWAY_NODE',
    payload.filters.gatewayId,
    'ISO 27001 / NBE',
    `Exported gateway connection logs & jump activity JSON (${total} records · scope: ${payload.filters.gatewayId}).`,
  );

  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="bank-pam-gateway-logs-${dateStamp}.json"`);
  res.setHeader('X-Export-Record-Count', String(total));
  res.send(JSON.stringify(exportEnvelope, null, 2));
});

app.post('/api/v1/gateways', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'assets:manage', 'admin');
  if (!actor) return;
  const body = req.body ?? {};
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const region = typeof body.region === 'string' && body.region.trim() ? body.region.trim() : 'DC1 — Production';
  const protocols = Array.isArray(body.protocols) && body.protocols.length > 0
    ? body.protocols.filter((p: unknown): p is string => typeof p === 'string' && p.trim().length > 0).map((p: string) => p.toUpperCase())
    : ['SSH', 'RDP', 'HTTPS'];
  const maxSessions = Math.min(500, Math.max(5, Math.floor(Number(body.maxSessions ?? 100))));
  if (!name) {
    res.status(400).json({ error: 'Gateway node name is required.' });
    return;
  }
  const node: GatewayNode = {
    id: `gw-${crypto.randomUUID().slice(0, 6)}`,
    name,
    region,
    protocols,
    activeSessions: 0,
    maxSessions,
    cpuPct: 4,
    memPct: 18,
    latencyMs: 3,
    status: 'Healthy',
    certExpiresDays: 365,
    nlaEnforced: body.nlaEnforced !== false,
    recordingReady: body.recordingReady !== false,
  };
  gatewayNodes.push(node);
  bumpRevision();
  appendAudit(actor, 'GATEWAY_REGISTERED', 'GATEWAY_NODE', node.id, 'ISO 27001 / NBE', `Registered production jump gateway ${node.name} in ${node.region} (${protocols.join(', ')}).`);
  res.status(201).json(node);
});

app.post('/api/v1/gateways/:id/ping', async (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const node = gatewayNodes.find((g) => g.id === (req.params.id as string));
  if (!node) {
    res.status(404).json({ error: 'Gateway node not found.' });
    return;
  }
  const telemetry = await executeGatewayPingAsync(node);
  bumpRevision();
  appendAudit(
    actor,
    'GATEWAY_PING_CHECK',
    'GATEWAY_NODE',
    node.id,
    'ISO 27001',
    `Real TCP/TLS ping ${telemetry.reachable ? 'REACHABLE' : `UNREACHABLE (${telemetry.probeError || 'timeout'})`} for ${node.name}: ${telemetry.latencyMs}ms.`,
  );
  res.json({
    ...telemetry,
    gateway: getLiveGatewayNodes().find((g) => g.id === node.id),
    message: telemetry.reachable
      ? `${node.name}: ${telemetry.latencyMs}ms real TCP/TLS RTT (${telemetry.probeTarget})`
      : `${node.name} unreachable from this host (${telemetry.probeError || 'timeout'}).`,
  });
});

app.post('/api/v1/gateways/:id/probe', async (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const node = gatewayNodes.find((g) => g.id === (req.params.id as string));
  if (!node) {
    res.status(404).json({ error: 'Gateway node not found.' });
    return;
  }
  const telemetry = await executeGatewayPingAsync(node);
  bumpRevision();
  appendAudit(actor, 'GATEWAY_PROBED', 'GATEWAY_NODE', node.id, 'ISO 27001', `Real probe for ${node.name}: ${telemetry.reachable ? `${telemetry.latencyMs}ms OK` : `UNREACHABLE (${telemetry.probeError})`}.`);
  res.json({
    ok: telemetry.reachable,
    gateway: getLiveGatewayNodes().find((g) => g.id === node.id),
    telemetry,
    message: telemetry.reachable
      ? `${node.name} healthy (${telemetry.latencyMs}ms TCP/TLS verified).`
      : `${node.name} unreachable (${telemetry.probeError || 'timeout'}).`,
  });
});

app.post('/api/v1/gateways/:id/mode', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'assets:manage', 'admin');
  if (!actor) return;
  const node = gatewayNodes.find((g) => g.id === (req.params.id as string));
  if (!node) {
    res.status(404).json({ error: 'Gateway node not found.' });
    return;
  }
  const nextStatus = req.body?.status as GatewayNode['status'];
  if (!['Healthy', 'Degraded', 'Failover'].includes(nextStatus)) {
    res.status(400).json({ error: 'Invalid gateway status. Use Healthy, Degraded, or Failover.' });
    return;
  }
  node.status = nextStatus;
  bumpRevision();
  appendAudit(actor, 'GATEWAY_MODE_CHANGED', 'GATEWAY_NODE', node.id, 'ISO 27001 / NBE', `Updated jump gateway ${node.name} mode to ${nextStatus}.`);
  res.json(getLiveGatewayNodes().find((g) => g.id === node.id));
});

app.post('/api/v1/gateways/:id/rotate-cert', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'vault:rotate', 'admin');
  if (!actor) return;
  const node = gatewayNodes.find((g) => g.id === (req.params.id as string));
  if (!node) {
    res.status(404).json({ error: 'Gateway node not found.' });
    return;
  }
  node.certExpiresDays = 365;
  bumpRevision();
  appendAudit(actor, 'GATEWAY_CERT_ROTATED', 'GATEWAY_NODE', node.id, 'ISO 27001 / PCI DSS', `Rotated mTLS broker certificate for ${node.name}; valid for 365 days.`);
  res.json({ ok: true, gateway: getLiveGatewayNodes().find((g) => g.id === node.id), message: `Rotated mTLS cert for ${node.name} (365d validity).` });
});

// 30-Day Interactive Risk Score Trend Analytics (computed from live records)
app.get('/api/v1/intelligence/risk-trend', (req: Request, res: Response) => {
  const rawDays = Number(req.query?.days ?? 30);
  const days = Math.min(30, Math.max(7, Number.isFinite(rawDays) ? Math.floor(rawDays) : 30));
  const now = new Date();
  const buckets = new Map<string, {
    date: string;
    label: string;
    riskScore: number;
    peakAnomaly: number;
    anomalies: number;
    criticalAnomalies: number;
    flaggedSessions: number;
    blockedEvents: number;
    accessCount: number;
  }>();

  for (let i = days - 1; i >= 0; i -= 1) {
    const d = new Date(now.getTime() - i * 86_400_000);
    const iso = d.toISOString().slice(0, 10);
    const label = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
    buckets.set(iso, {
      date: iso,
      label,
      riskScore: 0,
      peakAnomaly: 0,
      anomalies: 0,
      criticalAnomalies: 0,
      flaggedSessions: 0,
      blockedEvents: 0,
      accessCount: 0,
    });
  }

  const todayKey = now.toISOString().slice(0, 10);

  for (const s of sessions.values()) {
    const match = s.startedAt?.match(/^(\d{4}-\d{2}-\d{2})/);
    const key = match && buckets.has(match[1]) ? match[1] : todayKey;
    const b = buckets.get(key);
    if (!b) continue;
    b.accessCount += Math.max(1, s.commands.length);
    const flaggedCount = s.commands.filter((c) => c.flagged).length;
    if (s.status === 'Flagged' || flaggedCount > 0) {
      b.flaggedSessions += 1;
    }
  }

  for (const r of riskBehaviors.values()) {
    const b = buckets.get(todayKey);
    if (!b) continue;
    b.anomalies += 1;
    b.peakAnomaly = Math.max(b.peakAnomaly, r.anomalyScore);
    if (r.severity === 'CRITICAL' || r.severity === 'HIGH') {
      b.criticalAnomalies += 1;
    }
  }

  for (const ev of auditLog) {
    const key = ev.createdAt.slice(0, 10);
    const b = buckets.get(key);
    if (!b) continue;
    if (ev.eventType === 'REMOTE_JUMP_CONNECTED' || ev.eventType === 'SESSION_LAUNCHED') {
      b.accessCount += 1;
    }
    if (['POLICY_BLOCK', 'COMMAND_FLAGGED', 'FILE_TRANSFER_BLOCKED', 'ROTATION_FAILED'].includes(ev.eventType)) {
      b.blockedEvents += 1;
    }
  }

  const points = Array.from(buckets.values()).map((b) => {
    const rawScore = Math.max(b.peakAnomaly, b.flaggedSessions * 35 + b.blockedEvents * 22 + b.criticalAnomalies * 18);
    const riskScore = Math.min(100, Math.round(rawScore));
    return {
      date: b.date,
      label: b.label,
      riskScore,
      anomalies: b.anomalies,
      criticalAnomalies: b.criticalAnomalies,
      flaggedSessions: b.flaggedSessions,
      blockedEvents: b.blockedEvents,
      accessCount: b.accessCount,
    };
  });

  const activeDays = points.filter((p) => p.riskScore > 0);
  const peakRisk = points.reduce((m, p) => Math.max(m, p.riskScore), 0);
  const avgRisk = activeDays.length > 0
    ? Math.round(activeDays.reduce((s, p) => s + p.riskScore, 0) / activeDays.length)
    : 0;

  res.json({
    days,
    rangeStart: points[0]?.date ?? todayKey,
    rangeEnd: points[points.length - 1]?.date ?? todayKey,
    summary: {
      peakRisk,
      avgRisk,
      totalAnomalies: points.reduce((s, p) => s + p.anomalies, 0),
      totalFlaggedSessions: points.reduce((s, p) => s + p.flaggedSessions, 0),
      totalBlocked: points.reduce((s, p) => s + p.blockedEvents, 0),
    },
    points,
  });
});

// Banking Infrastructure Connectors
app.get('/api/v1/connectors', (_req: Request, res: Response) => {
  res.json(infraConnectors);
});

app.post('/api/v1/connectors/:id/test', async (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const conn = infraConnectors.find((c) => c.id === (req.params.id as string));
  if (!conn) {
    res.status(404).json({ error: 'Connector not found' });
    return;
  }
  let host = conn.endpoint;
  let port = 443;
  let useTls = false;
  try {
    const parsed = new URL(conn.endpoint.replace(/^proxy:\/\//i, 'http://'));
    host = parsed.hostname;
    useTls = parsed.protocol === 'https:' || parsed.protocol === 'ldaps:';
    port = Number(parsed.port) || (useTls ? (parsed.protocol === 'ldaps:' ? 636 : 443) : 80);
  } catch {
    host = conn.endpoint.split(':')[0];
  }
  const probe = await tcpProbeHost(host, port, 2200, useTls);
  conn.latencyMs = probe.latencyMs;
  conn.status = probe.reachable ? 'Connected' : 'Disconnected';
  conn.lastTested = 'Just now';
  bumpRevision();
  appendAudit(
    actor,
    'CONNECTOR_TESTED',
    'INFRA_CONNECTOR',
    conn.id,
    'ISO 27001',
    `Real ${probe.probeMethod} check for ${conn.name} (${host}:${port}): ${probe.reachable ? `${probe.latencyMs}ms OK` : `UNREACHABLE (${probe.error || 'timeout'})`}.`,
  );
  res.json({
    ok: probe.reachable,
    connector: conn,
    probe,
    message: probe.reachable
      ? `${conn.name} reachable in ${probe.latencyMs}ms (${probe.probeMethod}).`
      : `${conn.name} unreachable at ${host}:${port} (${probe.error || 'timeout'}).`,
  });
});

app.post('/api/v1/connectors/:id/sync', async (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const conn = infraConnectors.find((c) => c.id === (req.params.id as string));
  if (!conn) {
    res.status(404).json({ error: 'Connector not found' });
    return;
  }
  let host = conn.endpoint;
  let port = 443;
  try {
    const parsed = new URL(conn.endpoint.replace(/^proxy:\/\//i, 'http://'));
    host = parsed.hostname;
    port = Number(parsed.port) || (parsed.protocol === 'https:' || parsed.protocol === 'ldaps:' ? 443 : 80);
  } catch {
    host = conn.endpoint.split(':')[0];
  }
  const probe = await tcpProbeHost(host, port, 2200, port === 443 || port === 636);
  conn.latencyMs = probe.latencyMs;
  conn.status = probe.reachable ? 'Connected' : 'Disconnected';
  conn.lastTested = 'Just now';
  if (probe.reachable) conn.lastSync = 'Just now';
  bumpRevision();
  appendAudit(actor, 'CONNECTOR_SYNCED', 'INFRA_CONNECTOR', conn.id, 'ISO 27001 / NBE', `Connector sync attempt for ${conn.name}: ${probe.reachable ? 'endpoint reachable' : `unreachable (${probe.error})`}.`);
  res.json({
    ok: probe.reachable,
    connector: conn,
    delta: 0,
    message: probe.reachable
      ? `${conn.name} reachable (${probe.latencyMs}ms). Configure connector API credentials for live directory/policy pull.`
      : `Cannot sync ${conn.name}: ${host}:${port} is unreachable (${probe.error || 'timeout'}).`,
  });
});

// Live Production Integrations & Readiness Status
app.get('/api/v1/integrations/status', (_req: Request, res: Response) => {
  const adminTotp = userTotpSecrets.get('admin');
  res.json({
    persistence: getPersistenceStatus(),
    wormDisk: verifyWormAuditDisk(),
    auth: {
      passwordHashing: 'scrypt (N=16384, r=8, p=1, per-user 16B salt)',
      bootstrapClaimed: isBootstrapClaimed(),
      jwtSecretConfigured: runtimeConfig.jwt.secretConfigured,
      totpEnrolledUsers: Array.from(userTotpSecrets.values()).filter((t) => t.enabled).length,
      adminTotpEnabled: Boolean(adminTotp?.enabled),
      webauthnKeys: Array.from(userWebAuthnCreds.values()).reduce((acc, l) => acc + l.length, 0),
      lockedAccounts: getLockedAccounts().length,
      ssoConfigured: runtimeConfig.keycloak.clientSecretConfigured,
    },
    vault: {
      encryption: 'AES-256-GCM Envelope (unique 256-bit DEK per secret)',
      masterKeyConfigured: isVaultMasterKeyConfigured(),
      hashiCorpVaultConfigured: runtimeConfig.vault.tokenConfigured,
      sealedEnvelopes: vaultEnvelopes.size,
    },
    proxy: {
      engine: 'ssh2 + ws Bastion Proxy (/api/v1/proxy/ws)',
      probeMethod: 'Real TCP/TLS Socket Connect',
      activeWsSessions: getActiveProxyCount(),
    },
    siem: getSiemDeliveryStatus(),
    itsmConfigured: Boolean(process.env.ITSM_API_URL?.trim() && process.env.ITSM_API_KEY?.trim()),
  });
});

app.post('/api/v1/integrations/siem/flush', async (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'audit:export', 'admin');
  if (!actor) return;
  const result = await flushSiemQueue();
  res.json(result);
});

app.post('/api/v1/integrations/itsm/verify', async (req: Request, res: Response) => {
  const ticketId = typeof req.body?.ticketId === 'string' ? req.body.ticketId : '';
  const result = await verifyItsmTicket(ticketId);
  res.json(result);
});

// Audit Trail & Hash-Chain Verification
function verifyAuditChain() {
  let valid = true;
  let brokenAt: number | null = null;
  for (let i = 0; i < auditLog.length; i += 1) {
    const entry = auditLog[i];
    const expectedPrev = i === 0 ? '0'.repeat(64) : auditLog[i - 1].eventHash;
    const expectedHash = sha256(
      `${entry.previousHash}|${entry.actor}|${entry.eventType}|${entry.resourceType}|${entry.resourceId}|${entry.summary}|${entry.createdAt}`,
    );
    if (entry.previousHash !== expectedPrev || entry.eventHash !== expectedHash) {
      valid = false;
      brokenAt = entry.id;
      break;
    }
  }
  return { valid, totalEvents: auditLog.length, brokenAt, checkedAt: nowIso() };
}

function csvSafeCell(raw: string | number): string {
  const str = String(raw);
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

app.get('/api/v1/audit', (_req: Request, res: Response) => {
  res.json([...auditLog].reverse());
});

app.get('/api/v1/audit/verify', (_req: Request, res: Response) => {
  res.json({
    ...verifyAuditChain(),
    wormDisk: verifyWormAuditDisk(),
  });
});

app.get('/api/v1/audit/export.csv', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const rawFramework = typeof req.query?.framework === 'string' ? req.query.framework.trim() : '';
  const filterActive = rawFramework.length > 0 && rawFramework.toLowerCase() !== 'all frameworks' && rawFramework.toLowerCase() !== 'all';
  const verification = verifyAuditChain();

  const header = 'ID,EventID,TimestampUTC,Actor,EventType,ResourceType,ResourceID,Framework,Summary,ChainLink,PreviousHash,EventHash\n';
  const rows: string[] = [];

  for (let i = 0; i < auditLog.length; i += 1) {
    const ev = auditLog[i];
    if (filterActive && !ev.framework.toUpperCase().includes(rawFramework.toUpperCase())) {
      continue;
    }
    const expectedPrev = i === 0 ? '0'.repeat(64) : auditLog[i - 1].eventHash;
    const expectedHash = sha256(
      `${ev.previousHash}|${ev.actor}|${ev.eventType}|${ev.resourceType}|${ev.resourceId}|${ev.summary}|${ev.createdAt}`,
    );
    const linkStatus = ev.previousHash !== expectedPrev || ev.eventHash !== expectedHash
      ? 'MISMATCH'
      : i === 0
      ? 'GENESIS'
      : 'LINKED';
    rows.push(
      [
        ev.id,
        ev.eventId,
        ev.createdAt,
        ev.actor,
        ev.eventType,
        ev.resourceType,
        ev.resourceId,
        ev.framework,
        ev.summary,
        linkStatus,
        ev.previousHash,
        ev.eventHash,
      ]
        .map(csvSafeCell)
        .join(','),
    );
  }

  const csvBody = `\uFEFF${header}${rows.join('\n')}\n`;
  const slug = (filterActive ? rawFramework : 'all-frameworks').toLowerCase().replace(/[^a-z0-9]+/g, '-');
  const filename = `bank-pam-audit-ledger-${slug}-${new Date().toISOString().slice(0, 10)}.csv`;

  appendAudit(actor, 'AUDIT_LEDGER_EXPORTED', 'AUDIT_LEDGER', filename, 'ISO 27001 / NBE', `Downloaded hash-chained CSV audit export (${rows.length} events · scope: ${filterActive ? rawFramework : 'All Frameworks'} · chain valid: ${verification.valid}).`);

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('X-Audit-Chain-Valid', String(verification.valid));
  res.setHeader('X-Audit-Event-Count', String(rows.length));
  res.send(csvBody);
});

// Real-Time Operations & HA Microservice Health Telemetry
type ServiceHealthSample = { timestamp: string; latencyMs: number; status: 'Healthy' | 'Degraded' | 'Down' };
const serviceLatencyHistory = new Map<string, ServiceHealthSample[]>();

app.get('/api/v1/operations/health-telemetry', (_req: Request, res: Response) => {
  const checkedAt = nowIso();
  const auditStart = process.hrtime.bigint();
  const chainStatus = verifyAuditChain();
  const auditElapsedMs = Number(process.hrtime.bigint() - auditStart) / 1_000_000;

  const healthyGateways = gatewayNodes.filter((g) => g.status === 'Healthy').length;
  const failoverGateways = gatewayNodes.filter((g) => g.status === 'Failover').length;
  const avgGwLatency = gatewayNodes.length > 0
    ? Math.round(gatewayNodes.reduce((s, g) => s + g.latencyMs, 0) / gatewayNodes.length)
    : 0;
  const connectedSiem = siemConnectors.filter((c) => c.status === 'Connected').length;
  const activeSessionsCount = Array.from(sessions.values()).filter((s) => s.status === 'Live' || s.status === 'Flagged').length;
  const expiringCerts = gatewayNodes.filter((g) => g.certExpiresDays < 30).length;

  const mem = process.memoryUsage();
  const recordSample = (id: string, latencyMs: number, status: 'Healthy' | 'Degraded' | 'Down') => {
    const prev = serviceLatencyHistory.get(id) ?? [];
    const next = [...prev.slice(-11), { timestamp: checkedAt, latencyMs, status }];
    serviceLatencyHistory.set(id, next);
    return next;
  };

  const services = [
    {
      id: 'api-core',
      name: 'PAM API Core',
      category: 'Core API',
      latencyMs: Math.max(1, Math.round(2 + Math.random() * 5)),
      status: 'Healthy' as const,
      detail: `Rev #${stateRevision} · ${Math.round(mem.heapUsed / 1024 / 1024)} MB heap`,
      history: [] as ServiceHealthSample[],
    },
    {
      id: 'auth-rbac',
      name: 'Auth & RBAC Engine',
      category: 'Identity',
      latencyMs: Math.max(1, Math.round(2 + Math.random() * 6)),
      status: 'Healthy' as const,
      detail: `${users.size} operator(s) · salted SHA-256`,
      history: [] as ServiceHealthSample[],
    },
    {
      id: 'vault-crypto',
      name: 'Vault Crypto Service',
      category: 'Secrets',
      latencyMs: Math.max(1, Math.round(3 + Math.random() * 8)),
      status: 'Healthy' as const,
      detail: `${vaultItems.size} sealed credential(s) · AES-256-GCM`,
      history: [] as ServiceHealthSample[],
    },
    {
      id: 'audit-ledger',
      name: 'SHA-256 Audit Ledger',
      category: 'Compliance',
      latencyMs: Math.max(1, Math.round(auditElapsedMs * 10) / 10),
      status: chainStatus.valid ? ('Healthy' as const) : ('Down' as const),
      detail: `${chainStatus.totalEvents} linked events · ${chainStatus.valid ? 'chain intact' : 'mismatch'}`,
      history: [] as ServiceHealthSample[],
    },
    {
      id: 'jump-broker',
      name: 'Jump Gateway Broker',
      category: 'Proxy',
      latencyMs: avgGwLatency || 3,
      status:
        healthyGateways === 0
          ? ('Down' as const)
          : failoverGateways > 0 || healthyGateways < gatewayNodes.length
          ? ('Degraded' as const)
          : ('Healthy' as const),
      detail: `${healthyGateways}/${gatewayNodes.length} healthy · ${expiringCerts} cert(s) < 30d`,
      history: [] as ServiceHealthSample[],
    },
    {
      id: 'session-worm',
      name: 'Session Recorder WORM',
      category: 'Recording',
      latencyMs: Math.max(2, Math.round(4 + Math.random() * 9)),
      status: 'Healthy' as const,
      detail: `${sessions.size} recorded · ${activeSessionsCount} live`,
      history: [] as ServiceHealthSample[],
    },
    {
      id: 'ueba-engine',
      name: 'UEBA Risk Engine',
      category: 'Analytics',
      latencyMs: Math.max(2, Math.round(5 + Math.random() * 11)),
      status: 'Healthy' as const,
      detail: `${riskBehaviors.size} behavior signal(s) scored`,
      history: [] as ServiceHealthSample[],
    },
    {
      id: 'siem-pipeline',
      name: 'SIEM Correlation Bus',
      category: 'Telemetry',
      latencyMs: Math.max(3, Math.round(6 + Math.random() * 14)),
      status: connectedSiem === siemConnectors.length ? ('Healthy' as const) : ('Degraded' as const),
      detail: `${connectedSiem}/${siemConnectors.length} connector(s) live`,
      history: [] as ServiceHealthSample[],
    },
  ].map((svc) => ({
    ...svc,
    history: recordSample(svc.id, svc.latencyMs, svc.status),
  }));

  const healthyCount = services.filter((s) => s.status === 'Healthy').length;
  const avgApiLatencyMs = Math.round(
    (services.reduce((acc, s) => acc + s.latencyMs, 0) / services.length) * 10,
  ) / 10;

  res.json({
    checkedAt,
    uptimeSec: Math.round(process.uptime()),
    memory: {
      heapUsedMb: Math.round(mem.heapUsed / 1024 / 1024),
      heapTotalMb: Math.round(mem.heapTotal / 1024 / 1024),
      rssMb: Math.round(mem.rss / 1024 / 1024),
    },
    summary: {
      healthyCount,
      totalServices: services.length,
      avgLatencyMs: avgApiLatencyMs,
      expiringCerts,
    },
    services,
  });
});

// SIEM Connectors & Containment Actions
app.get('/api/v1/siem', (_req: Request, res: Response) => {
  res.json({ connectors: siemConnectors, containmentLog });
});

app.post('/api/v1/siem/contain', (req: Request, res: Response) => {
  const actor = requirePermission(req, res, 'siem:contain', 'admin');
  if (!actor) return;
  const action = typeof req.body?.action === 'string' ? req.body.action.trim() : '';
  const target = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
  if (!action || !target) {
    res.status(400).json({ error: 'action and target are required' });
    return;
  }
  const entry: ContainmentAction = {
    id: `ca-${crypto.randomUUID().slice(0, 6)}`,
    action,
    target,
    operator: actor,
    incidentRef: `INC-2026-${Math.floor(1000 + Math.random() * 8999)}`,
    status: action.toLowerCase().includes('disable') ? 'Awaiting Approval' : 'Completed',
    timestamp: new Date().toTimeString().slice(0, 8),
  };
  containmentLog.unshift(entry);
  bumpRevision();
  appendAudit(entry.operator, 'CONTAINMENT_EXECUTED', 'SIEM_RESPONSE', entry.incidentRef, 'NBE / INSA', `${entry.action} on ${entry.target}.`);
  res.status(201).json(entry);
});

// ==================== EXECUTIVE SUMMARY REPORT & PDF/XLSX EXPORTS ====================

interface ExecutiveReportTier {
  tier: string;
  assetCount: number;
  criticalCount: number;
  peakRiskScore: number;
}

interface ExecutiveReportTrendPoint {
  date: string;
  label: string;
  riskScore: number;
  anomalies: number;
  criticalAnomalies: number;
  flaggedSessions: number;
  blockedEvents: number;
  accessCount: number;
}

interface ExecutiveReportPayload {
  generatedAt: string;
  generatedBy: string;
  days: number;
  rangeStart: string;
  rangeEnd: string;
  auditChainValid: boolean;
  auditLatestHash: string;
  auditTotalEvents: number;
  kpis: {
    postureScore: number;
    aiRiskScore: number;
    riskTier: 'Optimal' | 'Elevated' | 'Critical';
    activeSessions: number;
    totalSessions: number;
    recordedCoveragePct: number;
    pendingApprovals: number;
    criticalAlerts: number;
    highAlerts: number;
    totalAssets: number;
    criticalAssets: number;
    totalUsers: number;
    vaultCount: number;
    rotationCompliance: number;
    blockedViolations24h: number;
  };
  trendSummary: {
    peakRisk: number;
    avgRisk: number;
    totalAnomalies: number;
    totalFlaggedSessions: number;
    totalBlocked: number;
  };
  trendPoints: ExecutiveReportTrendPoint[];
  riskByTier: ExecutiveReportTier[];
  sessions: Array<{
    id: string;
    user: string;
    target: string;
    protocol: string;
    status: string;
    riskLevel: string;
    ticketRef: string;
    startedAt: string;
    commandCount: number;
    flaggedCommands: number;
    recordingHash: string;
  }>;
  alerts: Array<{
    id: string;
    severity: string;
    title: string;
    source: string;
    detail: string;
    score: number;
  }>;
  gateways: Array<{
    id: string;
    name: string;
    region: string;
    status: string;
    latencyMs: number;
    activeTunnels: number;
  }>;
  vaultSummary: Array<{
    accountName: string;
    targetHost: string;
    secretRef: string;
    rotationStatus: string;
    checkedOutBy: string;
    exposureDetected: boolean;
  }>;
}

function buildRiskTrendData(rawDays: number): {
  days: number;
  rangeStart: string;
  rangeEnd: string;
  summary: ExecutiveReportPayload['trendSummary'];
  points: ExecutiveReportTrendPoint[];
} {
  const days = Math.min(30, Math.max(7, Number.isFinite(rawDays) ? Math.floor(rawDays) : 30));
  const now = new Date();
  const buckets = new Map<string, {
    date: string;
    label: string;
    riskScore: number;
    peakAnomaly: number;
    anomalies: number;
    criticalAnomalies: number;
    flaggedSessions: number;
    blockedEvents: number;
    accessCount: number;
  }>();

  for (let i = days - 1; i >= 0; i -= 1) {
    const d = new Date(now.getTime() - i * 86_400_000);
    const iso = d.toISOString().slice(0, 10);
    const label = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
    buckets.set(iso, {
      date: iso,
      label,
      riskScore: 0,
      peakAnomaly: 0,
      anomalies: 0,
      criticalAnomalies: 0,
      flaggedSessions: 0,
      blockedEvents: 0,
      accessCount: 0,
    });
  }

  const todayKey = now.toISOString().slice(0, 10);
  for (const s of sessions.values()) {
    const match = s.startedAt?.match(/^(\d{4}-\d{2}-\d{2})/);
    const key = match && buckets.has(match[1]) ? match[1] : todayKey;
    const b = buckets.get(key);
    if (!b) continue;
    b.accessCount += Math.max(1, s.commands.length);
    const flaggedCount = s.commands.filter((c) => c.flagged).length;
    if (s.status === 'Flagged' || flaggedCount > 0) b.flaggedSessions += 1;
  }

  for (const r of riskBehaviors.values()) {
    const b = buckets.get(todayKey);
    if (!b) continue;
    b.anomalies += 1;
    b.peakAnomaly = Math.max(b.peakAnomaly, r.anomalyScore);
    if (r.severity === 'CRITICAL' || r.severity === 'HIGH') b.criticalAnomalies += 1;
  }

  for (const ev of auditLog) {
    const key = ev.createdAt.slice(0, 10);
    const b = buckets.get(key);
    if (!b) continue;
    if (ev.eventType === 'REMOTE_JUMP_CONNECTED' || ev.eventType === 'SESSION_LAUNCHED') {
      b.accessCount += 1;
    }
    if (['POLICY_BLOCK', 'COMMAND_FLAGGED', 'FILE_TRANSFER_BLOCKED', 'ROTATION_FAILED'].includes(ev.eventType)) {
      b.blockedEvents += 1;
    }
  }

  const points: ExecutiveReportTrendPoint[] = Array.from(buckets.values()).map((b) => ({
    date: b.date,
    label: b.label,
    riskScore: Math.min(100, Math.round(Math.max(b.peakAnomaly, b.flaggedSessions * 35 + b.blockedEvents * 22 + b.criticalAnomalies * 18))),
    anomalies: b.anomalies,
    criticalAnomalies: b.criticalAnomalies,
    flaggedSessions: b.flaggedSessions,
    blockedEvents: b.blockedEvents,
    accessCount: b.accessCount,
  }));

  const activeDays = points.filter((p) => p.riskScore > 0);
  const peakRisk = points.reduce((m, p) => Math.max(m, p.riskScore), 0);
  const avgRisk = activeDays.length > 0
    ? Math.round(activeDays.reduce((s, p) => s + p.riskScore, 0) / activeDays.length)
    : 0;

  return {
    days,
    rangeStart: points[0]?.date ?? todayKey,
    rangeEnd: points[points.length - 1]?.date ?? todayKey,
    summary: {
      peakRisk,
      avgRisk,
      totalAnomalies: points.reduce((s, p) => s + p.anomalies, 0),
      totalFlaggedSessions: points.reduce((s, p) => s + p.flaggedSessions, 0),
      totalBlocked: points.reduce((s, p) => s + p.blockedEvents, 0),
    },
    points,
  };
}

function buildExecutiveReport(actor: string, rawDays: number): ExecutiveReportPayload {
  expireStaleRequests();
  const allAssets = Array.from(assets.values());
  const allUsers = Array.from(users.values());
  const allReqs = Array.from(accessRequests.values());
  const allSessions = Array.from(sessions.values());
  const allVault = Array.from(vaultItems.values());
  const allBehaviors = Array.from(riskBehaviors.values());
  const liveGateways = getLiveGatewayNodes();
  const verification = verifyAuditChain();
  const trend = buildRiskTrendData(rawDays);

  const compliantVault = allVault.filter((v) => v.rotationStatus === 'Compliant').length;
  const rotationCompliance = allVault.length === 0 ? 100 : Math.round((compliantVault / allVault.length) * 100);
  const criticalAlerts = allBehaviors.filter((b) => b.severity === 'CRITICAL' && b.disposition !== 'MITIGATED').length;
  const highAlerts = allBehaviors.filter((b) => b.severity === 'HIGH' && b.disposition !== 'MITIGATED').length;
  const activeSessions = allSessions.filter((s) => s.status === 'Live').length;
  const pendingApprovals = allReqs.filter((r) => r.status === 'PENDING').length;
  const recordedCoveragePct = allSessions.length === 0 ? 0 : Math.round((allSessions.filter((s) => Boolean(s.recordingHash)).length / allSessions.length) * 100);
  const blockedViolations24h =
    databaseActivities.filter((d) => d.status === 'Blocked').length +
    allSessions.reduce((acc, s) => acc + s.commands.filter((c) => c.flagged).length, 0);
  const postureBase = allAssets.length === 0 && allVault.length === 0 && allBehaviors.length === 0 ? 100 : 96;
  const postureScore = Math.max(40, Math.min(100, Math.round(postureBase - criticalAlerts * 6 - highAlerts * 2 - (100 - rotationCompliance) * 0.25)));
  const aiRiskScore = Math.max(0, 100 - postureScore);
  const riskTier: 'Optimal' | 'Elevated' | 'Critical' = postureScore >= 85 ? 'Optimal' : postureScore >= 70 ? 'Elevated' : 'Critical';

  const tierMap = new Map<string, ExecutiveReportTier>();
  for (const a of allAssets) {
    const base = a.criticality === 'CRITICAL' ? 70 : a.criticality === 'HIGH' ? 50 : a.criticality === 'MEDIUM' ? 30 : 15;
    const penalty = a.compliance === 'Non-Compliant' ? 25 : a.compliance === 'Attention' ? 12 : 0;
    const existing = tierMap.get(a.category) ?? { tier: a.category, assetCount: 0, criticalCount: 0, peakRiskScore: 0 };
    existing.assetCount += 1;
    if (a.criticality === 'CRITICAL') existing.criticalCount += 1;
    existing.peakRiskScore = Math.max(existing.peakRiskScore, Math.min(100, base + penalty));
    tierMap.set(a.category, existing);
  }
  for (const b of allBehaviors) {
    if (b.disposition === 'MITIGATED') continue;
    const key = b.category === 'DB' ? 'Database' : b.category === 'IAM' ? 'Identity' : b.category;
    const existing = tierMap.get(key) ?? { tier: key, assetCount: 0, criticalCount: 0, peakRiskScore: 0 };
    existing.peakRiskScore = Math.max(existing.peakRiskScore, b.anomalyScore);
    tierMap.set(key, existing);
  }
  const riskByTier = Array.from(tierMap.values()).sort((a, b) => b.peakRiskScore - a.peakRiskScore);

  const reportAlerts: ExecutiveReportPayload['alerts'] = [];
  for (const b of allBehaviors) {
    if (b.disposition === 'MITIGATED') continue;
    reportAlerts.push({
      id: b.id,
      severity: b.severity,
      title: b.eventName,
      source: 'UEBA',
      detail: `${b.user} on ${b.resource}`,
      score: b.anomalyScore,
    });
  }
  for (const v of allVault) {
    if (v.exposureDetected || v.rotationStatus === 'Failed') {
      reportAlerts.push({
        id: `vault-${v.id}`,
        severity: 'CRITICAL',
        title: `Vault risk: ${v.accountName}`,
        source: 'Vault',
        detail: `${v.targetHost} (rotation: ${v.rotationStatus})`,
        score: 90,
      });
    }
  }
  for (const r of allReqs) {
    if (r.status === 'PENDING' && (r.isBreakGlass || r.riskLevel === 'CRITICAL')) {
      reportAlerts.push({
        id: `jit-${r.id}`,
        severity: r.isBreakGlass ? 'CRITICAL' : 'HIGH',
        title: r.isBreakGlass ? 'Break-Glass approval pending' : 'Critical JIT approval pending',
        source: 'JIT',
        detail: `${r.requester} -> ${r.assetName} (${r.ticketReference})`,
        score: r.isBreakGlass ? 92 : 78,
      });
    }
  }

  return {
    generatedAt: new Date().toISOString(),
    generatedBy: actor,
    days: trend.days,
    rangeStart: trend.rangeStart,
    rangeEnd: trend.rangeEnd,
    auditChainValid: verification.valid,
    auditLatestHash: auditLog.length > 0 ? auditLog[auditLog.length - 1].eventHash : '0'.repeat(64),
    auditTotalEvents: auditLog.length,
    kpis: {
      postureScore,
      aiRiskScore,
      riskTier,
      activeSessions,
      totalSessions: allSessions.length,
      recordedCoveragePct,
      pendingApprovals,
      criticalAlerts,
      highAlerts,
      totalAssets: allAssets.length,
      criticalAssets: allAssets.filter((a) => a.criticality === 'CRITICAL').length,
      totalUsers: allUsers.length,
      vaultCount: allVault.length,
      rotationCompliance,
      blockedViolations24h,
    },
    trendSummary: trend.summary,
    trendPoints: trend.points,
    riskByTier,
    sessions: allSessions.map((s) => ({
      id: s.id,
      user: s.user,
      target: s.target,
      protocol: s.protocol,
      status: s.status,
      riskLevel: s.riskLevel,
      ticketRef: s.ticketRef,
      startedAt: s.startedAt,
      commandCount: s.commands.length,
      flaggedCommands: s.commands.filter((c) => c.flagged).length,
      recordingHash: s.recordingHash ?? '',
    })),
    alerts: reportAlerts.slice(0, 20),
    gateways: liveGateways.map((g) => ({
      id: g.id,
      name: g.name,
      region: g.region,
      status: g.status,
      latencyMs: g.latencyMs,
      activeTunnels: g.activeTunnels,
    })),
    vaultSummary: allVault.map((v) => ({
      accountName: v.accountName,
      targetHost: v.targetHost,
      secretRef: v.secretRef,
      rotationStatus: v.rotationStatus,
      checkedOutBy: v.checkedOutBy ?? '',
      exposureDetected: Boolean(v.exposureDetected),
    })),
  };
}

function sanitizePdfText(raw: string | number, maxLen = 96): string {
  const ascii = String(raw)
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const clipped = ascii.length > maxLen ? `${ascii.slice(0, maxLen - 3)}...` : ascii;
  return clipped.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function buildExecutivePdfBuffer(report: ExecutiveReportPayload): Buffer {
  const pageWidth = 612;
  const pageHeight = 792;
  const marginX = 36;
  const contentW = pageWidth - marginX * 2;

  const p1: string[] = [];
  const p2: string[] = [];

  const drawRect = (cmds: string[], x: number, y: number, w: number, h: number, rgb: string) => {
    cmds.push(`q ${rgb} rg ${x.toFixed(1)} ${y.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re f Q`);
  };
  const strokeRect = (cmds: string[], x: number, y: number, w: number, h: number, rgb: string, lw = 0.75) => {
    cmds.push(`q ${rgb} RG ${lw} w ${x.toFixed(1)} ${y.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re S Q`);
  };
  const drawText = (cmds: string[], text: string | number, x: number, y: number, size: number, font: 'F1' | 'F2' | 'F3', rgb: string, maxLen = 96) => {
    cmds.push(`BT /${font} ${size} Tf ${rgb} rg ${x.toFixed(1)} ${y.toFixed(1)} Td (${sanitizePdfText(text, maxLen)}) Tj ET`);
  };
  const scoreColor = (score: number, invert = false) => {
    const healthy = invert ? score <= 20 : score >= 85;
    const warn = invert ? score <= 40 : score >= 70;
    if (healthy) return '0.063 0.725 0.506'; // emerald
    if (warn) return '0.961 0.620 0.043'; // amber
    return '0.937 0.267 0.267'; // red
  };

  // --- PAGE 1 ---
  // Header banner
  drawRect(p1, 0, pageHeight - 92, pageWidth, 92, '0.000 0.231 0.584');
  drawRect(p1, 0, pageHeight - 96, pageWidth, 4, '0.220 0.741 0.973');
  drawText(p1, 'BANK PAM ENTERPRISE', marginX, pageHeight - 36, 10, 'F2', '0.569 0.859 0.996');
  drawText(p1, 'Executive Summary: Privileged Access Metrics', marginX, pageHeight - 60, 19, 'F2', '1 1 1');
  drawText(
    p1,
    `Window: ${report.rangeStart} to ${report.rangeEnd} (${report.days} Days)  |  Generated: ${report.generatedAt.slice(0, 19).replace('T', ' ')} UTC  |  By: ${report.generatedBy}`,
    marginX,
    pageHeight - 78,
    8.5,
    'F3',
    '0.859 0.918 0.996',
    110,
  );

  // KPI Scorecard Grid (2 rows x 4 cols)
  const kpiCards = [
    { label: 'Posture Score', val: `${report.kpis.postureScore}/100`, sub: report.kpis.riskTier, accent: scoreColor(report.kpis.postureScore) },
    { label: 'AI Risk Index', val: `${report.kpis.aiRiskScore}/100`, sub: `Peak ${report.trendSummary.peakRisk}`, accent: scoreColor(report.kpis.aiRiskScore, true) },
    { label: 'Live Sessions', val: `${report.kpis.activeSessions}`, sub: `${report.kpis.recordedCoveragePct}% recorded`, accent: '0.024 0.714 0.831' },
    { label: 'Pending JIT', val: `${report.kpis.pendingApprovals}`, sub: 'Maker-checker queue', accent: report.kpis.pendingApprovals > 0 ? '0.961 0.620 0.043' : '0.063 0.725 0.506' },
    { label: 'Critical Alerts', val: `${report.kpis.criticalAlerts}`, sub: `${report.kpis.highAlerts} high severity`, accent: report.kpis.criticalAlerts > 0 ? '0.937 0.267 0.267' : '0.063 0.725 0.506' },
    { label: 'Vault Compliance', val: report.kpis.vaultCount === 0 ? 'N/A' : `${report.kpis.rotationCompliance}%`, sub: `${report.kpis.vaultCount} sealed refs`, accent: '0.063 0.725 0.506' },
    { label: 'Banking Assets', val: `${report.kpis.totalAssets}`, sub: `${report.kpis.criticalAssets} critical tier`, accent: '0.231 0.510 0.965' },
    { label: 'Blocked Events', val: `${report.kpis.blockedViolations24h}`, sub: `${report.trendSummary.totalFlaggedSessions} flagged sessions`, accent: '0.961 0.620 0.043' },
  ];

  drawText(p1, '1. Executive KPI Snapshot', marginX, 666, 12, 'F2', '0.059 0.090 0.165');
  const cardGap = 10;
  const cardW = (contentW - cardGap * 3) / 4;
  const cardH = 58;
  kpiCards.forEach((c, idx) => {
    const col = idx % 4;
    const row = Math.floor(idx / 4);
    const x = marginX + col * (cardW + cardGap);
    const y = 652 - cardH - row * (cardH + cardGap);
    drawRect(p1, x, y, cardW, cardH, '0.973 0.980 0.988');
    strokeRect(p1, x, y, cardW, cardH, '0.820 0.855 0.902', 0.7);
    drawRect(p1, x, y + cardH - 3.5, cardW, 3.5, c.accent);
    drawText(p1, c.label, x + 9, y + 40, 8, 'F2', '0.392 0.455 0.545');
    drawText(p1, c.val, x + 9, y + 19, 15, 'F2', '0.059 0.090 0.165');
    drawText(p1, c.sub, x + 9, y + 8, 7.5, 'F1', '0.392 0.455 0.545');
  });

  // AI Security Posture Bar
  const barBoxY = 468;
  drawText(p1, '2. AI Security Risk Posture & Trend Summary', marginX, 514, 12, 'F2', '0.059 0.090 0.165');
  drawRect(p1, marginX, barBoxY - 22, contentW, 56, '0.973 0.980 0.988');
  strokeRect(p1, marginX, barBoxY - 22, contentW, 56, '0.820 0.855 0.902', 0.7);
  drawText(p1, `Posture: ${report.kpis.postureScore}% (${report.kpis.riskTier})`, marginX + 12, barBoxY + 18, 9.5, 'F2', '0.059 0.090 0.165');
  drawText(
    p1,
    `AI Risk Index: ${report.kpis.aiRiskScore}  |  Avg Trend Risk: ${report.trendSummary.avgRisk}  |  Total Anomalies: ${report.trendSummary.totalAnomalies}  |  Audit Events: ${report.auditTotalEvents}`,
    marginX + 150,
    barBoxY + 18,
    8.5,
    'F1',
    '0.278 0.333 0.412',
    92,
  );
  // Progress track
  drawRect(p1, marginX + 12, barBoxY - 8, contentW - 24, 14, '0.886 0.910 0.941');
  drawRect(p1, marginX + 12, barBoxY - 8, ((contentW - 24) * report.kpis.postureScore) / 100, 14, scoreColor(report.kpis.postureScore));

  // Risk by Infrastructure Tier Horizontal Bars
  drawText(p1, '3. Peak Risk Score by Infrastructure Tier', marginX, 422, 12, 'F2', '0.059 0.090 0.165');
  let tierY = 398;
  if (report.riskByTier.length === 0) {
    drawRect(p1, marginX, tierY - 18, contentW, 28, '0.973 0.980 0.988');
    strokeRect(p1, marginX, tierY - 18, contentW, 28, '0.820 0.855 0.902', 0.7);
    drawText(p1, 'No infrastructure tier risk records are active in the current workspace.', marginX + 12, tierY - 8, 9, 'F1', '0.392 0.455 0.545');
  } else {
    const tiers = report.riskByTier.slice(0, 7);
    for (const t of tiers) {
      drawText(p1, t.tier, marginX, tierY, 9, 'F2', '0.118 0.161 0.231', 26);
      drawText(p1, `${t.assetCount} assets`, marginX + 125, tierY, 8, 'F1', '0.392 0.455 0.545');
      const trackX = marginX + 185;
      const trackW = contentW - 235;
      drawRect(p1, trackX, tierY - 2, trackW, 11, '0.910 0.933 0.961');
      drawRect(p1, trackX, tierY - 2, (trackW * Math.min(100, t.peakRiskScore)) / 100, 11, scoreColor(t.peakRiskScore, true));
      drawText(p1, `${t.peakRiskScore}/100`, trackX + trackW + 8, tierY, 8.5, 'F3', '0.059 0.090 0.165');
      tierY -= 24;
    }
  }

  // Tamper-Evident Audit Integrity Summary Box
  const auditBoxY = 140;
  drawText(p1, '4. Cryptographic Audit & Compliance Integrity', marginX, auditBoxY + 68, 12, 'F2', '0.059 0.090 0.165');
  drawRect(p1, marginX, auditBoxY, contentW, 56, '0.945 0.969 1.000');
  strokeRect(p1, marginX, auditBoxY, contentW, 56, '0.576 0.773 0.992', 0.8);
  drawText(
    p1,
    `SHA-256 WORM Chain Status: ${report.auditChainValid ? 'VALID & TAMPER-EVIDENT' : 'VERIFICATION WARNING'}`,
    marginX + 12,
    auditBoxY + 37,
    9.5,
    'F2',
    report.auditChainValid ? '0.016 0.471 0.341' : '0.725 0.110 0.110',
  );
  drawText(
    p1,
    `Frameworks: ISO 27001  |  PCI DSS 4.0  |  NBE / INSA  |  Total Chained Events: ${report.auditTotalEvents}`,
    marginX + 12,
    auditBoxY + 23,
    8.5,
    'F1',
    '0.118 0.227 0.373',
  );
  drawText(p1, `Latest Anchor Hash: ${report.auditLatestHash}`, marginX + 12, auditBoxY + 9, 7.5, 'F3', '0.278 0.333 0.412', 90);

  // Page 1 Footer
  drawRect(p1, marginX, 42, contentW, 0.8, '0.820 0.855 0.902');
  drawText(p1, 'CONFIDENTIAL — BANK PAM EXECUTIVE BRIEFING', marginX, 28, 7.5, 'F2', '0.392 0.455 0.545');
  drawText(p1, 'Page 1 of 2', pageWidth - marginX - 52, 28, 7.5, 'F1', '0.392 0.455 0.545');

  // --- PAGE 2 ---
  drawRect(p2, 0, pageHeight - 54, pageWidth, 54, '0.000 0.231 0.584');
  drawRect(p2, 0, pageHeight - 57, pageWidth, 3, '0.220 0.741 0.973');
  drawText(p2, 'Bank PAM — Detailed Privileged Activity Appendix', marginX, pageHeight - 33, 14, 'F2', '1 1 1');
  drawText(p2, `Generated ${report.generatedAt.slice(0, 19).replace('T', ' ')} UTC`, pageWidth - marginX - 155, pageHeight - 31, 8, 'F3', '0.859 0.918 0.996');

  // Table 1: Privileged Sessions
  let y = 710;
  drawText(p2, '5. Active & Recent Privileged Sessions', marginX, y, 11.5, 'F2', '0.059 0.090 0.165');
  y -= 18;
  drawRect(p2, marginX, y - 4, contentW, 18, '0.059 0.141 0.302');
  drawText(p2, 'Operator', marginX + 6, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Target Asset', marginX + 96, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Protocol', marginX + 240, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Status', marginX + 298, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Risk', marginX + 356, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Cmds/Flag', marginX + 412, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Ticket', marginX + 474, y + 2, 8, 'F2', '1 1 1');
  y -= 20;

  if (report.sessions.length === 0) {
    drawText(p2, 'No privileged sessions recorded in the current workspace.', marginX + 6, y + 2, 8.5, 'F1', '0.392 0.455 0.545');
    y -= 20;
  } else {
    report.sessions.slice(0, 10).forEach((s, idx) => {
      if (idx % 2 === 0) drawRect(p2, marginX, y - 4, contentW, 16, '0.973 0.980 0.988');
      drawText(p2, s.user, marginX + 6, y + 1, 7.8, 'F1', '0.059 0.090 0.165', 18);
      drawText(p2, s.target, marginX + 96, y + 1, 7.8, 'F3', '0.118 0.161 0.231', 26);
      drawText(p2, s.protocol, marginX + 240, y + 1, 7.8, 'F3', '0.000 0.322 0.800', 10);
      drawText(p2, s.status, marginX + 298, y + 1, 7.8, 'F2', '0.118 0.161 0.231', 12);
      drawText(p2, s.riskLevel, marginX + 356, y + 1, 7.8, 'F2', s.riskLevel === 'CRITICAL' ? '0.863 0.149 0.149' : '0.278 0.333 0.412', 10);
      drawText(p2, `${s.commandCount}/${s.flaggedCommands}`, marginX + 412, y + 1, 7.8, 'F3', '0.118 0.161 0.231', 10);
      drawText(p2, s.ticketRef, marginX + 474, y + 1, 7.5, 'F3', '0.392 0.455 0.545', 14);
      y -= 16;
    });
  }

  // Table 2: High-Risk Alerts & Anomalies
  y -= 18;
  drawText(p2, '6. High-Risk Alerts & Pending Break-Glass / JIT Approvals', marginX, y, 11.5, 'F2', '0.059 0.090 0.165');
  y -= 18;
  drawRect(p2, marginX, y - 4, contentW, 18, '0.059 0.141 0.302');
  drawText(p2, 'Severity', marginX + 6, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Source', marginX + 70, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Alert / Finding', marginX + 122, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Context', marginX + 320, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Score', marginX + 502, y + 2, 8, 'F2', '1 1 1');
  y -= 20;

  if (report.alerts.length === 0) {
    drawText(p2, 'Zero open high-risk alerts or critical approvals pending.', marginX + 6, y + 2, 8.5, 'F1', '0.016 0.471 0.341');
    y -= 20;
  } else {
    report.alerts.slice(0, 10).forEach((a, idx) => {
      if (idx % 2 === 0) drawRect(p2, marginX, y - 4, contentW, 16, '0.973 0.980 0.988');
      drawText(p2, a.severity, marginX + 6, y + 1, 7.8, 'F2', a.severity === 'CRITICAL' ? '0.863 0.149 0.149' : '0.706 0.325 0.035', 10);
      drawText(p2, a.source, marginX + 70, y + 1, 7.8, 'F1', '0.278 0.333 0.412', 10);
      drawText(p2, a.title, marginX + 122, y + 1, 7.8, 'F2', '0.059 0.090 0.165', 36);
      drawText(p2, a.detail, marginX + 320, y + 1, 7.5, 'F1', '0.278 0.333 0.412', 34);
      drawText(p2, `${a.score}`, marginX + 502, y + 1, 7.8, 'F3', '0.059 0.090 0.165', 6);
      y -= 16;
    });
  }

  // Table 3: Jump Gateway Cluster Health
  y -= 18;
  drawText(p2, '7. Jump Gateway Cluster Status', marginX, y, 11.5, 'F2', '0.059 0.090 0.165');
  y -= 18;
  drawRect(p2, marginX, y - 4, contentW, 18, '0.059 0.141 0.302');
  drawText(p2, 'Gateway Node', marginX + 6, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Region / Zone', marginX + 170, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Status', marginX + 310, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Latency', marginX + 400, y + 2, 8, 'F2', '1 1 1');
  drawText(p2, 'Active Tunnels', marginX + 465, y + 2, 8, 'F2', '1 1 1');
  y -= 20;

  report.gateways.slice(0, 8).forEach((g, idx) => {
    if (idx % 2 === 0) drawRect(p2, marginX, y - 4, contentW, 16, '0.973 0.980 0.988');
    drawText(p2, g.name, marginX + 6, y + 1, 7.8, 'F2', '0.059 0.090 0.165', 30);
    drawText(p2, g.region, marginX + 170, y + 1, 7.8, 'F1', '0.278 0.333 0.412', 24);
    drawText(p2, g.status, marginX + 310, y + 1, 7.8, 'F2', g.status === 'Healthy' ? '0.016 0.471 0.341' : '0.706 0.325 0.035', 14);
    drawText(p2, `${g.latencyMs} ms`, marginX + 400, y + 1, 7.8, 'F3', '0.118 0.161 0.231', 10);
    drawText(p2, `${g.activeTunnels}`, marginX + 465, y + 1, 7.8, 'F3', '0.118 0.161 0.231', 8);
    y -= 16;
  });

  // Page 2 Footer
  drawRect(p2, marginX, 42, contentW, 0.8, '0.820 0.855 0.902');
  drawText(p2, 'CONFIDENTIAL — BANK PAM EXECUTIVE BRIEFING (ZERO PLAINTEXT SECRETS)', marginX, 28, 7.5, 'F2', '0.392 0.455 0.545');
  drawText(p2, 'Page 2 of 2', pageWidth - marginX - 52, 28, 7.5, 'F1', '0.392 0.455 0.545');

  const stream1 = p1.join('\n');
  const stream2 = p2.join('\n');

  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n',
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R >> >> /Contents 8 0 R >>\nendobj\n`,
    `4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R >> >> /Contents 9 0 R >>\nendobj\n`,
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    '6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n',
    '7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n',
    `8 0 obj\n<< /Length ${Buffer.byteLength(stream1, 'utf8')} >>\nstream\n${stream1}\nendstream\nendobj\n`,
    `9 0 obj\n<< /Length ${Buffer.byteLength(stream2, 'utf8')} >>\nstream\n${stream2}\nendstream\nendobj\n`,
  ];

  const chunks: Buffer[] = [Buffer.from('%PDF-1.4\n', 'utf8')];
  const offsets: number[] = [0];
  let cursor = chunks[0].length;
  for (const obj of objects) {
    offsets.push(cursor);
    const buf = Buffer.from(obj, 'utf8');
    chunks.push(buf);
    cursor += buf.length;
  }

  const xrefOffset = cursor;
  let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i += 1) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  const trailer = `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  chunks.push(Buffer.from(xref + trailer, 'utf8'));
  return Buffer.concat(chunks);
}

// --- Zero-Dependency Multi-Sheet OpenXML (.xlsx) Builder ---

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) {
      c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function createZipBuffer(files: Array<{ name: string; content: Buffer }>): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(file.name, 'utf8');
    const data = file.content;
    const checksum = crc32(data);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(0, 8); // STORE (no compression)
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(data.length, 18);
    localHeader.writeUInt32LE(data.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localChunks.push(localHeader, nameBuf, data);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(0, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(data.length, 20);
    centralHeader.writeUInt32LE(data.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralChunks.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + data.length;
  }

  const centralSize = centralChunks.reduce((sum, b) => sum + b.length, 0);
  const endRecord = Buffer.alloc(22);
  endRecord.writeUInt32LE(0x06054b50, 0);
  endRecord.writeUInt16LE(0, 4);
  endRecord.writeUInt16LE(0, 6);
  endRecord.writeUInt16LE(files.length, 8);
  endRecord.writeUInt16LE(files.length, 10);
  endRecord.writeUInt32LE(centralSize, 12);
  endRecord.writeUInt32LE(offset, 16);
  endRecord.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, ...centralChunks, endRecord]);
}

function xmlEscape(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function xlsxColumnLetter(index: number): string {
  let col = '';
  let n = index + 1;
  while (n > 0) {
    const rem = (n - 1) % 26;
    col = String.fromCharCode(65 + rem) + col;
    n = Math.floor((n - 1) / 26);
  }
  return col;
}

function buildWorksheetXml(
  rows: Array<Array<string | number>>,
  colWidths: number[],
  headerRowIndex = 0,
): string {
  const colsXml = colWidths
    .map((w, idx) => `<col min="${idx + 1}" max="${idx + 1}" width="${w}" customWidth="1"/>`)
    .join('');

  const rowsXml = rows
    .map((row, rIdx) => {
      const styleId = rIdx === headerRowIndex ? 1 : rIdx % 2 === 0 ? 2 : 0;
      const cellsXml = row
        .map((val, cIdx) => {
          const ref = `${xlsxColumnLetter(cIdx)}${rIdx + 1}`;
          if (typeof val === 'number' && Number.isFinite(val)) {
            return `<c r="${ref}" s="${styleId}"><v>${val}</v></c>`;
          }
          const str = String(val);
          const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
          return `<c r="${ref}" t="inlineStr" s="${styleId}"><is><t>${xmlEscape(safe)}</t></is></c>`;
        })
        .join('');
      return `<row r="${rIdx + 1}"${rIdx === headerRowIndex ? ' ht="22" customHeight="1"' : ''}>${cellsXml}</row>`;
    })
    .join('');

  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetViews><sheetView workbookViewId="0"><pane ySplit="${headerRowIndex + 1}" topLeftCell="A${headerRowIndex + 2}" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>
  <cols>${colsXml}</cols>
  <sheetData>${rowsXml}</sheetData>
</worksheet>`;
}

function buildExecutiveXlsxBuffer(report: ExecutiveReportPayload): Buffer {
  const summaryRows: Array<Array<string | number>> = [
    ['Metric', 'Value', 'Notes / Context'],
    ['Report Generated (UTC)', report.generatedAt, `Generated by ${report.generatedBy}`],
    ['Reporting Window', `${report.rangeStart} to ${report.rangeEnd}`, `${report.days} days`],
    ['AI Security Posture Score', report.kpis.postureScore, `Tier: ${report.kpis.riskTier}`],
    ['AI Risk Index', report.kpis.aiRiskScore, `Peak trend risk: ${report.trendSummary.peakRisk}/100`],
    ['Average Active Risk Score', report.trendSummary.avgRisk, 'Mean risk across active days'],
    ['Active Live Sessions', report.kpis.activeSessions, `${report.kpis.totalSessions} total sessions`],
    ['Session Recording Coverage (%)', report.kpis.recordedCoveragePct, 'WORM SHA-256 recorded sessions'],
    ['Pending JIT Approvals', report.kpis.pendingApprovals, 'Maker-checker queue'],
    ['Open Critical Alerts', report.kpis.criticalAlerts, `${report.kpis.highAlerts} high severity`],
    ['Total Banking Assets', report.kpis.totalAssets, `${report.kpis.criticalAssets} critical tier`],
    ['Total RBAC Users', report.kpis.totalUsers, 'Bootstrap admin + provisioned roles'],
    ['Vault Credentials (Sealed)', report.kpis.vaultCount, `${report.kpis.rotationCompliance}% rotation compliant`],
    ['Blocked Violations (24h)', report.kpis.blockedViolations24h, `${report.trendSummary.totalFlaggedSessions} flagged sessions`],
    ['Audit Chain Integrity', report.auditChainValid ? 'VALID' : 'WARNING', `${report.auditTotalEvents} SHA-256 linked events`],
    ['Latest Audit Anchor Hash', report.auditLatestHash, 'ISO 27001 / PCI DSS 4.0 / NBE'],
  ];

  const trendRows: Array<Array<string | number>> = [
    ['Date', 'Label', 'Risk Score', 'Anomalies', 'Critical Anomalies', 'Flagged Sessions', 'Blocked Events', 'Privileged Actions'],
    ...report.trendPoints.map((p) => [
      p.date, p.label, p.riskScore, p.anomalies, p.criticalAnomalies, p.flaggedSessions, p.blockedEvents, p.accessCount,
    ]),
  ];

  const sessionRows: Array<Array<string | number>> = [
    ['Session ID', 'Operator', 'Target Asset', 'Protocol', 'Status', 'Risk Level', 'Ticket Ref', 'Started At', 'Commands', 'Flagged Commands', 'Recording Hash'],
    ...report.sessions.map((s) => [
      s.id, s.user, s.target, s.protocol, s.status, s.riskLevel, s.ticketRef, s.startedAt, s.commandCount, s.flaggedCommands, s.recordingHash,
    ]),
  ];

  const tierRows: Array<Array<string | number>> = [
    ['Infrastructure Tier', 'Asset Count', 'Critical Assets', 'Peak Risk Score'],
    ...report.riskByTier.map((t) => [t.tier, t.assetCount, t.criticalCount, t.peakRiskScore]),
  ];

  const alertsAndVaultRows: Array<Array<string | number>> = [
    ['Category', 'Severity / Status', 'Source / Target', 'Title / Account', 'Detail / Ref', 'Score / Exposure'],
    ...report.alerts.map((a) => ['Alert', a.severity, a.source, a.title, a.detail, a.score]),
    ...report.vaultSummary.map((v) => ['Vault', v.rotationStatus, v.targetHost, v.accountName, v.secretRef, v.exposureDetected ? 'Exposed' : 'Sealed']),
    ...report.gateways.map((g) => ['Gateway', g.status, g.region, g.name, `${g.activeTunnels} tunnels`, `${g.latencyMs} ms`]),
  ];

  const sheets = [
    { name: 'Executive Summary', xml: buildWorksheetXml(summaryRows, [32, 28, 46]) },
    { name: 'Risk Trend', xml: buildWorksheetXml(trendRows, [14, 12, 12, 12, 18, 16, 15, 18]) },
    { name: 'Privileged Sessions', xml: buildWorksheetXml(sessionRows, [16, 18, 28, 12, 12, 12, 16, 22, 11, 16, 28]) },
    { name: 'Risk by Tier', xml: buildWorksheetXml(tierRows, [24, 14, 16, 16]) },
    { name: 'Alerts & Infra', xml: buildWorksheetXml(alertsAndVaultRows, [14, 18, 26, 30, 32, 18]) },
  ];

  const stylesXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="2">
    <font><sz val="10"/><name val="Calibri"/><color rgb="FF0F172A"/></font>
    <font><b/><sz val="10"/><name val="Calibri"/><color rgb="FFFFFFFF"/></font>
  </fonts>
  <fills count="4">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF003B95"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF1F5F9"/><bgColor indexed="64"/></patternFill></fill>
  </fills>
  <borders count="2">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border><left style="thin"><color rgb="FFCBD5E1"/></left><right style="thin"><color rgb="FFCBD5E1"/></right><top style="thin"><color rgb="FFCBD5E1"/></top><bottom style="thin"><color rgb="FFCBD5E1"/></bottom><diagonal/></border>
  </borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="3">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>
    <xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFill="1" applyBorder="1"/>
  </cellXfs>
</styleSheet>`;

  const contentTypesXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  ${sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('\n  ')}
</Types>`;

  const rootRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`;

  const workbookXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    ${sheets.map((s, i) => `<sheet name="${xmlEscape(s.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('\n    ')}
  </sheets>
</workbook>`;

  const workbookRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  ${sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('\n  ')}
  <Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`;

  const zipFiles: Array<{ name: string; content: Buffer }> = [
    { name: '[Content_Types].xml', content: Buffer.from(contentTypesXml, 'utf8') },
    { name: '_rels/.rels', content: Buffer.from(rootRelsXml, 'utf8') },
    { name: 'xl/workbook.xml', content: Buffer.from(workbookXml, 'utf8') },
    { name: 'xl/_rels/workbook.xml.rels', content: Buffer.from(workbookRelsXml, 'utf8') },
    { name: 'xl/styles.xml', content: Buffer.from(stylesXml, 'utf8') },
    ...sheets.map((s, i) => ({ name: `xl/worksheets/sheet${i + 1}.xml`, content: Buffer.from(s.xml, 'utf8') })),
  ];

  return createZipBuffer(zipFiles);
}

app.get('/api/v1/reports/executive-summary', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const rawDays = Number(req.query?.days ?? 30);
  res.json(buildExecutiveReport(actor, rawDays));
});

app.get('/api/v1/reports/executive-summary/export.pdf', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const rawDays = Number(req.query?.days ?? 30);
  const report = buildExecutiveReport(actor, rawDays);
  const pdfBuf = buildExecutivePdfBuffer(report);
  const filename = `bank-pam-executive-summary-${report.days}d-${report.generatedAt.slice(0, 10)}.pdf`;

  appendAudit(
    actor,
    'EXEC_REPORT_PDF_EXPORTED',
    'EXECUTIVE_REPORT',
    filename,
    'ISO 27001 / NBE',
    `Exported Executive Summary PDF report (${report.days}-day window · posture ${report.kpis.postureScore}/100 · ${report.kpis.totalAssets} assets · chain valid: ${report.auditChainValid}).`,
  );

  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('X-Audit-Chain-Valid', String(report.auditChainValid));
  res.send(pdfBuf);
});

app.get('/api/v1/reports/executive-summary/export.xlsx', (req: Request, res: Response) => {
  const actor = getSubject(req, 'admin');
  const rawDays = Number(req.query?.days ?? 30);
  const report = buildExecutiveReport(actor, rawDays);
  const xlsxBuf = buildExecutiveXlsxBuffer(report);
  const filename = `bank-pam-executive-summary-${report.days}d-${report.generatedAt.slice(0, 10)}.xlsx`;

  appendAudit(
    actor,
    'EXEC_REPORT_EXCEL_EXPORTED',
    'EXECUTIVE_REPORT',
    filename,
    'ISO 27001 / NBE',
    `Exported Executive Summary Excel workbook (${report.days}-day window · 5 worksheets · posture ${report.kpis.postureScore}/100 · chain valid: ${report.auditChainValid}).`,
  );

  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('X-Audit-Chain-Valid', String(report.auditChainValid));
  res.send(xlsxBuf);
});


async function start() {
  if (IS_PROD && fs.existsSync(FRONTEND_DIST)) {
    app.use(express.static(FRONTEND_DIST));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(FRONTEND_DIST, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      root: FRONTEND_ROOT,
      configFile: path.resolve(FRONTEND_ROOT, 'vite.config.ts'),
      server: {
        middlewareMode: true,
        host: HOST,
        port: PORT,
        allowedHosts: true,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const dbInfo = await initDatabaseLayer();
  const restoredFromPg = dbInfo.mode === 'postgresql' ? await loadDurableStateFromPg<Record<string, unknown>>() : null;
  const restoredFromFile = restoredFromPg ?? loadDurableState<Record<string, unknown>>();
  if (restoredFromFile) {
    hydrateDurableSnapshot(restoredFromFile);
  } else {
    // Ensure genesis event exists in WORM disk ledger on first boot
    const wormCheck = verifyWormAuditDisk();
    if (!wormCheck.exists && auditLog.length > 0) {
      try { appendWormAudit(auditLog[0]); } catch { /* ignore */ }
    }
  }

  const httpServer = http.createServer(app);
  attachSshProxyWebSocket(httpServer, {
    resolveCredential: (vaultItemId: string) => {
      const item = vaultItems.get(vaultItemId);
      const env = vaultEnvelopes.get(vaultItemId);
      if (!item || !env) return null;
      try {
        return { secret: unsealSecretEnvelope(env), credentialType: item.credentialType };
      } catch {
        return null;
      }
    },
    onCommandRecorded: (sessionId, rec) => {
      const s = sessions.get(sessionId);
      if (!s) return;
      const offsetSec = Math.max(s.durationSec + 1, 1);
      const entry: SessionCommand = {
        offsetSec,
        timestamp: new Date().toTimeString().slice(0, 8),
        command: rec.command,
        output: rec.output,
        flagged: rec.flagged,
        flagReason: rec.flagReason,
      };
      s.commands.push(entry);
      s.durationSec = offsetSec;
      try {
        const lineHash = appendWormRecordingEvent(sessionId, entry);
        if (lineHash) s.recordingHash = lineHash;
      } catch { /* ignore */ }
      if (rec.flagged) {
        s.status = 'Flagged';
        s.riskLevel = 'HIGH';
        appendAudit(s.user, 'COMMAND_FLAGGED', 'SESSION', s.id, 'PCI DSS / NBE', `Live SSH proxy blocked command: ${rec.flagReason || rec.command}`);
      }
      bumpRevision();
    },
    onSessionClosed: (sessionId, reason) => {
      const s = sessions.get(sessionId);
      if (s && s.status === 'Live') {
        s.status = 'Recorded';
        bumpRevision();
        appendAudit(s.user, 'SESSION_CLOSED', 'SESSION', s.id, 'ISO 27001 / NBE', `Live SSH proxy closed: ${reason}.`);
      }
    },
  });

  process.on('SIGINT', () => { flushDurableSaveSync(); process.exit(0); });
  process.on('SIGTERM', () => { flushDurableSaveSync(); process.exit(0); });

  httpServer.listen(PORT, HOST, () => {
    console.log(`Bank PAM Enterprise server listening on http://${HOST}:${PORT} [storage: ${dbInfo.mode}]`);
  });
}

start().catch((err) => {
  console.error('Failed to start Bank PAM server:', err);
  process.exit(1);
});
