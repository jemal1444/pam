import type { PamUser } from './types';

export type PermissionKey =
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

export const OPERATOR_ROLES: Record<string, string[]> = {
  admin: ['PAM Super Administrator'],
};

const dynamicUserRoles = new Map<string, string[]>();

export function syncRbacUsers(userList: PamUser[]): void {
  dynamicUserRoles.clear();
  for (const u of userList) {
    if (u?.username && Array.isArray(u.roles)) {
      dynamicUserRoles.set(u.username.toLowerCase(), u.roles);
    }
  }
}

export const ROLE_PERMISSIONS: Record<string, PermissionKey[]> = {
  'PAM Super Administrator': ALL_PERMISSIONS,
  'PAM Security Administrator': [
    'assets:manage',
    'users:manage',
    'vault:manage',
    'vault:rotate',
    'network:propose',
    'vendors:manage',
    'session:launch',
    'session:terminate',
    'ueba:triage',
    'siem:contain',
    'audit:export',
  ],
  'IS Security Officer': ALL_PERMISSIONS,
  'System Administrator': ['vault:checkout', 'jit:request', 'session:launch'],
  'Database Administrator': ['vault:checkout', 'jit:request', 'session:launch'],
  'Network Administrator': ['vault:checkout', 'jit:request', 'session:launch', 'network:propose'],
  'SWIFT Security Officer': [
    'vault:rotate',
    'vault:checkout',
    'jit:request',
    'jit:approve',
    'jit:revoke',
    'session:launch',
    'vendors:manage',
    'audit:export',
  ],
  'CBS Administrator': ['vault:checkout', 'jit:request', 'session:launch'],
  'Access Requester': ['vault:checkout', 'jit:request', 'session:launch'],
  'Access Approver': ['jit:approve', 'jit:revoke', 'network:approve', 'audit:export'],
  'Internal Auditor': ['audit:export'],
  'SOC Analyst': ['session:terminate', 'ueba:triage', 'siem:contain', 'network:approve', 'audit:export'],
  'Vendor Administrator': ['jit:request', 'session:launch'],
  'Executive Management': ['audit:export'],
};

export const OPERATOR_SUMMARIES: Record<string, string> = {
  admin: 'Bootstrap Super Administrator — configure assets, Jump Server, Vault, and create all RBAC users',
};

export function getOperatorRoles(subject: string): string[] {
  const key = subject.toLowerCase();
  const dyn = dynamicUserRoles.get(key);
  if (dyn && dyn.length > 0) return dyn;
  return OPERATOR_ROLES[key] ?? ['Access Requester'];
}

export function getRolePermissions(role: string): PermissionKey[] {
  return ROLE_PERMISSIONS[role] ?? [];
}

export function canPerform(subject: string, perm: PermissionKey): boolean {
  const roles = getOperatorRoles(subject);
  return roles.some((role) => (ROLE_PERMISSIONS[role] ?? []).includes(perm));
}

export function permissionDeniedReason(subject: string, perm: PermissionKey): string {
  return `Restricted for ${subject} (${getOperatorRoles(subject).join(', ')}) — requires "${perm}"`;
}
