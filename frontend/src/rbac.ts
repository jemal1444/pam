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

export const OPERATOR_ROLES: Record<string, string[]> = {
  'sara.approver': ['IS Security Officer', 'Access Approver'],
  'abebe.cbs': ['CBS Administrator', 'Access Requester'],
  'hiwot.swift': ['SWIFT Security Officer', 'Access Approver'],
  'mulu.soc': ['SOC Analyst', 'PAM Security Administrator'],
  'tigist.audit': ['Internal Auditor'],
};

const ROLE_PERMISSIONS: Record<string, PermissionKey[]> = {
  'IS Security Officer': [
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
  ],
  'Access Approver': ['jit:approve', 'jit:revoke', 'network:approve', 'audit:export'],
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
  'SOC Analyst': ['session:terminate', 'ueba:triage', 'siem:contain', 'network:approve', 'audit:export'],
  'PAM Security Administrator': [
    'assets:manage',
    'vault:manage',
    'vault:rotate',
    'network:propose',
    'vendors:manage',
    'session:terminate',
    'ueba:triage',
    'siem:contain',
    'audit:export',
  ],
  'Internal Auditor': ['audit:export'],
};

export const OPERATOR_SUMMARIES: Record<string, string> = {
  'sara.approver': 'Full security governance, user/asset CRUD, JIT & network approvals',
  'abebe.cbs': 'Submit JIT requests, checkout leases, launch approved sessions',
  'hiwot.swift': 'Dual-custody SWIFT approver, vendor governance, vault rotation',
  'mulu.soc': 'SOC triage, session termination, containment playbooks, vault admin',
  'tigist.audit': 'Read-only oversight, hash-chain verification & compliance exports',
};

export function getOperatorRoles(subject: string): string[] {
  return OPERATOR_ROLES[subject] ?? ['Access Requester'];
}

export function canPerform(subject: string, perm: PermissionKey): boolean {
  const roles = getOperatorRoles(subject);
  return roles.some((role) => (ROLE_PERMISSIONS[role] ?? []).includes(perm));
}

export function permissionDeniedReason(subject: string, perm: PermissionKey): string {
  return `Restricted for ${subject} (${getOperatorRoles(subject).join(', ')}) — requires "${perm}"`;
}
