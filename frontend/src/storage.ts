const BACKUP_KEY = 'bank-pam-state-backup-v4';
const ACK_ALERTS_KEY = 'bank-pam-ack-alerts-v2';

export type StoredBackup = {
  version: number;
  revision: number;
  updatedAt: string;
  assets: unknown[];
  users: unknown[];
  vaultItems: unknown[];
  accessRequests: unknown[];
  sessions: unknown[];
  riskBehaviors: unknown[];
  vendors: unknown[];
  networkChanges: unknown[];
  containmentLog: unknown[];
  auditLog: unknown[];
  databaseActivities?: unknown[];
  recurringSchedules?: unknown[];
  infraConnectors?: unknown[];
  gatewayNodes?: unknown[];
};

export function loadLocalBackup(): StoredBackup | null {
  try {
    const raw = window.localStorage.getItem(BACKUP_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredBackup;
    if (!parsed || typeof parsed !== 'object' || parsed.version !== 2) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function saveLocalBackup(snapshot: StoredBackup): void {
  try {
    window.localStorage.setItem(BACKUP_KEY, JSON.stringify(snapshot));
  } catch {
    // ignore storage quota errors
  }
}

export function clearLocalBackup(): void {
  try {
    window.localStorage.removeItem(BACKUP_KEY);
  } catch {
    // ignore
  }
}

export function loadAckedAlerts(): Set<string> {
  try {
    const raw = window.localStorage.getItem(ACK_ALERTS_KEY);
    if (!raw) return new Set();
    const list = JSON.parse(raw);
    return Array.isArray(list) ? new Set(list.filter((x) => typeof x === 'string')) : new Set();
  } catch {
    return new Set();
  }
}

export function saveAckedAlerts(ids: Set<string>): void {
  try {
    window.localStorage.setItem(ACK_ALERTS_KEY, JSON.stringify(Array.from(ids)));
  } catch {
    // ignore
  }
}
