import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Database,
  KeyRound,
  Lock,
  RefreshCw,
  Send,
  ShieldCheck,
  Terminal,
  Unlock,
  X,
} from 'lucide-react';
import { apiFetch } from '../api';

type IntegrationsStatus = {
  persistence: {
    mode: string;
    postgresConfigured: boolean;
    postgresConnected: boolean;
    postgresError: string | null;
    stateFilePath: string;
    wormAuditPath: string;
    s3WormConfigured: boolean;
    redisConfigured: boolean;
  };
  wormDisk: {
    exists: boolean;
    valid: boolean;
    totalLines: number;
    brokenAt: number | null;
    headHash: string;
    sealMatches: boolean;
  };
  auth: {
    passwordHashing: string;
    bootstrapClaimed: boolean;
    jwtSecretConfigured: boolean;
    totpEnrolledUsers: number;
    adminTotpEnabled: boolean;
    webauthnKeys: number;
    lockedAccounts: number;
    ssoConfigured: boolean;
  };
  vault: {
    encryption: string;
    masterKeyConfigured: boolean;
    hashiCorpVaultConfigured: boolean;
    sealedEnvelopes: number;
  };
  proxy: {
    engine: string;
    probeMethod: string;
    activeWsSessions: number;
  };
  siem: {
    configured: boolean;
    mode: string;
    endpoint: string;
    queuedCount: number;
    deliveredCount: number;
    failedCount: number;
    lastSync: string;
    lastError: string | null;
  };
  itsmConfigured: boolean;
};

type LockedAccount = { username: string; lockedUntil: string; failures: number };

export function AccountSecurityModal({
  open,
  operator,
  onClose,
  onNotify,
}: {
  open: boolean;
  operator: string;
  onClose: () => void;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [tab, setTab] = useState<'readiness' | 'mfa' | 'password'>('readiness');
  const [status, setStatus] = useState<IntegrationsStatus | null>(null);
  const [locked, setLocked] = useState<LockedAccount[]>([]);
  const [loading, setLoading] = useState(false);

  // Password change state
  const [currentPass, setCurrentPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [confirmPass, setConfirmPass] = useState('');
  const [pwBusy, setPwBusy] = useState(false);

  // TOTP enroll state
  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [totpUri, setTotpUri] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [totpBusy, setTotpBusy] = useState(false);

  // ITSM test state
  const [ticketInput, setTicketInput] = useState('CHG-2027-1042');
  const [itsmResult, setItsmResult] = useState<string | null>(null);

  async function refreshStatus() {
    setLoading(true);
    try {
      const [s, me] = await Promise.all([
        apiFetch<IntegrationsStatus>('/api/v1/integrations/status'),
        apiFetch<{ totpEnabled?: boolean }>('/api/v1/auth/me').catch(() => ({ totpEnabled: false })),
      ]);
      setStatus(s);
      setTotpEnabled(Boolean(me.totpEnabled));
      const lockedList = await apiFetch<LockedAccount[]>('/api/v1/auth/locked').catch(() => []);
      setLocked(lockedList);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to load security status', 'error');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (open) void refreshStatus();
  }, [open]);

  if (!open) return null;

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    if (newPass !== confirmPass) {
      onNotify('New passphrases do not match.', 'error');
      return;
    }
    setPwBusy(true);
    try {
      await apiFetch('/api/v1/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassphrase: currentPass, newPassphrase: newPass }),
      });
      setCurrentPass('');
      setNewPass('');
      setConfirmPass('');
      onNotify('Account passphrase rotated using salted scrypt.', 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Password change failed', 'error');
    } finally {
      setPwBusy(false);
    }
  }

  async function handleStartTotpEnroll() {
    setTotpBusy(true);
    try {
      const res = await apiFetch<{ secret: string; otpauthUri: string }>('/api/v1/auth/mfa/totp/enroll', {
        method: 'POST',
      });
      setTotpSecret(res.secret);
      setTotpUri(res.otpauthUri);
      setTotpCode('');
      onNotify('TOTP secret generated. Scan or enter it in your authenticator app, then confirm.', 'info');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to start TOTP enrollment', 'error');
    } finally {
      setTotpBusy(false);
    }
  }

  async function handleConfirmTotp() {
    setTotpBusy(true);
    try {
      await apiFetch('/api/v1/auth/mfa/totp/confirm', {
        method: 'POST',
        body: JSON.stringify({ code: totpCode.trim() }),
      });
      setTotpEnabled(true);
      setTotpSecret(null);
      setTotpUri(null);
      setTotpCode('');
      onNotify('RFC 6238 TOTP MFA is now enforced on your account.', 'success');
      await refreshStatus();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'TOTP verification failed', 'error');
    } finally {
      setTotpBusy(false);
    }
  }

  async function handleFlushSiem() {
    try {
      const res = await apiFetch<{ ok: boolean; flushed: number; remaining: number; error?: string }>(
        '/api/v1/integrations/siem/flush',
        { method: 'POST' },
      );
      if (res.ok) {
        onNotify(`SIEM flushed ${res.flushed} event(s). Remaining queue: ${res.remaining}.`, 'success');
      } else {
        onNotify(res.error ?? 'SIEM endpoint not configured.', 'info');
      }
      await refreshStatus();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'SIEM flush failed', 'error');
    }
  }

  async function handleVerifyItsm() {
    try {
      const res = await apiFetch<{ verified: boolean; status: string; detail: string }>(
        '/api/v1/integrations/itsm/verify',
        { method: 'POST', body: JSON.stringify({ ticketId: ticketInput }) },
      );
      setItsmResult(`${res.status} — ${res.detail}`);
    } catch (err) {
      setItsmResult(err instanceof Error ? err.message : 'ITSM check failed');
    }
  }

  async function handleUnlock(username: string) {
    try {
      await apiFetch('/api/v1/auth/unlock', {
        method: 'POST',
        body: JSON.stringify({ username }),
      });
      onNotify(`Unlocked account "${username}".`, 'success');
      await refreshStatus();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unlock failed', 'error');
    }
  }

  const badge = (ok: boolean, yesLabel: string, noLabel: string) => (
    <span
      className={`text-xs font-mono px-2 py-0.5 rounded border whitespace-nowrap ${
        ok
          ? 'bg-emerald-500/15 border-emerald-400/45 text-emerald-300'
          : 'bg-amber-500/15 border-amber-400/45 text-amber-200'
      }`}
    >
      {ok ? yesLabel : noLabel}
    </span>
  );

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="security-modal-title"
    >
      <div className="w-full max-w-3xl max-h-[88vh] bg-[#09275c] border border-[#2963bf] rounded-2xl shadow-2xl flex flex-col overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1f55ad] bg-[#072354] flex items-center justify-between gap-3">
          <div>
            <h2 id="security-modal-title" className="text-lg font-bold text-white flex items-center gap-2">
              <ShieldCheck size={20} className="text-sky-300" />
              Account Security &amp; Production Controls
            </h2>
            <p className="text-xs text-sky-200/80 mt-0.5">
              Signed in as <strong className="font-mono text-white">{operator}</strong> · Live backend security &amp; integration readiness
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-2 rounded-lg text-sky-200 hover:text-white hover:bg-[#134291] cursor-pointer"
            aria-label="Close security modal"
          >
            <X size={18} />
          </button>
        </div>

        <div className="px-6 pt-3 border-b border-[#1f55ad] bg-[#082457] flex items-center gap-2">
          {([
            ['readiness', 'Production Readiness'],
            ['mfa', 'MFA & Lockouts'],
            ['password', 'Rotate Passphrase'],
          ] as const).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`px-3.5 py-2 text-sm font-medium border-b-2 transition-colors cursor-pointer ${
                tab === id
                  ? 'border-sky-300 text-white'
                  : 'border-transparent text-sky-200/75 hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-4 text-sm">
          {tab === 'readiness' && (
            <>
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono text-sky-200/80">
                  Live backend engines (items 1–5)
                </span>
                <button
                  type="button"
                  onClick={() => void refreshStatus()}
                  disabled={loading}
                  className="px-3 py-1.5 text-xs font-medium bg-[#134291] hover:bg-[#1a52b0] border border-[#2e69c7] text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
                  Refresh Status
                </button>
              </div>

              {status && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {/* 1. Storage & WORM */}
                  <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white flex items-center gap-1.5">
                        <Database size={15} className="text-sky-300" /> Storage &amp; WORM
                      </span>
                      {badge(status.wormDisk.valid, 'Chain Valid', 'Warning')}
                    </div>
                    <div className="text-xs text-sky-100/85 space-y-1">
                      <div>Mode: <strong className="font-mono text-white">{status.persistence.mode}</strong></div>
                      <div>WORM Ledger: <strong className="font-mono text-white">{status.wormDisk.totalLines} events</strong> (seal {status.wormDisk.sealMatches ? 'OK' : 'WARN'})</div>
                      <div>PostgreSQL: {status.persistence.postgresConnected ? 'Connected' : status.persistence.postgresConfigured ? 'Fallback file' : 'Atomic file active'}</div>
                      <div>Redis / S3 Lock: {status.persistence.redisConfigured ? 'Redis set' : 'Local'} · {status.persistence.s3WormConfigured ? 'S3 set' : 'Disk WORM'}</div>
                    </div>
                  </div>

                  {/* 2. Auth, Crypto & MFA */}
                  <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white flex items-center gap-1.5">
                        <KeyRound size={15} className="text-yellow-300" /> Auth &amp; MFA
                      </span>
                      {badge(status.auth.bootstrapClaimed, 'Claimed', 'Setup Needed')}
                    </div>
                    <div className="text-xs text-sky-100/85 space-y-1">
                      <div>Hashing: <strong className="font-mono text-white">scrypt (salted)</strong></div>
                      <div>TOTP Enrolled: <strong className="font-mono text-white">{status.auth.totpEnrolledUsers}</strong> · FIDO2 Keys: <strong className="font-mono text-white">{status.auth.webauthnKeys}</strong></div>
                      <div>JWT Env Secret: {status.auth.jwtSecretConfigured ? 'Configured' : 'Runtime random key'}</div>
                      <div>OIDC / SSO: {status.auth.ssoConfigured ? 'Configured' : 'Env pending'} · Locked: {status.auth.lockedAccounts}</div>
                    </div>
                  </div>

                  {/* 3. Vault & KMS */}
                  <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white flex items-center gap-1.5">
                        <Lock size={15} className="text-emerald-300" /> Vault &amp; Encryption
                      </span>
                      {badge(true, 'AES-256-GCM', 'Off')}
                    </div>
                    <div className="text-xs text-sky-100/85 space-y-1">
                      <div>Envelopes Sealed: <strong className="font-mono text-white">{status.vault.sealedEnvelopes}</strong></div>
                      <div>Master KEK: {status.vault.masterKeyConfigured ? 'VAULT_MASTER_KEY env' : 'Runtime KEK'}</div>
                      <div>HashiCorp Vault: {status.vault.hashiCorpVaultConfigured ? 'Connected' : 'Optional (env)'}</div>
                    </div>
                  </div>

                  {/* 4. Jump Proxy Engine */}
                  <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white flex items-center gap-1.5">
                        <Terminal size={15} className="text-cyan-300" /> Live SSH Proxy
                      </span>
                      {badge(true, 'ssh2 + ws Ready', 'Off')}
                    </div>
                    <div className="text-xs text-sky-100/85 space-y-1">
                      <div>Endpoint: <strong className="font-mono text-white">/api/v1/proxy/ws</strong></div>
                      <div>Probes: <strong className="font-mono text-white">{status.proxy.probeMethod}</strong></div>
                      <div>Active Live Sockets: <strong className="font-mono text-white">{status.proxy.activeWsSessions}</strong></div>
                    </div>
                  </div>
                </div>
              )}

              {/* 5. SIEM & ITSM Live Dispatch */}
              {status && (
                <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-white">SIEM Forwarding &amp; ITSM Verification</span>
                    <button
                      type="button"
                      onClick={() => void handleFlushSiem()}
                      className="px-3 py-1.5 text-xs font-semibold bg-sky-500 hover:bg-sky-400 text-[#051d47] rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <Send size={13} /> Flush SIEM Queue ({status.siem.queuedCount})
                    </button>
                  </div>
                  <div className="text-xs text-sky-100/85">
                    SIEM mode: <strong className="font-mono text-white">{status.siem.mode}</strong> · Delivered: <strong className="font-mono text-white">{status.siem.deliveredCount}</strong>
                    {status.siem.lastError ? <span className="text-amber-300"> · {status.siem.lastError}</span> : null}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <input
                      type="text"
                      value={ticketInput}
                      onChange={(e) => setTicketInput(e.target.value)}
                      placeholder="CHG-2027-1042"
                      className="rounded-lg bg-[#061d47] border border-[#2963bf] px-3 py-1.5 text-xs font-mono text-white"
                    />
                    <button
                      type="button"
                      onClick={() => void handleVerifyItsm()}
                      className="px-3 py-1.5 text-xs font-medium bg-[#134291] hover:bg-[#1a52b0] border border-[#2e69c7] text-white rounded-lg cursor-pointer"
                    >
                      Verify Ticket
                    </button>
                    {itsmResult && <span className="text-xs text-sky-200">{itsmResult}</span>}
                  </div>
                </div>
              )}
            </>
          )}

          {tab === 'mfa' && (
            <div className="space-y-4">
              <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <h3 className="font-semibold text-white">RFC 6238 Authenticator App (TOTP)</h3>
                    <p className="text-xs text-sky-200/80 mt-0.5">
                      Real HMAC-SHA1 verification with replay protection across Google / Microsoft Authenticator or Authy.
                    </p>
                  </div>
                  {badge(totpEnabled, 'Enforced', 'Not Enrolled')}
                </div>

                {!totpSecret ? (
                  <button
                    type="button"
                    disabled={totpBusy}
                    onClick={() => void handleStartTotpEnroll()}
                    className="px-4 py-2 text-sm font-semibold bg-sky-500 hover:bg-sky-400 text-[#051d47] rounded-lg cursor-pointer"
                  >
                    {totpEnabled ? 'Rotate TOTP Secret' : 'Enroll Authenticator App'}
                  </button>
                ) : (
                  <div className="space-y-3 rounded-lg bg-[#061d47] border border-[#2963bf] p-4">
                    <div className="text-xs text-sky-200">
                      Add this secret key manually in your authenticator app:
                    </div>
                    <div className="font-mono text-base font-bold text-yellow-300 select-all break-all">
                      {totpSecret}
                    </div>
                    {totpUri && (
                      <div className="text-[11px] font-mono text-sky-200/75 break-all">
                        {totpUri}
                      </div>
                    )}
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <input
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        placeholder="6-digit code"
                        className="w-40 rounded-lg bg-[#09275c] border border-[#2e69c7] px-3 py-2 font-mono text-base text-white tracking-widest"
                      />
                      <button
                        type="button"
                        disabled={totpBusy || totpCode.length !== 6}
                        onClick={() => void handleConfirmTotp()}
                        className="px-4 py-2 text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                      >
                        <CheckCircle2 size={15} /> Verify &amp; Activate
                      </button>
                    </div>
                  </div>
                )}
              </div>

              <div className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-4 space-y-2.5">
                <h3 className="font-semibold text-white">Brute-Force Locked Accounts</h3>
                {locked.length === 0 ? (
                  <p className="text-xs text-sky-200/75">No accounts are currently locked out.</p>
                ) : (
                  <div className="space-y-2">
                    {locked.map((acc) => (
                      <div
                        key={acc.username}
                        className="flex items-center justify-between rounded-lg bg-[#061d47] border border-[#2963bf] px-3 py-2 text-xs"
                      >
                        <div>
                          <span className="font-mono font-semibold text-white">{acc.username}</span>
                          <span className="text-sky-200/75 ml-2">{acc.failures} failed attempts</span>
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleUnlock(acc.username)}
                          className="px-2.5 py-1 rounded bg-sky-500/20 border border-sky-300/40 text-sky-100 hover:bg-sky-500/30 inline-flex items-center gap-1 cursor-pointer"
                        >
                          <Unlock size={12} /> Unlock
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'password' && (
            <form onSubmit={handleChangePassword} className="rounded-xl bg-[#0b2e6b] border border-[#2258ad] p-5 space-y-3.5 max-w-md">
              <p className="text-xs text-sky-200/80">
                Requires at least 12 characters with uppercase, lowercase, digit, and special character. Stored via salted <code className="font-mono text-white">scrypt</code>.
              </p>
              <div>
                <label className="block text-xs font-semibold text-sky-100 mb-1">Current Passphrase</label>
                <input
                  type="password"
                  required
                  value={currentPass}
                  onChange={(e) => setCurrentPass(e.target.value)}
                  className="w-full rounded-lg bg-[#061d47] border border-[#2963bf] px-3 py-2 text-sm font-mono text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-sky-100 mb-1">New Strong Passphrase</label>
                <input
                  type="password"
                  required
                  value={newPass}
                  onChange={(e) => setNewPass(e.target.value)}
                  className="w-full rounded-lg bg-[#061d47] border border-[#2963bf] px-3 py-2 text-sm font-mono text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-sky-100 mb-1">Confirm New Passphrase</label>
                <input
                  type="password"
                  required
                  value={confirmPass}
                  onChange={(e) => setConfirmPass(e.target.value)}
                  className="w-full rounded-lg bg-[#061d47] border border-[#2963bf] px-3 py-2 text-sm font-mono text-white"
                />
              </div>
              <button
                type="submit"
                disabled={pwBusy}
                className="px-4 py-2 text-sm font-semibold bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-[#051d47] rounded-lg cursor-pointer"
              >
                {pwBusy ? 'Rotating...' : 'Rotate Passphrase'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
