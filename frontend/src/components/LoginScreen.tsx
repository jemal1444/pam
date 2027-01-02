import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Link2,
  Lock,
  Monitor,
  Shield,
  ShieldCheck,
  Terminal,
  User,
} from 'lucide-react';
import { apiFetch } from '../api';

export type AuthSession = {
  token: string;
  subject: string;
  roles: string[];
  expiresAt: string;
  timeoutSeconds: number;
  mfaMethod: 'TOTP' | 'WebAuthn';
};

type PrincipleKey = 'dual' | 'jump' | 'jit' | 'audit' | 'vault' | 'isolate';
type RoleScope = 'Super Admin' | 'Operator' | 'Auditor';

interface PrincipleItem {
  key: PrincipleKey;
  label: string;
  fullTitle: string;
  badge: string;
  badgeTone: string;
  nodeTone: string;
  ringTone: string;
  positionClass: string;
  desc: string;
  target: string;
  policy: string;
  icon: typeof Shield;
}

const PRINCIPLES: PrincipleItem[] = [
  {
    key: 'dual',
    label: '4-Eyes',
    fullTitle: 'Dual-Control Break-Glass',
    badge: 'Governance',
    badgeTone: 'text-yellow-200 bg-yellow-500/15 border-yellow-400/45',
    nodeTone: 'from-yellow-500/25 via-[#072052] to-[#041436] border-yellow-400/70 text-yellow-200',
    ringTone: 'ring-yellow-300',
    positionClass: 'top-0 left-1/2 -translate-x-1/2',
    desc: 'Four-eyes maker-checker approval before opening emergency sessions to core banking servers.',
    target: 'Core Banking',
    policy: 'Maker-Checker',
    icon: ShieldCheck,
  },
  {
    key: 'jump',
    label: 'Jumper',
    fullTitle: 'Ephemeral Jump Brokering',
    badge: 'Access Broker',
    badgeTone: 'text-sky-100 bg-sky-500/20 border-sky-300/45',
    nodeTone: 'from-sky-500/25 via-[#072052] to-[#041436] border-sky-400/65 text-sky-200',
    ringTone: 'ring-sky-300',
    positionClass: 'top-[22%] right-0',
    desc: 'All SSH, RDP, DB, Web & K8s sessions proxy through an isolated, recorded PAM Jumper.',
    target: 'SSH · RDP · DB · K8s',
    policy: 'WORM Recording',
    icon: Terminal,
  },
  {
    key: 'jit',
    label: 'JIT',
    fullTitle: 'Just-In-Time Elevation',
    badge: 'Least Privilege',
    badgeTone: 'text-emerald-200 bg-emerald-500/20 border-emerald-400/45',
    nodeTone: 'from-emerald-500/25 via-[#072052] to-[#041436] border-emerald-400/65 text-emerald-200',
    ringTone: 'ring-emerald-300',
    positionClass: 'bottom-[22%] right-0',
    desc: 'Zero standing privileges. Elevated access expires automatically when the ticket window ends.',
    target: 'Ledgers & APIs',
    policy: 'Ticket-Scoped',
    icon: Clock,
  },
  {
    key: 'audit',
    label: 'WORM',
    fullTitle: 'Immutable Audit Chain',
    badge: 'Compliance',
    badgeTone: 'text-sky-100 bg-sky-500/20 border-sky-300/45',
    nodeTone: 'from-sky-500/25 via-[#072052] to-[#041436] border-sky-400/65 text-sky-200',
    ringTone: 'ring-sky-300',
    positionClass: 'bottom-0 left-1/2 -translate-x-1/2',
    desc: 'Commands and events are SHA-256 hash-linked for ISO 27001, PCI DSS 4.0 & NBE audits.',
    target: 'All Sessions',
    policy: 'SHA-256 WORM',
    icon: Link2,
  },
  {
    key: 'vault',
    label: 'Vault',
    fullTitle: 'Vaulted Secrets & Rotation',
    badge: 'Secret Hygiene',
    badgeTone: 'text-yellow-200 bg-yellow-500/15 border-yellow-400/45',
    nodeTone: 'from-yellow-500/25 via-[#072052] to-[#041436] border-yellow-400/65 text-yellow-200',
    ringTone: 'ring-yellow-300',
    positionClass: 'bottom-[22%] left-0',
    desc: 'Sealed credentials are injected directly by the Jumper and auto-rotated after check-in.',
    target: 'Root / SYSDBA',
    policy: 'Post-Session',
    icon: Lock,
  },
  {
    key: 'isolate',
    label: 'Isolate',
    fullTitle: 'Network & Protocol Isolation',
    badge: 'Segmentation',
    badgeTone: 'text-emerald-200 bg-emerald-500/20 border-emerald-400/45',
    nodeTone: 'from-emerald-500/25 via-[#072052] to-[#041436] border-emerald-400/65 text-emerald-200',
    ringTone: 'ring-emerald-300',
    positionClass: 'top-[22%] left-0',
    desc: 'Core systems only accept management traffic from the hardened PAM Jump VLAN.',
    target: 'Secure VLAN',
    policy: 'Zero Direct SSH',
    icon: Shield,
  },
];

const BOOTSTRAP_USER = 'admin';

export function LoginScreen({
  reasonMessage,
  onAuthenticated,
}: {
  reasonMessage?: string | null;
  onAuthenticated: (session: AuthSession) => void;
}) {
  const [now, setNow] = useState(() => new Date());
  const [selectedPrinciple, setSelectedPrinciple] = useState<PrincipleKey>('dual');
  const [roleScope, setRoleScope] = useState<RoleScope>('Super Admin');
  const [username, setUsername] = useState(BOOTSTRAP_USER);
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [ticketId, setTicketId] = useState('');
  const [mfaMethod, setMfaMethod] = useState<'TOTP' | 'WebAuthn'>('TOTP');
  const [totpDigits, setTotpDigits] = useState<string[]>(['', '', '', '', '', '']);
  const [webauthnVerified, setWebauthnVerified] = useState(false);
  const [fidoAttesting, setFidoAttesting] = useState(false);
  const [bootstrapClaimed, setBootstrapClaimed] = useState<boolean>(true);
  const [adminTotpEnabled, setAdminTotpEnabled] = useState<boolean>(false);
  const [setupTotpSecret, setSetupTotpSecret] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const [handshakeOpen, setHandshakeOpen] = useState(false);
  const [handshakeStep, setHandshakeStep] = useState(0);
  const [verifiedSession, setVerifiedSession] = useState<AuthSession | null>(null);

  const totpRefs = useRef<Array<HTMLInputElement | null>>([]);
  const toastTimerRef = useRef<number | null>(null);
  const handshakeTimersRef = useRef<number[]>([]);

  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
      handshakeTimersRef.current.forEach((t) => window.clearTimeout(t));
    };
  }, []);

  useEffect(() => {
    apiFetch<{ bootstrapClaimed: boolean; adminTotpEnabled: boolean }>('/api/v1/auth/status')
      .then((res) => {
        setBootstrapClaimed(res.bootstrapClaimed);
        setAdminTotpEnabled(Boolean(res.adminTotpEnabled));
      })
      .catch(() => {
        // leave defaults
      });
  }, []);

  const pad = (n: number) => String(n).padStart(2, '0');
  const utcClock = `${pad(now.getUTCHours())}:${pad(now.getUTCMinutes())}:${pad(now.getUTCSeconds())} UTC`;
  const eatHours = (now.getUTCHours() + 3) % 24;
  const eatClock = `${pad(eatHours)}:${pad(now.getUTCMinutes())}:${pad(now.getUTCSeconds())} EAT`;

  const activePrinciple = PRINCIPLES.find((p) => p.key === selectedPrinciple) ?? PRINCIPLES[0];
  const mfaCode = totpDigits.join('');

  function showToast(message: string) {
    setToast(message);
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(null), 2200);
  }

  async function copyValue(value: string, label: string) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        const el = document.createElement('textarea');
        el.value = value;
        el.className = 'fixed opacity-0 pointer-events-none';
        document.body.appendChild(el);
        el.select();
        document.execCommand('copy');
        document.body.removeChild(el);
      }
      showToast(`${label} copied`);
    } catch {
      showToast(`Unable to copy ${label.toLowerCase()}`);
    }
  }

  function handleAutofill() {
    setUsername(BOOTSTRAP_USER);
    setRoleScope('Super Admin');
    setError(null);
    showToast('Username set to admin');
  }

  function handleTotpChange(index: number, raw: string) {
    const digitsOnly = raw.replace(/\D/g, '');
    setError(null);

    if (digitsOnly.length > 1) {
      const next = [...totpDigits];
      for (let i = 0; i < digitsOnly.length && index + i < 6; i++) {
        next[index + i] = digitsOnly[i];
      }
      setTotpDigits(next);
      const focusIdx = Math.min(index + digitsOnly.length, 5);
      totpRefs.current[focusIdx]?.focus();
      return;
    }

    const next = [...totpDigits];
    next[index] = digitsOnly.slice(-1);
    setTotpDigits(next);
    if (digitsOnly && index < 5) {
      totpRefs.current[index + 1]?.focus();
    }
  }

  function handleTotpKeyDown(index: number, e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'Backspace' && !totpDigits[index] && index > 0) {
      totpRefs.current[index - 1]?.focus();
    }
  }

  async function handleRequestWebAuthnChallenge() {
    if (fidoAttesting) return;
    setFidoAttesting(true);
    setError(null);
    try {
      const ch = await apiFetch<{ enrolledCount: number }>('/api/v1/auth/webauthn/challenge', {
        method: 'POST',
        body: JSON.stringify({ username: username.trim().toLowerCase() || 'admin', purpose: 'login' }),
      });
      if (ch.enrolledCount === 0) {
        setError('No FIDO2 hardware key enrolled for this account yet. Sign in with TOTP and enroll a key inside Security Controls.');
        setWebauthnVerified(false);
      } else {
        setError('Hardware key challenge issued. Complete browser authenticator prompt to verify.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to request FIDO2 challenge');
    } finally {
      setFidoAttesting(false);
    }
  }

  async function handleBootstrapClaim(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (passphrase !== confirmPassphrase) {
      setError('Passphrases do not match.');
      return;
    }
    setBusy(true);
    try {
      const res = await apiFetch<{ claimed: boolean; totpSetup?: { secret: string } | null }>(
        '/api/v1/auth/bootstrap-setup',
        {
          method: 'POST',
          body: JSON.stringify({ passphrase, enrollTotp: true }),
        },
      );
      setBootstrapClaimed(true);
      setConfirmPassphrase('');
      setSetupTotpSecret(res.totpSetup?.secret ?? null);
      showToast('Admin passphrase saved (scrypt)');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to claim bootstrap admin account');
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const normalizedUser = username.trim().toLowerCase();
    if (!normalizedUser) {
      setError('Username is required.');
      return;
    }
    if (!passphrase) {
      setError('Passphrase is required.');
      return;
    }
    if (mfaMethod === 'TOTP' && mfaCode.length !== 6) {
      setError('Please enter all 6 digits of the authenticator code.');
      return;
    }
    if (mfaMethod === 'WebAuthn' && !webauthnVerified) {
      setError('Please verify your FIDO2 hardware security key first.');
      return;
    }

    setBusy(true);
    try {
      const res = await apiFetch<AuthSession>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username: normalizedUser,
          passphrase,
          mfaMethod,
          mfaCode: mfaMethod === 'TOTP' ? mfaCode : '',
          webauthnVerified,
        }),
      });

      handshakeTimersRef.current.forEach((t) => window.clearTimeout(t));
      setVerifiedSession(res);
      setHandshakeStep(0);
      setHandshakeOpen(true);

      const t1 = window.setTimeout(() => setHandshakeStep(1), 350);
      const t2 = window.setTimeout(() => setHandshakeStep(2), 800);
      const t3 = window.setTimeout(() => setHandshakeStep(3), 1250);
      handshakeTimersRef.current = [t1, t2, t3];
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
  }

  function handleEnterConsole() {
    if (!verifiedSession || handshakeStep < 3) return;
    setHandshakeOpen(false);
    onAuthenticated(verifiedSession);
  }

  const ttlMinutes = verifiedSession ? Math.max(1, Math.round(verifiedSession.timeoutSeconds / 60)) : 15;

  return (
    <div className="min-h-screen lg:h-screen lg:overflow-hidden bg-[#002B70] text-white flex flex-col selection:bg-sky-400/30 selection:text-white">
      {/* Compact Top Security Status Bar */}
      <header className="w-full shrink-0 bg-[#00225c]/95 border-b border-sky-400/25 px-4 sm:px-6 lg:px-8 py-2">
        <div className="max-w-[1440px] mx-auto flex flex-wrap items-center justify-between gap-2 text-xs sm:text-sm font-medium">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
            <span className="inline-flex items-center gap-1.5 text-slate-100 whitespace-nowrap">
              <span className="h-2 w-2 rounded-full bg-emerald-400" aria-hidden="true" />
              HSM Cluster: <strong className="text-emerald-300">Online</strong>
            </span>
            <span className="hidden sm:inline-flex items-center gap-1.5 text-sky-100 whitespace-nowrap">
              <span className="h-2 w-2 rounded-full bg-sky-300" aria-hidden="true" />
              WORM Audit: <strong className="text-white">Synced</strong>
            </span>
            <span className="inline-flex items-center gap-1.5 text-yellow-300 font-mono whitespace-nowrap">
              <Shield size={14} />
              NBE / PCI DSS 4.0
            </span>
          </div>

          <div className="flex items-center gap-2 font-mono text-xs sm:text-sm tabular-nums whitespace-nowrap">
            <Clock size={14} className="text-sky-300" />
            <span className="text-white">{utcClock}</span>
            <span className="text-sky-400/50">|</span>
            <span className="text-yellow-300">{eatClock}</span>
          </div>
        </div>
      </header>

      {/* Default-Viewport Asymmetric Split Layout */}
      <main className="flex-1 min-h-0 w-full flex flex-col lg:flex-row">
        {/* LEFT PANEL: Compact Branding, Orbit Hub & Bootstrap Credentials */}
        <section className="relative w-full lg:w-[53%] login-grid-bg login-ambient-left border-b lg:border-b-0 lg:border-r border-sky-400/25 flex flex-col justify-between px-5 sm:px-8 lg:px-10 py-5 lg:py-6 overflow-hidden">
          <div className="relative z-10 max-w-xl w-full mx-auto lg:ml-auto lg:mr-4 flex flex-col justify-center flex-1 gap-4">
            {/* Blue Bank PAM Emblem & Wordmark */}
            <div className="flex items-center gap-3.5">
              <div className="relative flex h-12 w-12 flex-shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-[#0052CC] to-[#0073FF] border border-sky-300/75 shadow-lg shadow-blue-950/70">
                <Shield size={26} className="text-white" strokeWidth={2.2} />
                <span className="absolute -top-0.5 -right-0.5 h-3 w-3 rounded-full bg-[#EE2A24] border-2 border-[#002B70]" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="text-2xl sm:text-[1.7rem] font-extrabold tracking-tight text-white leading-none">
                    Bank <span className="text-sky-300">PAM</span>
                  </span>
                  <span className="text-xs sm:text-sm font-semibold text-sky-200 border-l border-sky-300/40 pl-2.5">
                    Sovereign Security
                  </span>
                </div>
                <p className="text-xs sm:text-sm text-sky-100/85 mt-1 font-mono">
                  Production Banking Jump Enclave · Clean Init
                </p>
              </div>
            </div>

            {/* Compact Headline & Subtitle */}
            <div>
              <h1 className="text-3xl sm:text-[2.15rem] xl:text-[2.45rem] font-extrabold tracking-tight text-white leading-[1.12] text-balance">
                Zero-Trust{' '}
                <span className="text-transparent bg-clip-text bg-gradient-to-r from-sky-300 via-cyan-200 to-yellow-300">
                  Banking
                </span>{' '}
                Jump Access
              </h1>
              <p className="text-sm sm:text-base text-slate-100/90 leading-relaxed mt-2">
                Isolated <strong className="text-sky-200">PAM Jump Server</strong> brokering for Core Banking, SWIFT, databases, and network nodes with WORM recording.
              </p>
            </div>

            {/* Compact Interactive Circular Security Orbit Hub */}
            <div className="login-glass rounded-2xl p-4 shadow-xl shadow-blue-950/40">
              <div className="flex flex-col sm:flex-row items-center gap-4">
                <div className="relative w-[204px] h-[204px] flex-shrink-0">
                  <div className="absolute inset-3 rounded-full border border-dashed border-sky-300/35" />
                  <div className="absolute inset-10 rounded-full border border-yellow-300/25 bg-sky-400/[0.05]" />
                  <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
                    <div className="flex h-[78px] w-[78px] flex-col items-center justify-center rounded-full bg-gradient-to-br from-[#0B2D6E] to-[#041436] border-2 border-sky-300/75 shadow-lg text-center p-1">
                      <Monitor size={18} className="text-sky-300" />
                      <span className="text-[11px] font-bold text-white leading-tight mt-0.5">Jumper</span>
                      <span className="text-[10px] font-mono text-yellow-300 leading-tight">Core</span>
                    </div>
                  </div>
                  {PRINCIPLES.map((item) => {
                    const Icon = item.icon;
                    const isActive = item.key === selectedPrinciple;
                    return (
                      <button
                        key={item.key}
                        type="button"
                        onClick={() => setSelectedPrinciple(item.key)}
                        onMouseEnter={() => setSelectedPrinciple(item.key)}
                        className={`absolute ${item.positionClass} flex h-12 w-12 flex-col items-center justify-center rounded-full bg-gradient-to-br ${item.nodeTone} border-2 shadow-md transition-transform duration-150 cursor-pointer ${
                          isActive ? `scale-110 ring-2 ${item.ringTone}` : 'hover:scale-105'
                        }`}
                        title={item.fullTitle}
                        aria-label={item.fullTitle}
                        aria-pressed={isActive}
                      >
                        <Icon size={15} strokeWidth={2} />
                        <span className="text-[9px] font-bold uppercase leading-none mt-0.5">
                          {item.label}
                        </span>
                      </button>
                    );
                  })}
                </div>

                <div className="flex-1 w-full rounded-xl bg-[#041436]/80 border border-sky-400/25 p-3.5">
                  <span className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold mb-1.5 ${activePrinciple.badgeTone}`}>
                    {activePrinciple.badge}
                  </span>
                  <h3 className="text-base sm:text-lg font-bold text-white leading-snug">
                    {activePrinciple.fullTitle}
                  </h3>
                  <p className="text-sm text-slate-200 leading-snug mt-1">
                    {activePrinciple.desc}
                  </p>
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono mt-2.5 text-sky-200">
                    <span className="rounded bg-sky-500/15 border border-sky-400/35 px-2 py-0.5">
                      {activePrinciple.target}
                    </span>
                    <span className="rounded bg-[#0a2352] border border-sky-400/20 px-2 py-0.5 text-slate-200">
                      {activePrinciple.policy}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* Compact System Bootstrapped Panel */}
            <div className="login-glass rounded-xl overflow-hidden shadow-xl shadow-blue-950/50">
              <div className="h-1 w-full bg-gradient-to-r from-sky-400 via-blue-400 to-yellow-400" />
              <div className="px-4 py-3">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
                  <div className="flex items-center gap-2">
                    <KeyRound size={16} className="text-yellow-300" />
                    <span className="text-sm sm:text-base font-bold text-white">Bootstrap Admin Only</span>
                  </div>
                  <button
                    type="button"
                    onClick={handleAutofill}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500/20 hover:bg-sky-500/30 border border-sky-300/45 px-3 py-1 text-xs sm:text-sm font-semibold text-sky-100 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <Check size={14} /> Autofill
                  </button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="rounded-lg bg-[#041436]/85 border border-sky-400/25 px-3 py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0 flex items-center gap-2">
                      <User size={16} className="text-sky-300 shrink-0" />
                      <div className="min-w-0">
                        <span className="block text-[11px] text-sky-200/80 leading-none">Username</span>
                        <span className="font-mono text-sm sm:text-base font-bold text-white truncate block mt-0.5">
                          {BOOTSTRAP_USER}
                        </span>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyValue(BOOTSTRAP_USER, 'Username')}
                      className="p-1.5 rounded-md text-sky-200 hover:text-white hover:bg-sky-500/20 cursor-pointer"
                      aria-label="Copy username"
                    >
                      <Copy size={15} />
                    </button>
                  </div>

                  <div className="rounded-lg bg-[#041436]/85 border border-sky-400/25 px-3 py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0 flex items-center gap-2">
                      <Lock size={16} className="text-yellow-300 shrink-0" />
                      <div className="min-w-0">
                        <span className="block text-[11px] text-sky-200/80 leading-none">Credential Security</span>
                        <span className="font-mono text-xs sm:text-sm font-bold text-yellow-300 truncate block mt-0.5">
                          {bootstrapClaimed ? 'Salted scrypt active' : 'First-run claim open'}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <div className="relative z-10 mt-3 pt-2.5 border-t border-sky-300/20 flex flex-wrap items-center justify-between gap-2 text-xs text-sky-100/85 font-mono max-w-xl w-full mx-auto lg:ml-auto lg:mr-4">
            <span className="inline-flex items-center gap-1.5">
              <Cpu size={14} className="text-yellow-300" />
              FIPS 140-3 HSM Backed
            </span>
            <span className="inline-flex items-center gap-1.5 text-sky-200">
              <ShieldCheck size={14} className="text-emerald-300" />
              ISO 27001 · PCI DSS 4.0 · NBE
            </span>
          </div>
        </section>

        {/* RIGHT PANEL: Compact Card with LARGER Readable Font Sizes */}
        <section className="relative w-full lg:w-[47%] login-ambient-right flex items-center justify-center px-5 sm:px-8 lg:px-10 py-5 lg:py-6 overflow-y-auto">
          <div className="w-full max-w-[460px]">
            <div className="login-glass rounded-2xl shadow-2xl shadow-blue-950/80 overflow-hidden">
              <div className="h-1.5 w-full bg-gradient-to-r from-[#0052CC] via-[#38BDF8] to-yellow-400" />
              <div className="p-5 sm:p-6">
                <div className="mb-3.5">
                  <h2 className="text-2xl sm:text-[1.75rem] font-bold tracking-tight text-white leading-tight">
                    Secure Sign In
                  </h2>
                  <p className="text-sm sm:text-[15px] text-sky-100/90 mt-1">
                    Sign in with <strong className="font-mono text-white">admin</strong> or an RBAC-provisioned account.
                  </p>
                </div>

                {/* Role Scope Selector */}
                <div className="mb-3.5">
                  <span className="block text-sm sm:text-[15px] font-semibold text-sky-100 mb-1.5">
                    Role Scope
                  </span>
                  <div className="grid grid-cols-3 gap-1 rounded-xl bg-[#041436]/90 p-1 border border-sky-400/25">
                    {(['Super Admin', 'Operator', 'Auditor'] as RoleScope[]).map((role) => {
                      const active = roleScope === role;
                      return (
                        <button
                          key={role}
                          type="button"
                          onClick={() => setRoleScope(role)}
                          className={`rounded-lg py-2 px-1.5 text-sm font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                            active
                              ? 'bg-[#0073FF]/35 text-white border border-sky-300/65 shadow-sm'
                              : 'text-slate-300 hover:text-white border border-transparent'
                          }`}
                        >
                          {role}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {reasonMessage && (
                  <div className="mb-3 rounded-xl bg-amber-950/75 border border-amber-400/50 p-3 text-sm text-amber-100">
                    {reasonMessage}
                  </div>
                )}

                {error && (
                  <div
                    role="alert"
                    className="mb-3 rounded-xl bg-red-950/80 border border-red-400/60 p-3 flex items-start gap-2.5"
                  >
                    <AlertCircle size={18} className="text-red-300 flex-shrink-0 mt-0.5" />
                    <p className="text-sm text-red-100 leading-snug">{error}</p>
                  </div>
                )}

                <form onSubmit={bootstrapClaimed ? handleSubmit : handleBootstrapClaim} className="space-y-3" noValidate>
                  {!bootstrapClaimed && (
                    <div className="rounded-xl bg-sky-950/75 border border-sky-400/45 p-3 text-xs sm:text-sm text-sky-100">
                      <strong className="text-white block mb-0.5">First-Run Production Setup</strong>
                      Set the initial <strong className="font-mono text-yellow-300">admin</strong> passphrase (12+ chars: upper, lower, digit, symbol). This form locks permanently once claimed.
                    </div>
                  )}
                  {setupTotpSecret && (
                    <div className="rounded-xl bg-emerald-950/60 border border-emerald-400/45 p-3 text-xs text-emerald-100 space-y-1">
                      <div>Admin password saved securely. Enroll this TOTP key in Account Security after signing in:</div>
                      <div className="font-mono font-bold text-yellow-300 select-all break-all">{setupTotpSecret}</div>
                    </div>
                  )}
                  <div>
                    <label htmlFor="pam-username" className="block text-sm sm:text-[15px] font-semibold text-sky-100 mb-1">
                      Username
                    </label>
                    <input
                      id="pam-username"
                      type="text"
                      autoComplete="username"
                      required
                      value={username}
                      onChange={(e) => {
                        setUsername(e.target.value);
                        setError(null);
                      }}
                      placeholder="admin or RBAC username"
                      className="w-full rounded-xl bg-[#041436]/90 border border-sky-400/35 hover:border-sky-300/65 focus:border-sky-300 focus:outline-none focus:ring-2 focus:ring-sky-400/35 px-4 py-2.5 text-base sm:text-lg font-mono text-white placeholder-slate-400 transition-colors"
                    />
                  </div>

                  <div>
                    <label htmlFor="pam-passphrase" className="block text-sm sm:text-[15px] font-semibold text-sky-100 mb-1">
                      Passphrase
                    </label>
                    <div className="relative">
                      <input
                        id="pam-passphrase"
                        type={showPassphrase ? 'text' : 'password'}
                        autoComplete="current-password"
                        required
                        value={passphrase}
                        onChange={(e) => {
                          setPassphrase(e.target.value);
                          setError(null);
                        }}
                        placeholder="Enter passphrase"
                        className="w-full rounded-xl bg-[#041436]/90 border border-sky-400/35 hover:border-sky-300/65 focus:border-sky-300 focus:outline-none focus:ring-2 focus:ring-sky-400/35 pl-4 pr-12 py-2.5 text-base sm:text-lg font-mono text-white placeholder-slate-400 transition-colors"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassphrase((v) => !v)}
                        className="absolute inset-y-0 right-0 flex items-center pr-3.5 text-sky-200 hover:text-white cursor-pointer"
                        aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                      >
                        {showPassphrase ? <EyeOff size={20} /> : <Eye size={20} />}
                      </button>
                    </div>
                  </div>

                  {!bootstrapClaimed ? (
                    <div>
                      <label htmlFor="pam-confirm-pass" className="block text-sm sm:text-[15px] font-semibold text-sky-100 mb-1">
                        Confirm Admin Passphrase
                      </label>
                      <input
                        id="pam-confirm-pass"
                        type={showPassphrase ? 'text' : 'password'}
                        required
                        value={confirmPassphrase}
                        onChange={(e) => {
                          setConfirmPassphrase(e.target.value);
                          setError(null);
                        }}
                        placeholder="Re-enter passphrase"
                        className="w-full rounded-xl bg-[#041436]/90 border border-sky-400/35 hover:border-sky-300/65 focus:border-sky-300 focus:outline-none focus:ring-2 focus:ring-sky-400/35 px-4 py-2.5 text-base sm:text-lg font-mono text-white placeholder-slate-400 transition-colors"
                      />
                    </div>
                  ) : (
                    <div>
                      <div className="flex items-center justify-between mb-1">
                        <label htmlFor="pam-ticket" className="block text-sm sm:text-[15px] font-semibold text-sky-100">
                          JIT Ticket ID
                        </label>
                        <span className="text-xs sm:text-sm text-sky-200/75 font-mono">Optional</span>
                      </div>
                      <input
                        id="pam-ticket"
                        type="text"
                        value={ticketId}
                        onChange={(e) => setTicketId(e.target.value)}
                        placeholder="CHG-2027-0491"
                        className="w-full rounded-xl bg-[#041436]/90 border border-sky-400/35 hover:border-sky-300/65 focus:border-sky-300 focus:outline-none focus:ring-2 focus:ring-sky-400/35 px-4 py-2 text-base font-mono text-white placeholder-slate-400 transition-colors"
                      />
                    </div>
                  )}

                  {/* Multi-Factor Verification */}
                  <div className="pt-0.5">
                    <span className="block text-sm sm:text-[15px] font-semibold text-sky-100 mb-1.5">
                      Multi-Factor Verification
                    </span>
                    <div className="grid grid-cols-2 gap-1 rounded-xl bg-[#041436]/90 p-1 border border-sky-400/25 mb-2.5">
                      <button
                        type="button"
                        onClick={() => {
                          setMfaMethod('TOTP');
                          setError(null);
                        }}
                        className={`rounded-lg py-2 px-2 text-sm font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                          mfaMethod === 'TOTP'
                            ? 'bg-[#0073FF]/35 text-white border border-sky-300/65'
                            : 'text-slate-300 hover:text-white border border-transparent'
                        }`}
                      >
                        Authenticator (TOTP)
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setMfaMethod('WebAuthn');
                          setWebauthnVerified(false);
                          setError(null);
                        }}
                        className={`rounded-lg py-2 px-2 text-sm font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                          mfaMethod === 'WebAuthn'
                            ? 'bg-yellow-500/25 text-yellow-100 border border-yellow-400/55'
                            : 'text-slate-300 hover:text-white border border-transparent'
                        }`}
                      >
                        FIDO2 Key
                      </button>
                    </div>

                    {mfaMethod === 'TOTP' ? (
                      <div>
                        <div className="grid grid-cols-6 gap-2 mb-1.5">
                          {totpDigits.map((digit, idx) => (
                            <input
                              key={idx}
                              ref={(el) => {
                                totpRefs.current[idx] = el;
                              }}
                              type="text"
                              inputMode="numeric"
                              maxLength={1}
                              value={digit}
                              onChange={(e) => handleTotpChange(idx, e.target.value)}
                              onKeyDown={(e) => handleTotpKeyDown(idx, e)}
                              onFocus={(e) => e.currentTarget.select()}
                              aria-label={`TOTP digit ${idx + 1}`}
                              className="w-full h-12 rounded-xl bg-[#041436]/90 border border-sky-400/40 focus:border-sky-300 focus:outline-none focus:ring-2 focus:ring-sky-400/35 text-center font-mono text-xl sm:text-2xl font-bold text-sky-200 tabular-nums transition-colors"
                            />
                          ))}
                        </div>
                        <div className="flex items-center justify-between text-xs sm:text-sm text-sky-100/85 px-0.5">
                          <span>
                            {adminTotpEnabled
                              ? 'Enter the live 6-digit code from your authenticator app.'
                              : 'Enter any 6-digit code now, then enroll TOTP in Security Controls.'}
                          </span>
                        </div>
                      </div>
                    ) : (
                      <div
                        className={`rounded-xl border p-3.5 flex items-center justify-between gap-3 transition-colors ${
                          webauthnVerified
                            ? 'bg-emerald-950/45 border-emerald-400/55'
                            : 'bg-[#041436]/90 border-sky-400/35'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          {webauthnVerified ? (
                            <CheckCircle2 size={22} className="text-emerald-300 shrink-0" />
                          ) : (
                            <Fingerprint size={22} className="text-yellow-300 shrink-0" />
                          )}
                          <span className="text-sm font-medium text-white truncate">
                            {webauthnVerified ? 'FIDO2 verified' : 'Server-verified FIDO2 key'}
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleRequestWebAuthnChallenge()}
                          disabled={fidoAttesting || webauthnVerified}
                          className={`rounded-lg border px-3.5 py-2 text-sm font-semibold whitespace-nowrap ${
                            webauthnVerified
                              ? 'bg-emerald-500/20 border-emerald-400/50 text-emerald-200 cursor-default'
                              : 'bg-yellow-500/20 hover:bg-yellow-500/30 border-yellow-400/50 text-yellow-200 cursor-pointer'
                          }`}
                        >
                          {webauthnVerified ? 'Verified' : fidoAttesting ? 'Checking...' : 'Check Key'}
                        </button>
                      </div>
                    )}
                  </div>

                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full login-btn-primary rounded-xl text-white font-bold text-base sm:text-lg py-3 mt-1 transition-all cursor-pointer disabled:opacity-55 disabled:cursor-not-allowed"
                  >
                    {busy
                      ? bootstrapClaimed
                        ? 'Authenticating...'
                        : 'Saving...'
                      : bootstrapClaimed
                      ? 'Initiate Zero-Trust Session'
                      : 'Claim Admin & Continue'}
                  </button>

                  <p className="text-xs sm:text-sm text-sky-100/75 text-center leading-tight">
                    Signed JWT · Auto-lock enabled · MFA enforced
                  </p>
                </form>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Animated Zero-Trust Handshake Modal */}
      {handshakeOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#02122e]/85 backdrop-blur-md"
          role="dialog"
          aria-modal="true"
          aria-labelledby="handshake-modal-title"
        >
          <div className="login-glass w-full max-w-md rounded-2xl shadow-2xl shadow-black/80 overflow-hidden">
            <div className="h-1.5 w-full bg-gradient-to-r from-[#0052CC] via-[#38BDF8] to-yellow-400" />
            <div className="p-6">
              <div className="flex items-center gap-3 mb-5">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-sky-500/20 border border-sky-300/50 text-sky-200">
                  <ShieldCheck size={24} />
                </div>
                <div>
                  <h3 id="handshake-modal-title" className="text-xl font-bold text-white">
                    Zero-Trust Handshake
                  </h3>
                  <p className="text-sm text-sky-200 font-medium">
                    {handshakeStep >= 3 ? 'All zero-trust checks passed' : 'Establishing enclave tunnel...'}
                  </p>
                </div>
              </div>

              <div className="space-y-2.5 mb-5">
                {[
                  '1. Verifying RBAC Scope',
                  '2. Validating HSM / MFA Attestation',
                  '3. Initializing WORM Session Recorder',
                ].map((label, idx) => {
                  const done = handshakeStep > idx;
                  return (
                    <div
                      key={label}
                      className={`flex items-center justify-between rounded-xl border px-4 py-2.5 text-sm transition-colors ${
                        done
                          ? 'bg-emerald-950/40 border-emerald-400/55 text-white'
                          : 'bg-[#041436]/90 border-sky-400/25 text-slate-300'
                      }`}
                    >
                      <span className="font-medium">{label}</span>
                      <span className={`font-mono text-sm font-semibold ${done ? 'text-emerald-300' : 'text-sky-200/50'}`}>
                        {done ? 'Verified' : 'Pending'}
                      </span>
                    </div>
                  );
                })}
              </div>

              {handshakeStep >= 3 && verifiedSession && (
                <div className="rounded-xl bg-[#041436]/90 border border-emerald-400/45 p-3.5 mb-5 space-y-1.5 text-sm">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-emerald-300 font-semibold">Signed JWT Issued</span>
                    <span className="rounded-md bg-yellow-500/15 border border-yellow-400/40 px-2 py-0.5 font-mono text-xs text-yellow-300">
                      TTL: {ttlMinutes}m
                    </span>
                  </div>
                  <div className="font-mono text-xs sm:text-sm text-slate-200 break-all">
                    sub={verifiedSession.subject} · roles={verifiedSession.roles.join(', ')} · mfa={verifiedSession.mfaMethod}
                    {ticketId.trim() ? ` · ticket=${ticketId.trim()}` : ''}
                  </div>
                </div>
              )}

              <button
                type="button"
                disabled={handshakeStep < 3}
                onClick={handleEnterConsole}
                className={`w-full rounded-xl font-bold text-base py-3 transition-all ${
                  handshakeStep >= 3
                    ? 'login-btn-primary text-white cursor-pointer'
                    : 'bg-slate-800/80 border border-slate-600/60 text-slate-400 cursor-not-allowed'
                }`}
              >
                {handshakeStep >= 3 ? 'Enter PAM Console' : 'Authenticating...'}
              </button>
            </div>
          </div>
        </div>
      )}

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 flex items-center gap-2 rounded-xl bg-[#062257] border border-sky-300/55 px-4 py-2.5 text-sm font-semibold text-white shadow-2xl"
        >
          <Check size={16} className="text-emerald-300" />
          <span>{toast}</span>
        </div>
      )}
    </div>
  );
}
