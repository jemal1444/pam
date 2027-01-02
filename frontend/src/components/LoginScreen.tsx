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
    badge: 'Principle 01 · Governance',
    badgeTone: 'text-yellow-300 bg-yellow-500/15 border-yellow-400/40',
    nodeTone: 'from-yellow-500/25 via-[#072052] to-[#041436] border-yellow-400/70 text-yellow-300',
    ringTone: 'ring-yellow-300',
    positionClass: 'top-0 left-1/2 -translate-x-1/2',
    desc: 'Four-eyes approval is required before the PAM Jump Server opens emergency sessions to production core banking servers.',
    target: 'Target: Core Banking / CBS',
    policy: 'Policy: Maker-Checker',
    icon: ShieldCheck,
  },
  {
    key: 'jump',
    label: 'Jumper',
    fullTitle: 'Ephemeral Jump Brokering',
    badge: 'Principle 02 · Access Broker',
    badgeTone: 'text-sky-200 bg-sky-500/15 border-sky-400/40',
    nodeTone: 'from-sky-500/25 via-[#072052] to-[#041436] border-sky-400/60 text-sky-200',
    ringTone: 'ring-sky-300',
    positionClass: 'top-[22%] right-0',
    desc: 'Operators never reach core servers directly. All SSH, RDP, Oracle/PostgreSQL, Web & K8s sessions route through an isolated PAM Jumper.',
    target: 'Target: SSH · RDP · DB · K8s',
    policy: 'Mode: Live WORM Recording',
    icon: Terminal,
  },
  {
    key: 'jit',
    label: 'JIT',
    fullTitle: 'Just-In-Time Elevation',
    badge: 'Principle 03 · Least Privilege',
    badgeTone: 'text-emerald-300 bg-emerald-500/15 border-emerald-400/40',
    nodeTone: 'from-emerald-500/25 via-[#072052] to-[#041436] border-emerald-400/60 text-emerald-300',
    ringTone: 'ring-emerald-300',
    positionClass: 'bottom-[22%] right-0',
    desc: 'Zero standing privileges on banking ledgers. Access is granted strictly for the approved Change Ticket duration and automatically revoked.',
    target: 'Target: Core Ledgers & APIs',
    policy: 'TTL: Ticket-Scoped',
    icon: Clock,
  },
  {
    key: 'audit',
    label: 'WORM',
    fullTitle: 'Immutable Audit Chain',
    badge: 'Principle 04 · Compliance',
    badgeTone: 'text-sky-200 bg-sky-500/15 border-sky-400/40',
    nodeTone: 'from-sky-500/25 via-[#072052] to-[#041436] border-sky-400/60 text-sky-200',
    ringTone: 'ring-sky-300',
    positionClass: 'bottom-0 left-1/2 -translate-x-1/2',
    desc: 'Every command, SQL query, and session recording is cryptographically signed in a SHA-256 hash-linked ledger aligned with ISO 27001, PCI DSS & NBE.',
    target: 'Target: All Jump Sessions',
    policy: 'Integrity: SHA-256 WORM',
    icon: Link2,
  },
  {
    key: 'vault',
    label: 'Vault',
    fullTitle: 'Vaulted Secrets & Rotation',
    badge: 'Principle 05 · Secret Hygiene',
    badgeTone: 'text-yellow-300 bg-yellow-500/15 border-yellow-400/40',
    nodeTone: 'from-yellow-500/25 via-[#072052] to-[#041436] border-yellow-400/60 text-yellow-300',
    ringTone: 'ring-yellow-300',
    positionClass: 'bottom-[22%] left-0',
    desc: 'Root and database passphrases are injected directly by the PAM Jumper without exposure and automatically rotated after check-in.',
    target: 'Target: Root / SYSDBA Keys',
    policy: 'Rotation: Post-Session',
    icon: Lock,
  },
  {
    key: 'isolate',
    label: 'Isolate',
    fullTitle: 'Network & Protocol Isolation',
    badge: 'Principle 06 · Segmentation',
    badgeTone: 'text-emerald-300 bg-emerald-500/15 border-emerald-400/40',
    nodeTone: 'from-emerald-500/25 via-[#072052] to-[#041436] border-emerald-400/60 text-emerald-300',
    ringTone: 'ring-emerald-300',
    positionClass: 'top-[22%] left-0',
    desc: 'Core banking infrastructure accepts management traffic exclusively from the hardened PAM Jump enclave inside the secure VLAN.',
    target: 'Target: Banking Secure VLAN',
    policy: 'Control: Zero Direct SSH/RDP',
    icon: Shield,
  },
];

const BOOTSTRAP_USER = 'admin';
const BOOTSTRAP_PASS = 'BankPam#2027';
const DEMO_TOTP = '482910';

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
  const [passphrase, setPassphrase] = useState(BOOTSTRAP_PASS);
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [ticketId, setTicketId] = useState('');
  const [mfaMethod, setMfaMethod] = useState<'TOTP' | 'WebAuthn'>('TOTP');
  const [totpDigits, setTotpDigits] = useState<string[]>(() => DEMO_TOTP.split(''));
  const [webauthnVerified, setWebauthnVerified] = useState(false);
  const [fidoAttesting, setFidoAttesting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  // Handshake modal state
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
    setPassphrase(BOOTSTRAP_PASS);
    setRoleScope('Super Admin');
    setError(null);
    showToast('Bootstrap credentials autofilled');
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

  function handleFillDemoTotp() {
    setTotpDigits(DEMO_TOTP.split(''));
    setError(null);
    showToast('Demo TOTP code applied');
  }

  function handleSimulateFido() {
    if (webauthnVerified || fidoAttesting) return;
    setFidoAttesting(true);
    setError(null);
    window.setTimeout(() => {
      setFidoAttesting(false);
      setWebauthnVerified(true);
      showToast('Hardware key verified');
    }, 650);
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

      const t1 = window.setTimeout(() => setHandshakeStep(1), 400);
      const t2 = window.setTimeout(() => setHandshakeStep(2), 950);
      const t3 = window.setTimeout(() => setHandshakeStep(3), 1500);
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

  const ttlMinutes = verifiedSession ? Math.max(1, Math.round(verifiedSession.timeoutSeconds / 60)) : 10;

  return (
    <div className="min-h-screen bg-[#002B70] text-white flex flex-col overflow-x-hidden selection:bg-sky-400/30 selection:text-white">
      {/* Top Minimal Security Status Bar */}
      <header className="sticky top-0 z-40 w-full bg-[#002460]/90 backdrop-blur-md border-b border-sky-400/25 px-5 sm:px-8 lg:px-12 py-3">
        <div className="max-w-[1680px] mx-auto flex flex-wrap items-center justify-between gap-3 text-xs sm:text-sm font-medium">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-1.5">
            <div className="inline-flex items-center gap-2 text-slate-100 whitespace-nowrap">
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-400" aria-hidden="true" />
              <span>
                HSM Cluster: <strong className="text-emerald-300 font-semibold">Online</strong>
              </span>
            </div>

            <div className="hidden sm:inline-flex items-center gap-2 text-slate-200 whitespace-nowrap">
              <span className="h-2 w-2 rounded-full bg-sky-300" aria-hidden="true" />
              <span>
                WORM Audit Ledger: <strong className="text-white font-semibold">Synced</strong>
              </span>
            </div>

            <div className="inline-flex items-center gap-1.5 text-yellow-300 font-mono text-xs sm:text-sm whitespace-nowrap">
              <Shield size={15} />
              <span>NBE / PCI DSS 4.0 Mode</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 font-mono text-xs sm:text-sm tabular-nums whitespace-nowrap">
            <Clock size={16} className="text-sky-300" />
            <span className="text-slate-100">{utcClock}</span>
            <span className="text-sky-400/50">|</span>
            <span className="text-yellow-300">{eatClock}</span>
          </div>
        </div>
      </header>

      {/* Asymmetric Split-Screen Layout */}
      <main className="flex-1 w-full flex flex-col lg:flex-row">
        {/* LEFT PANEL: Branding, Orbit Hub & Bootstrap Credentials */}
        <section className="relative w-full lg:w-[55%] xl:w-[56%] login-grid-bg login-ambient-left border-b lg:border-b-0 lg:border-r border-sky-400/25 flex flex-col justify-between p-6 sm:p-10 xl:p-14">
          <div className="relative z-10 max-w-2xl w-full mx-auto lg:mx-0">
            {/* Blue Bank PAM Shield Emblem & Wordmark */}
            <div className="flex flex-wrap items-center gap-4 mb-8">
              <div className="relative flex h-16 w-16 flex-shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br from-[#0052CC] to-[#0073FF] border border-sky-300/70 shadow-xl shadow-blue-950/70">
                <Shield size={34} className="text-white" strokeWidth={2.2} />
                <span className="absolute -top-1 -right-1 h-3.5 w-3.5 rounded-full bg-[#EE2A24] border-2 border-[#002B70]" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-3">
                  <span className="text-2xl sm:text-3xl font-extrabold tracking-tight text-white">
                    Bank <span className="text-sky-300">PAM</span>
                  </span>
                  <span className="text-xs sm:text-sm font-semibold text-sky-200 border-l border-sky-300/35 pl-3">
                    Sovereign Banking Security
                  </span>
                </div>
                <p className="text-sm text-sky-100/80 mt-0.5 font-mono">
                  Enterprise Privileged Access · Hardened Jump Enclave
                </p>
              </div>
            </div>

            {/* Main Headline & Subtitle */}
            <h1 className="text-4xl sm:text-5xl xl:text-[3.15rem] font-extrabold tracking-tight text-white leading-[1.1] mb-5 text-balance">
              Zero-Trust{' '}
              <span className="text-transparent bg-clip-text bg-gradient-to-r from-sky-300 via-cyan-200 to-yellow-300">
                Banking
              </span>{' '}
              Jump Access
            </h1>
            <p className="text-base sm:text-lg text-slate-100/90 leading-relaxed mb-8 max-w-2xl">
              Ephemeral, least-privilege <strong className="text-sky-200 font-semibold">PAM Jump Server</strong> brokering to{' '}
              <strong className="text-white font-semibold">Core Banking</strong>, SWIFT gateways, production databases, and network infrastructure with full WORM session recording.
            </p>

            {/* Interactive Circular PAM Security Orbit Hub */}
            <div className="login-glass rounded-2xl p-6 sm:p-7 mb-7 shadow-2xl shadow-blue-950/50">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-5">
                <h2 className="text-sm font-bold uppercase tracking-wider text-sky-200">
                  PAM Jump Security Orbit · Core Banking
                </h2>
                <span className="font-mono text-xs text-sky-200/75">Hover or select a node</span>
              </div>

              <div className="relative flex flex-col sm:flex-row items-center justify-between gap-7">
                {/* Orbital Ring Visualization */}
                <div className="relative w-[296px] h-[296px] sm:w-[320px] sm:h-[320px] flex-shrink-0 mx-auto">
                  {/* Outer dashed orbit */}
                  <div className="absolute inset-4 rounded-full border border-dashed border-sky-300/35" />
                  {/* Inner glow ring */}
                  <div className="absolute inset-14 rounded-full border border-yellow-300/25 bg-sky-400/[0.05]" />

                  {/* Center Hub */}
                  <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
                    <div className="relative flex h-28 w-28 flex-col items-center justify-center rounded-full bg-gradient-to-br from-[#0B2D6E] to-[#041436] border-2 border-sky-300/75 shadow-xl shadow-blue-950/90 text-center p-2">
                      <Monitor size={26} className="text-sky-300 mb-1" />
                      <span className="text-xs font-bold text-white leading-tight">PAM Jumper</span>
                      <span className="text-[11px] font-mono text-yellow-300 leading-tight mt-0.5">Core Banking</span>
                    </div>
                  </div>

                  {/* 6 Orbital Nodes */}
                  {PRINCIPLES.map((item) => {
                    const Icon = item.icon;
                    const isActive = item.key === selectedPrinciple;
                    return (
                      <button
                        key={item.key}
                        type="button"
                        onClick={() => setSelectedPrinciple(item.key)}
                        onMouseEnter={() => setSelectedPrinciple(item.key)}
                        className={`absolute ${item.positionClass} flex h-16 w-16 flex-col items-center justify-center rounded-full bg-gradient-to-br ${item.nodeTone} border-2 shadow-lg transition-transform duration-150 cursor-pointer ${
                          isActive ? `scale-110 ring-2 ${item.ringTone}` : 'hover:scale-105'
                        }`}
                        title={item.fullTitle}
                        aria-label={item.fullTitle}
                        aria-pressed={isActive}
                      >
                        <Icon size={20} strokeWidth={2} />
                        <span className="text-[10px] font-bold uppercase tracking-tight mt-0.5 leading-none">
                          {item.label}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {/* Live Selected Principle Detail Card */}
                <div className="flex-1 w-full rounded-xl bg-[#041436]/80 border border-sky-400/25 p-5 flex flex-col justify-center min-h-[190px]">
                  <div className="mb-3">
                    <span className={`inline-flex items-center rounded-md border px-2.5 py-1 text-xs font-semibold ${activePrinciple.badgeTone}`}>
                      {activePrinciple.badge}
                    </span>
                  </div>
                  <h3 className="text-xl font-bold text-white mb-2 leading-snug">
                    {activePrinciple.fullTitle}
                  </h3>
                  <p className="text-sm sm:text-[15px] text-slate-200 leading-relaxed mb-4">
                    {activePrinciple.desc}
                  </p>
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                    <span className="rounded-md bg-sky-500/15 border border-sky-400/35 px-2.5 py-1 text-sky-200">
                      {activePrinciple.target}
                    </span>
                    <span className="rounded-md bg-[#0a2352] border border-sky-400/20 px-2.5 py-1 text-slate-200">
                      {activePrinciple.policy}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* System Bootstrapped Credentials Panel */}
            <div className="login-glass rounded-2xl overflow-hidden shadow-2xl shadow-blue-950/60">
              <div className="h-1 w-full bg-gradient-to-r from-sky-400 via-blue-400 to-yellow-400" />
              <div className="p-5 sm:p-6">
                <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
                  <div className="flex items-center gap-3">
                    <div className="flex h-10 w-10 flex-shrink-0 items-center justify-center rounded-xl bg-yellow-500/15 border border-yellow-400/45 text-yellow-300">
                      <KeyRound size={20} />
                    </div>
                    <div>
                      <h3 className="text-base font-bold text-white">System Bootstrapped</h3>
                      <p className="text-xs sm:text-sm text-sky-200/80">Clean init · Single admin role</p>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={handleAutofill}
                    className="inline-flex items-center gap-2 rounded-lg bg-sky-500/20 hover:bg-sky-500/30 border border-sky-300/45 px-4 py-2 text-sm font-semibold text-sky-100 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <Check size={16} />
                    Autofill Credentials
                  </button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div className="rounded-xl bg-[#041436]/85 border border-sky-400/25 hover:border-sky-300/50 px-4 py-3 flex items-center justify-between gap-2 transition-colors">
                    <div className="min-w-0 flex items-center gap-3">
                      <span className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-lg bg-sky-500/15 border border-sky-400/35 text-sky-200">
                        <User size={18} />
                      </span>
                      <div className="min-w-0">
                        <span className="block text-xs font-medium text-sky-200/75">Bootstrap Admin</span>
                        <span className="font-mono text-base font-semibold text-white block truncate">
                          {BOOTSTRAP_USER}
                        </span>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyValue(BOOTSTRAP_USER, 'Username')}
                      className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-lg text-sky-200/80 hover:text-white hover:bg-sky-500/20 transition-colors cursor-pointer"
                      title="Copy username"
                      aria-label="Copy username"
                    >
                      <Copy size={17} />
                    </button>
                  </div>

                  <div className="rounded-xl bg-[#041436]/85 border border-sky-400/25 hover:border-yellow-400/50 px-4 py-3 flex items-center justify-between gap-2 transition-colors">
                    <div className="min-w-0 flex items-center gap-3">
                      <span className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-lg bg-yellow-500/15 border border-yellow-400/35 text-yellow-300">
                        <Lock size={18} />
                      </span>
                      <div className="min-w-0">
                        <span className="block text-xs font-medium text-sky-200/75">Default Passphrase</span>
                        <span className="font-mono text-base font-semibold text-yellow-300 block truncate">
                          {BOOTSTRAP_PASS}
                        </span>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyValue(BOOTSTRAP_PASS, 'Passphrase')}
                      className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-lg text-sky-200/80 hover:text-yellow-300 hover:bg-yellow-500/15 transition-colors cursor-pointer"
                      title="Copy passphrase"
                      aria-label="Copy passphrase"
                    >
                      <Copy size={17} />
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Bottom Compliance Footer */}
          <div className="relative z-10 mt-8 pt-4 border-t border-sky-300/20 flex flex-wrap items-center justify-between gap-3 text-xs sm:text-sm text-sky-100/85 font-mono">
            <div className="inline-flex items-center gap-2">
              <Cpu size={17} className="text-yellow-300" />
              <span>FIPS 140-3 Level 3 HSM Backed</span>
            </div>
            <div className="inline-flex items-center gap-2 text-sky-200">
              <ShieldCheck size={17} className="text-emerald-300" />
              <span>ISO 27001 · PCI DSS 4.0 · NBE</span>
            </div>
          </div>
        </section>

        {/* RIGHT PANEL: Zero-Trust Sign In Form */}
        <section className="relative w-full lg:w-[45%] xl:w-[44%] login-ambient-right flex items-center justify-center p-6 sm:p-10 xl:p-14">
          <div className="w-full max-w-lg">
            <div className="login-glass rounded-2xl shadow-2xl shadow-blue-950/80 overflow-hidden">
              <div className="h-1.5 w-full bg-gradient-to-r from-[#0052CC] via-[#38BDF8] to-yellow-400" />
              <div className="p-7 sm:p-9">
                <div className="mb-6">
                  <div className="inline-flex items-center gap-2 text-sm font-semibold text-sky-200 mb-2">
                    <Lock size={16} />
                    <span>Sovereign Enclave Login</span>
                  </div>
                  <h2 className="text-3xl font-bold tracking-tight text-white">Secure Sign In</h2>
                  <p className="text-sm sm:text-base text-slate-200/90 mt-1.5">
                    Authenticate with your bootstrap admin account or any RBAC-scoped identity.
                  </p>
                </div>

                {/* Role Scope Selector */}
                <div className="mb-5">
                  <span className="block text-sm font-semibold text-sky-100 mb-2">Role Scope</span>
                  <div className="grid grid-cols-3 gap-1.5 rounded-xl bg-[#041436]/90 p-1.5 border border-sky-400/25">
                    {(['Super Admin', 'Operator', 'Auditor'] as RoleScope[]).map((role) => {
                      const active = roleScope === role;
                      return (
                        <button
                          key={role}
                          type="button"
                          onClick={() => setRoleScope(role)}
                          className={`rounded-lg py-2.5 px-2 text-xs sm:text-sm font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                            active
                              ? 'bg-[#0073FF]/30 text-white border border-sky-300/60 shadow-sm'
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
                  <div className="mb-4 rounded-xl bg-amber-950/70 border border-amber-400/50 p-3.5 text-sm text-amber-100">
                    {reasonMessage}
                  </div>
                )}

                {error && (
                  <div
                    role="alert"
                    className="mb-4 rounded-xl bg-red-950/75 border border-red-400/55 p-3.5 flex items-start gap-2.5"
                  >
                    <AlertCircle size={18} className="text-red-300 flex-shrink-0 mt-0.5" />
                    <p className="text-sm text-red-100 leading-snug">{error}</p>
                  </div>
                )}

                <form onSubmit={handleSubmit} className="space-y-5" noValidate>
                  {/* Username */}
                  <div>
                    <label htmlFor="pam-username" className="block text-sm font-semibold text-sky-100 mb-1.5">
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
                      className="w-full rounded-xl bg-[#041436]/90 border border-sky-400/30 hover:border-sky-300/60 focus:border-sky-300 focus:outline-none focus:ring-2 focus:ring-sky-400/30 px-4 py-3 text-base font-mono text-white placeholder-slate-400 transition-colors"
                    />
                  </div>

                  {/* Passphrase */}
                  <div>
                    <label htmlFor="pam-passphrase" className="block text-sm font-semibold text-sky-100 mb-1.5">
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
                        className="w-full rounded-xl bg-[#041436]/90 border border-sky-400/30 hover:border-sky-300/60 focus:border-sky-300 focus:outline-none focus:ring-2 focus:ring-sky-400/30 pl-4 pr-12 py-3 text-base font-mono text-white placeholder-slate-400 transition-colors"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassphrase((v) => !v)}
                        className="absolute inset-y-0 right-0 flex items-center pr-4 text-sky-200/80 hover:text-white transition-colors cursor-pointer"
                        aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                      >
                        {showPassphrase ? <EyeOff size={20} /> : <Eye size={20} />}
                      </button>
                    </div>
                  </div>

                  {/* Optional JIT Ticket ID */}
                  <div>
                    <div className="flex items-center justify-between mb-1.5">
                      <label htmlFor="pam-ticket" className="block text-sm font-semibold text-sky-100">
                        JIT Ticket ID
                      </label>
                      <span className="text-xs text-sky-200/70 font-mono">Optional</span>
                    </div>
                    <input
                      id="pam-ticket"
                      type="text"
                      value={ticketId}
                      onChange={(e) => setTicketId(e.target.value)}
                      placeholder="CHG-2027-0491"
                      className="w-full rounded-xl bg-[#041436]/90 border border-sky-400/30 hover:border-sky-300/60 focus:border-sky-300 focus:outline-none focus:ring-2 focus:ring-sky-400/30 px-4 py-3 text-base font-mono text-white placeholder-slate-400 transition-colors"
                    />
                  </div>

                  {/* Multi-Factor Verification */}
                  <div>
                    <span className="block text-sm font-semibold text-sky-100 mb-2">
                      Multi-Factor Verification
                    </span>
                    <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-[#041436]/90 p-1.5 border border-sky-400/25 mb-3.5">
                      <button
                        type="button"
                        onClick={() => {
                          setMfaMethod('TOTP');
                          setError(null);
                        }}
                        className={`rounded-lg py-2.5 px-3 text-xs sm:text-sm font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                          mfaMethod === 'TOTP'
                            ? 'bg-[#0073FF]/30 text-white border border-sky-300/60'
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
                        className={`rounded-lg py-2.5 px-3 text-xs sm:text-sm font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                          mfaMethod === 'WebAuthn'
                            ? 'bg-yellow-500/20 text-yellow-200 border border-yellow-400/50'
                            : 'text-slate-300 hover:text-white border border-transparent'
                        }`}
                      >
                        Hardware Key (FIDO2)
                      </button>
                    </div>

                    {mfaMethod === 'TOTP' ? (
                      <div>
                        <div className="grid grid-cols-6 gap-2.5 mb-2.5">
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
                              className="w-full h-13 sm:h-14 rounded-xl bg-[#041436]/90 border border-sky-400/35 focus:border-sky-300 focus:outline-none focus:ring-2 focus:ring-sky-400/35 text-center font-mono text-xl font-bold text-sky-200 tabular-nums transition-colors"
                            />
                          ))}
                        </div>
                        <div className="flex items-center justify-between text-xs sm:text-sm text-sky-100/80 px-0.5">
                          <span>
                            Demo code: <strong className="font-mono text-white">{DEMO_TOTP}</strong>
                          </span>
                          <button
                            type="button"
                            onClick={handleFillDemoTotp}
                            className="text-sky-300 hover:text-white font-semibold transition-colors cursor-pointer"
                          >
                            Use demo code
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div
                        className={`rounded-xl border p-5 flex flex-col items-center text-center transition-colors ${
                          webauthnVerified
                            ? 'bg-emerald-950/40 border-emerald-400/55'
                            : 'bg-[#041436]/90 border-sky-400/30'
                        }`}
                      >
                        <div
                          className={`mb-3 flex h-12 w-12 items-center justify-center rounded-full border ${
                            webauthnVerified
                              ? 'bg-emerald-500/20 border-emerald-400/50 text-emerald-300'
                              : 'bg-yellow-500/15 border-yellow-400/45 text-yellow-300'
                          }`}
                        >
                          {webauthnVerified ? <CheckCircle2 size={24} /> : <Fingerprint size={24} />}
                        </div>
                        <p
                          className={`text-sm font-medium mb-3.5 ${
                            webauthnVerified ? 'text-emerald-200' : 'text-slate-200'
                          }`}
                        >
                          {webauthnVerified
                            ? 'FIDO2 hardware attestation verified'
                            : 'Insert FIDO2 / HSM security key and touch sensor'}
                        </p>
                        <button
                          type="button"
                          onClick={handleSimulateFido}
                          disabled={fidoAttesting || webauthnVerified}
                          className={`inline-flex items-center gap-2 rounded-lg border px-5 py-2.5 text-sm font-semibold transition-colors ${
                            webauthnVerified
                              ? 'bg-emerald-500/20 border-emerald-400/45 text-emerald-200 cursor-default'
                              : 'bg-yellow-500/15 hover:bg-yellow-500/25 border-yellow-400/45 text-yellow-200 cursor-pointer'
                          }`}
                        >
                          {webauthnVerified
                            ? 'Verified'
                            : fidoAttesting
                            ? 'Attesting HSM key...'
                            : 'Simulate Hardware Touch'}
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Submit Button */}
                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full login-btn-primary rounded-xl text-white font-bold text-base py-3.5 mt-1 transition-all cursor-pointer disabled:opacity-55 disabled:cursor-not-allowed"
                  >
                    {busy ? 'Authenticating...' : 'Initiate Zero-Trust Session'}
                  </button>

                  <p className="text-xs sm:text-sm text-sky-100/70 text-center">
                    Signed expiring JWT · Idle auto-lock enabled · MFA required for privileged sessions.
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
          <div className="login-glass w-full max-w-lg rounded-2xl shadow-2xl shadow-black/80 overflow-hidden">
            <div className="h-1.5 w-full bg-gradient-to-r from-[#0052CC] via-[#38BDF8] to-yellow-400" />
            <div className="p-7 sm:p-8">
              <div className="flex items-center gap-3.5 mb-6">
                <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-sky-500/20 border border-sky-300/50 text-sky-200">
                  <ShieldCheck size={26} />
                </div>
                <div>
                  <h3 id="handshake-modal-title" className="text-xl font-bold text-white">
                    Zero-Trust Handshake
                  </h3>
                  <p className="text-sm text-sky-200 font-medium">
                    {handshakeStep >= 3
                      ? 'All zero-trust checks passed'
                      : 'Establishing sovereign enclave tunnel...'}
                  </p>
                </div>
              </div>

              <div className="space-y-3 mb-6">
                {[
                  '1. Verifying RBAC Scope',
                  '2. Validating HSM / MFA Attestation',
                  '3. Initializing WORM Session Recorder',
                ].map((label, idx) => {
                  const done = handshakeStep > idx;
                  return (
                    <div
                      key={label}
                      className={`flex items-center justify-between rounded-xl border px-4 py-3 text-sm transition-colors ${
                        done
                          ? 'bg-emerald-950/35 border-emerald-400/50 text-white'
                          : 'bg-[#041436]/90 border-sky-400/25 text-slate-300'
                      }`}
                    >
                      <span className="font-medium">{label}</span>
                      <span
                        className={`font-mono text-xs sm:text-sm font-semibold ${
                          done ? 'text-emerald-300' : 'text-sky-200/50'
                        }`}
                      >
                        {done ? 'Verified' : 'Pending'}
                      </span>
                    </div>
                  );
                })}
              </div>

              {handshakeStep >= 3 && verifiedSession && (
                <div className="rounded-xl bg-[#041436]/90 border border-emerald-400/45 p-4 mb-6 space-y-2 text-sm">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-emerald-300 font-semibold">Signed JWT Issued</span>
                    <span className="rounded-md bg-yellow-500/15 border border-yellow-400/40 px-2.5 py-0.5 font-mono text-xs text-yellow-300">
                      TTL: {ttlMinutes}m
                    </span>
                  </div>
                  <div className="font-mono text-xs sm:text-sm text-slate-200 break-all">
                    sub={verifiedSession.subject} · roles={verifiedSession.roles.join(', ')} · mfa=
                    {verifiedSession.mfaMethod}
                    {ticketId.trim() ? ` · ticket=${ticketId.trim()}` : ''}
                  </div>
                </div>
              )}

              <button
                type="button"
                disabled={handshakeStep < 3}
                onClick={handleEnterConsole}
                className={`w-full rounded-xl font-bold text-base py-3.5 transition-all ${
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

      {/* Toast Notification */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-6 right-6 z-50 flex items-center gap-2.5 rounded-xl bg-[#062257] border border-sky-300/50 px-5 py-3 text-sm font-semibold text-white shadow-2xl"
        >
          <Check size={17} className="text-emerald-300" />
          <span>{toast}</span>
        </div>
      )}
    </div>
  );
}
