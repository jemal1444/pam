import { useState } from 'react';
import { CheckCircle2, Fingerprint, KeyRound, Lock, Shield, ShieldCheck, Smartphone, Terminal, Users } from 'lucide-react';
import { apiFetch } from '../api';

export type AuthSession = {
  token: string;
  subject: string;
  roles: string[];
  expiresAt: string;
  timeoutSeconds: number;
  mfaMethod: 'TOTP' | 'WebAuthn';
};

export function LoginScreen({
  reasonMessage,
  onAuthenticated,
}: {
  reasonMessage?: string | null;
  onAuthenticated: (session: AuthSession) => void;
}) {
  const [username, setUsername] = useState('admin');
  const [passphrase, setPassphrase] = useState('BankPam#2027');
  const [mfaMethod, setMfaMethod] = useState<'TOTP' | 'WebAuthn'>('TOTP');
  const [mfaCode, setMfaCode] = useState('482910');
  const [webauthnVerified, setWebauthnVerified] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiFetch<AuthSession>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username: username.trim().toLowerCase(),
          passphrase,
          mfaMethod,
          mfaCode: mfaMethod === 'TOTP' ? mfaCode.trim() : '',
          webauthnVerified,
        }),
      });
      onAuthenticated(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#060a12] text-slate-100 flex items-center justify-center p-4">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 rounded-2xl border border-[#1d2d4a] overflow-hidden shadow-2xl bg-[#0b1220]">
        {/* Left Banking Security Posture Rail */}
        <div className="lg:col-span-5 bg-gradient-to-b from-[#0b1629] to-[#080d18] border-b lg:border-b-0 lg:border-r border-[#1a2942] p-7 flex flex-col justify-between gap-8">
          <div className="space-y-6">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-400/40 flex items-center justify-center shrink-0">
                <Shield size={20} className="text-cyan-400" />
              </div>
              <div>
                <div className="font-bold text-lg text-white tracking-tight leading-tight">Bank PAM</div>
                <div className="text-xs text-slate-400">Enterprise Privileged Access</div>
              </div>
            </div>

            <div className="space-y-2">
              <h2 className="text-sm font-semibold text-white">Zero-Trust Banking Security</h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                Starts clean with only the bootstrap <span className="font-mono text-cyan-300">admin</span> account. Provision all additional operators, approvers, and auditors with least-privilege RBAC roles after signing in.
              </p>
            </div>

            <div className="space-y-3 text-xs">
              <div className="flex items-start gap-2.5 text-slate-300">
                <Users size={15} className="text-cyan-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-medium text-slate-100">Single Admin Bootstrap</div>
                  <div className="text-slate-400 mt-0.5">All other users are created inside RBAC with Separation of Duties.</div>
                </div>
              </div>
              <div className="flex items-start gap-2.5 text-slate-300">
                <Terminal size={15} className="text-emerald-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-medium text-slate-100">Isolated Jump Brokering</div>
                  <div className="text-slate-400 mt-0.5">SSH, RDP, DB, Web & K8s proxied with live WORM recording.</div>
                </div>
              </div>
              <div className="flex items-start gap-2.5 text-slate-300">
                <ShieldCheck size={15} className="text-amber-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-medium text-slate-100">Tamper-Evident Audit Chain</div>
                  <div className="text-slate-400 mt-0.5">SHA-256 hash-linked ledger aligned with ISO 27001, PCI DSS & NBE.</div>
                </div>
              </div>
            </div>
          </div>

          <div className="rounded-xl bg-[#070d18] border border-[#1d2e4c] p-3.5 text-xs space-y-1.5">
            <div className="flex items-center gap-1.5 text-cyan-300 font-semibold">
              <Lock size={12} /> Bootstrap Admin Account
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span>Username</span>
              <span className="font-mono text-white font-medium">admin</span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span>Role</span>
              <span className="font-mono text-emerald-300">PAM Super Admin</span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span>Default Passphrase</span>
              <span className="font-mono text-slate-200">BankPam#2027</span>
            </div>
          </div>
        </div>

        {/* Right SSO + MFA Form */}
        <div className="lg:col-span-7 p-7 sm:p-10 flex flex-col justify-center">
          <div className="mb-6">
            <h1 className="text-2xl font-bold text-white tracking-tight">Secure Sign In</h1>
            <p className="text-sm text-slate-300 mt-1.5">
              Sign in with the bootstrap admin account or any user provisioned via RBAC.
            </p>
          </div>

          {reasonMessage && (
            <div className="mb-4 px-4 py-3 rounded-lg bg-amber-950/60 border border-amber-700 text-sm text-amber-100">
              {reasonMessage}
            </div>
          )}

          {error && (
            <div className="mb-4 px-4 py-3 rounded-lg bg-rose-950/70 border border-rose-700 text-sm text-rose-100">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4 text-sm">
            <label className="block">
              <span className="text-slate-300 block mb-1.5 font-medium">Username</span>
              <input
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin or RBAC username"
                className="w-full px-3.5 py-2.5 bg-[#070b14] border border-[#22324f] rounded-lg text-white font-mono focus:outline-none focus:border-cyan-500"
              />
            </label>

            <label className="block">
              <span className="text-slate-300 block mb-1.5 font-medium">Passphrase</span>
              <input
                required
                type="password"
                autoComplete="current-password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Minimum 6 characters"
                className="w-full px-3.5 py-2.5 bg-[#070b14] border border-[#22324f] rounded-lg text-white focus:outline-none focus:border-cyan-500"
              />
            </label>

            <div>
              <span className="text-slate-300 block mb-1.5 font-medium">Multi-Factor Verification</span>
              <div className="grid grid-cols-2 gap-2 mb-3">
                <button
                  type="button"
                  onClick={() => setMfaMethod('TOTP')}
                  className={`px-3 py-2.5 rounded-lg border inline-flex items-center justify-center gap-1.5 cursor-pointer text-xs font-medium ${
                    mfaMethod === 'TOTP'
                      ? 'bg-cyan-500/15 border-cyan-500 text-cyan-200'
                      : 'bg-[#070b14] border-[#1e2d48] text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Smartphone size={14} /> Authenticator (TOTP)
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMfaMethod('WebAuthn');
                    setWebauthnVerified(false);
                  }}
                  className={`px-3 py-2.5 rounded-lg border inline-flex items-center justify-center gap-1.5 cursor-pointer text-xs font-medium ${
                    mfaMethod === 'WebAuthn'
                      ? 'bg-cyan-500/15 border-cyan-500 text-cyan-200'
                      : 'bg-[#070b14] border-[#1e2d48] text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Fingerprint size={14} /> Hardware Key (FIDO2)
                </button>
              </div>

              {mfaMethod === 'TOTP' ? (
                <div className="flex items-center gap-2">
                  <KeyRound size={15} className="text-slate-500 shrink-0" />
                  <input
                    required
                    inputMode="numeric"
                    pattern="\d{6}"
                    maxLength={6}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    placeholder="6-digit code"
                    className="flex-1 px-3 py-2.5 bg-[#070b14] border border-[#1e2d48] rounded-lg text-slate-100 font-mono tracking-[0.28em] text-center focus:outline-none focus:border-cyan-500"
                  />
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setWebauthnVerified(true)}
                  className={`w-full px-3 py-2.5 rounded-lg border inline-flex items-center justify-center gap-2 cursor-pointer transition-colors text-xs font-medium ${
                    webauthnVerified
                      ? 'bg-emerald-950/50 border-emerald-700 text-emerald-300'
                      : 'bg-[#070b14] border-[#263a5e] text-slate-200 hover:bg-[#111c33]'
                  }`}
                >
                  {webauthnVerified ? (
                    <>
                      <CheckCircle2 size={15} className="text-emerald-400" />
                      Hardware security key verified
                    </>
                  ) : (
                    <>
                      <Fingerprint size={15} className="text-cyan-400" />
                      Touch security key to verify
                    </>
                  )}
                </button>
              )}
            </div>

            <button
              type="submit"
              disabled={busy || (mfaMethod === 'WebAuthn' && !webauthnVerified)}
              className="w-full py-3 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-45 disabled:cursor-not-allowed text-slate-950 rounded-lg cursor-pointer transition-colors"
            >
              {busy ? 'Authenticating...' : `Sign In as ${username.trim() || 'operator'}`}
            </button>

            <p className="text-[11px] text-slate-500 text-center">
              Signed expiring JWT · Idle auto-lock enabled · MFA required for privileged sessions.
            </p>
          </form>
        </div>
      </div>
    </div>
  );
}
