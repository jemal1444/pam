import { useState } from 'react';
import { CheckCircle2, Fingerprint, KeyRound, Lock, Shield, Smartphone } from 'lucide-react';
import { apiFetch } from '../api';
import { OPERATOR_SUMMARIES, getOperatorRoles } from '../rbac';
import { OPERATOR_PRESETS } from '../types';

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
  const [username, setUsername] = useState(OPERATOR_PRESETS[0].subject);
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
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex items-center justify-center p-4">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 rounded-2xl border border-[#1e2d48] overflow-hidden shadow-2xl bg-[#0c1220]">
        {/* Left Operator Directory Rail */}
        <div className="lg:col-span-5 bg-[#090e1a] border-b lg:border-b-0 lg:border-r border-[#172338] p-6 flex flex-col justify-between gap-6">
          <div>
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-blue-600 flex items-center justify-center shrink-0">
                <Shield size={18} className="text-white" />
              </div>
              <div>
                <div className="font-semibold text-[15px] text-white leading-tight">Bank PAM</div>
                <div className="text-[11px] text-slate-400">Privileged Access Governance</div>
              </div>
            </div>

            <div className="mt-6">
              <div className="text-[11px] font-medium text-slate-500 uppercase tracking-wider mb-2.5">
                Select Demo Operator Role
              </div>
              <div className="space-y-1.5">
                {OPERATOR_PRESETS.map((preset) => {
                  const selected = username === preset.subject;
                  return (
                    <button
                      key={preset.subject}
                      type="button"
                      onClick={() => {
                        setUsername(preset.subject);
                        setError(null);
                      }}
                      className={`w-full text-left px-3 py-2.5 rounded-lg border transition-colors cursor-pointer ${
                        selected
                          ? 'bg-[#152238] border-blue-500/70 text-white'
                          : 'bg-[#0c1220] border-[#172338] text-slate-300 hover:border-[#253a5e]'
                      }`}
                    >
                      <div className="text-xs font-mono font-medium">{preset.subject}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5 truncate">
                        {getOperatorRoles(preset.subject).join(' · ')}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-[#172338] text-[11px] text-slate-500 space-y-1">
            <div className="flex items-center gap-1.5 text-slate-400">
              <Lock size={12} className="text-emerald-400" />
              Signed expiring session token · Idle auto-lock enabled
            </div>
            <div>Active RBAC profile: {OPERATOR_SUMMARIES[username] ?? 'Custom operator'}</div>
          </div>
        </div>

        {/* Right SSO + MFA Form */}
        <div className="lg:col-span-7 p-6 sm:p-8 flex flex-col justify-center">
          <div className="mb-6">
            <h1 className="text-xl font-semibold text-white tracking-tight">Operator Sign In</h1>
            <p className="text-xs text-slate-400 mt-1">
              Authenticate with your banking SSO identity and MFA factor to access the PAM console.
            </p>
          </div>

          {reasonMessage && (
            <div className="mb-4 px-3.5 py-2.5 rounded-lg bg-amber-950/50 border border-amber-800/70 text-xs text-amber-200">
              {reasonMessage}
            </div>
          )}

          {error && (
            <div className="mb-4 px-3.5 py-2.5 rounded-lg bg-rose-950/60 border border-rose-800/80 text-xs text-rose-200">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4 text-xs">
            <label className="block">
              <span className="text-slate-400 block mb-1">Operator Username</span>
              <input
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full px-3 py-2.5 bg-[#070b14] border border-[#1e2d48] rounded-lg text-slate-100 font-mono focus:outline-none focus:border-blue-500"
              />
            </label>

            <label className="block">
              <span className="text-slate-400 block mb-1">SSO Passphrase</span>
              <input
                required
                type="password"
                autoComplete="current-password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Minimum 6 characters (sandbox mode)"
                className="w-full px-3 py-2.5 bg-[#070b14] border border-[#1e2d48] rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
              />
            </label>

            <div>
              <span className="text-slate-400 block mb-1.5">Multi-Factor Verification</span>
              <div className="grid grid-cols-2 gap-2 mb-3">
                <button
                  type="button"
                  onClick={() => setMfaMethod('TOTP')}
                  className={`px-3 py-2 rounded-lg border inline-flex items-center justify-center gap-1.5 cursor-pointer ${
                    mfaMethod === 'TOTP'
                      ? 'bg-blue-600/20 border-blue-500 text-blue-200'
                      : 'bg-[#070b14] border-[#1e2d48] text-slate-400'
                  }`}
                >
                  <Smartphone size={13} /> Authenticator (TOTP)
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMfaMethod('WebAuthn');
                    setWebauthnVerified(false);
                  }}
                  className={`px-3 py-2 rounded-lg border inline-flex items-center justify-center gap-1.5 cursor-pointer ${
                    mfaMethod === 'WebAuthn'
                      ? 'bg-blue-600/20 border-blue-500 text-blue-200'
                      : 'bg-[#070b14] border-[#1e2d48] text-slate-400'
                  }`}
                >
                  <Fingerprint size={13} /> Security Key (FIDO2)
                </button>
              </div>

              {mfaMethod === 'TOTP' ? (
                <div className="flex items-center gap-2">
                  <KeyRound size={14} className="text-slate-500 shrink-0" />
                  <input
                    required
                    inputMode="numeric"
                    pattern="\d{6}"
                    maxLength={6}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    placeholder="6-digit code"
                    className="flex-1 px-3 py-2.5 bg-[#070b14] border border-[#1e2d48] rounded-lg text-slate-100 font-mono tracking-[0.25em] text-center focus:outline-none focus:border-blue-500"
                  />
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setWebauthnVerified(true)}
                  className={`w-full px-3 py-2.5 rounded-lg border inline-flex items-center justify-center gap-2 cursor-pointer transition-colors ${
                    webauthnVerified
                      ? 'bg-emerald-950/50 border-emerald-700 text-emerald-300'
                      : 'bg-[#070b14] border-[#263a5e] text-slate-200 hover:bg-[#111c33]'
                  }`}
                >
                  {webauthnVerified ? (
                    <>
                      <CheckCircle2 size={15} className="text-emerald-400" />
                      Hardware key verified (FIDO2 touch simulated)
                    </>
                  ) : (
                    <>
                      <Fingerprint size={15} className="text-blue-400" />
                      Touch security key to verify
                    </>
                  )}
                </button>
              )}
            </div>

            <button
              type="submit"
              disabled={busy || (mfaMethod === 'WebAuthn' && !webauthnVerified)}
              className="w-full py-2.5 text-xs font-semibold bg-blue-600 hover:bg-blue-500 disabled:opacity-45 disabled:cursor-not-allowed text-white rounded-lg cursor-pointer transition-colors"
            >
              {busy ? 'Authenticating...' : `Sign In as ${username}`}
            </button>

            <p className="text-[11px] text-slate-500 text-center">
              Simulated Keycloak SSO + MFA sandbox flow. Any 6+ character passphrase and 6-digit code work for demo testing.
            </p>
          </form>
        </div>
      </div>
    </div>
  );
}
