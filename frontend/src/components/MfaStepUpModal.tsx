import { useState } from 'react';
import { CheckCircle2, Fingerprint, ShieldCheck, Smartphone } from 'lucide-react';
import { apiFetch } from '../api';
import { ModalShell } from './ui';

export function MfaStepUpModal({
  open,
  actionLabel,
  operator,
  onVerified,
  onCancel,
}: {
  open: boolean;
  actionLabel: string;
  operator: string;
  onVerified: (verifiedUntil: string) => void;
  onCancel: () => void;
}) {
  const [method, setMethod] = useState<'TOTP' | 'WebAuthn'>('TOTP');
  const [code, setCode] = useState('619402');
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleConfirm(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ verified: boolean; verifiedUntil: string }>('/api/v1/auth/mfa-verify', {
        method: 'POST',
        body: JSON.stringify({
          method,
          code: method === 'TOTP' ? code : '',
          touched,
          actionLabel,
        }),
      });
      setTouched(false);
      onVerified(res.verifiedUntil);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MFA verification failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <ModalShell
      open={open}
      title="MFA Step-Up Verification Required"
      subtitle={`Confirm identity (${operator}) before executing a sensitive privileged action.`}
      onClose={onCancel}
    >
      <form onSubmit={handleConfirm} className="space-y-4 text-xs">
        <div className="px-3.5 py-2.5 rounded-lg bg-[#0b111e] border border-[#243657] flex items-start gap-2.5">
          <ShieldCheck size={15} className="text-amber-400 shrink-0 mt-0.5" />
          <div>
            <div className="font-medium text-slate-100">{actionLabel}</div>
            <div className="text-[11px] text-slate-400 mt-0.5">
              Verification stays valid for 5 minutes and is recorded in the SHA-256 audit ledger.
            </div>
          </div>
        </div>

        {error && (
          <div className="px-3 py-2 rounded-lg bg-rose-950/60 border border-rose-800 text-rose-200">
            {error}
          </div>
        )}

        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={() => setMethod('TOTP')}
            className={`px-3 py-2 rounded-lg border inline-flex items-center justify-center gap-1.5 cursor-pointer ${
              method === 'TOTP'
                ? 'bg-blue-600/20 border-blue-500 text-blue-200'
                : 'bg-[#0b111e] border-[#1e2d48] text-slate-400'
            }`}
          >
            <Smartphone size={13} /> 6-Digit TOTP
          </button>
          <button
            type="button"
            onClick={() => {
              setMethod('WebAuthn');
              setTouched(false);
            }}
            className={`px-3 py-2 rounded-lg border inline-flex items-center justify-center gap-1.5 cursor-pointer ${
              method === 'WebAuthn'
                ? 'bg-blue-600/20 border-blue-500 text-blue-200'
                : 'bg-[#0b111e] border-[#1e2d48] text-slate-400'
            }`}
          >
            <Fingerprint size={13} /> FIDO2 Touch
          </button>
        </div>

        {method === 'TOTP' ? (
          <label className="block">
            <span className="text-slate-400 block mb-1">Authenticator Code</span>
            <input
              required
              inputMode="numeric"
              maxLength={6}
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              className="w-full px-3 py-2.5 bg-[#070b14] border border-[#1e2d48] rounded-lg text-slate-100 font-mono text-center tracking-[0.25em] focus:outline-none focus:border-blue-500"
            />
          </label>
        ) : (
          <button
            type="button"
            onClick={() => setTouched(true)}
            className={`w-full px-3 py-3 rounded-lg border inline-flex items-center justify-center gap-2 cursor-pointer ${
              touched
                ? 'bg-emerald-950/50 border-emerald-700 text-emerald-300'
                : 'bg-[#070b14] border-[#263a5e] text-slate-200 hover:bg-[#111c33]'
            }`}
          >
            {touched ? (
              <>
                <CheckCircle2 size={15} className="text-emerald-400" /> Key presence confirmed
              </>
            ) : (
              <>
                <Fingerprint size={15} className="text-blue-400" /> Simulate hardware key touch
              </>
            )}
          </button>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onCancel}
            className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={busy || (method === 'WebAuthn' && !touched) || (method === 'TOTP' && code.length !== 6)}
            className="px-4 py-2 text-xs font-medium bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white rounded-lg cursor-pointer"
          >
            {busy ? 'Verifying...' : 'Verify & Continue'}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}
