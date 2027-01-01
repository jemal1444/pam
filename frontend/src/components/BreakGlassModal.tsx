import { useState } from 'react';
import { KeyRound, ShieldAlert } from 'lucide-react';
import { ModalShell } from './ui';
import { apiFetch } from '../api';
import type { Asset } from '../types';

export function BreakGlassModal({
  open,
  assets,
  currentOperator,
  requireMfa,
  onClose,
  onSuccess,
  onNotify,
}: {
  open: boolean;
  assets: Asset[];
  currentOperator: string;
  requireMfa?: (actionLabel: string, callback: () => Promise<void>) => void;
  onClose: () => void;
  onSuccess: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [assetId, setAssetId] = useState(assets[0]?.id ?? '');
  const [ticketReference, setTicketReference] = useState(`INC-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 8999)}`);
  const [dualCustodyCode, setDualCustodyCode] = useState('');
  const [requestedMinutes, setRequestedMinutes] = useState(30);
  const [justification, setJustification] = useState('');
  const [busy, setBusy] = useState(false);

  const selectedAssetId = assetId || assets[0]?.id || '';

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedAssetId) {
      onNotify('Register at least one banking asset before initiating Break-Glass.', 'error');
      return;
    }
    if (dualCustodyCode.trim().length < 6) {
      onNotify('Enter a valid dual-custody authorization code (minimum 6 characters).', 'error');
      return;
    }

    const execute = async () => {
      setBusy(true);
      try {
        await apiFetch('/api/v1/access-requests', {
          method: 'POST',
          body: JSON.stringify({
            assetId: selectedAssetId,
            ticketReference: ticketReference.trim(),
            justification: justification.trim(),
            requestedMinutes: Number(requestedMinutes),
            accessLevel: 'BREAK_GLASS',
            isBreakGlass: true,
            dualCustodyCode: dualCustodyCode.trim(),
          }),
        });
        setDualCustodyCode('');
        setJustification('');
        onClose();
        await onSuccess();
        onNotify(`Emergency Break-Glass request logged (${ticketReference.trim()}) and routed for dual-custody approval.`, 'success');
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Break-Glass submission failed', 'error');
      } finally {
        setBusy(false);
      }
    };

    if (requireMfa) {
      requireMfa(`Emergency Break-Glass initiation (${ticketReference.trim()})`, execute);
    } else {
      void execute();
    }
  }

  return (
    <ModalShell
      open={open}
      title="Emergency Break-Glass Access"
      subtitle={`Initiated by ${currentOperator}. Dual-custody code and incident justification are immutably audit-logged.`}
      onClose={onClose}
    >
      <div className="mb-4 rounded-lg bg-rose-950/50 border border-rose-700/70 px-4 py-3 text-sm text-rose-100 flex items-start gap-2.5">
        <ShieldAlert size={18} className="text-rose-400 shrink-0 mt-0.5" />
        <div>
          High-severity emergency workflow. This triggers immediate SOC alerting, a 10-minute SLA approval window, and mandatory dual-custody sign-off.
        </div>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4 text-sm">
        <label className="block">
          <span className="text-slate-300 block mb-1.5 font-medium">Critical Target System</span>
          <select
            required
            value={selectedAssetId}
            onChange={(e) => setAssetId(e.target.value)}
            className="w-full px-3.5 py-2.5 bg-[#0a101d] border border-[#243657] rounded-lg text-white"
          >
            {assets.length === 0 ? (
              <option value="">No assets registered</option>
            ) : (
              assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.category} · {a.environment} · {a.criticality})
                </option>
              ))
            )}
          </select>
        </label>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
          <label className="block">
            <span className="text-slate-300 block mb-1.5 font-medium">Incident / Ticket Ref</span>
            <input
              required
              value={ticketReference}
              onChange={(e) => setTicketReference(e.target.value)}
              placeholder="INC-2027-9901"
              className="w-full px-3.5 py-2.5 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono"
            />
          </label>
          <label className="block">
            <span className="text-slate-300 block mb-1.5 font-medium">Emergency Window (mins)</span>
            <input
              required
              type="number"
              min={10}
              max={120}
              value={requestedMinutes}
              onChange={(e) => setRequestedMinutes(Number(e.target.value))}
              className="w-full px-3.5 py-2.5 bg-[#0a101d] border border-[#243657] rounded-lg text-white font-mono"
            />
          </label>
        </div>

        <label className="block">
          <span className="text-slate-300 block mb-1.5 font-medium flex items-center gap-1.5">
            <KeyRound size={15} className="text-rose-400" />
            Dual-Custody Authorization Code
          </span>
          <input
            required
            type="password"
            minLength={6}
            value={dualCustodyCode}
            onChange={(e) => setDualCustodyCode(e.target.value)}
            placeholder="Enter custodian sealed code (min 6 chars)"
            className="w-full px-3.5 py-2.5 bg-[#0a101d] border border-rose-700/70 rounded-lg text-white font-mono placeholder:text-slate-500"
          />
        </label>

        <label className="block">
          <span className="text-slate-300 block mb-1.5 font-medium">Emergency Justification</span>
          <textarea
            required
            rows={3}
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            placeholder="Describe active outage, financial impact, and exact emergency action required..."
            className="w-full px-3.5 py-2.5 bg-[#0a101d] border border-[#243657] rounded-lg text-white placeholder:text-slate-500"
          />
        </label>

        <div className="flex justify-end gap-2.5 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 text-sm text-slate-300 border border-[#243657] rounded-lg hover:text-white cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={busy || assets.length === 0}
            className="px-4 py-2 text-sm font-semibold bg-rose-600 hover:bg-rose-500 disabled:opacity-40 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
          >
            <ShieldAlert size={15} />
            {busy ? 'Submitting...' : 'Activate Break-Glass'}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}
