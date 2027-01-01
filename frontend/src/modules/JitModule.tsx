import { useState } from 'react';
import { ArrowRight, Check, Plus, ShieldAlert, X } from 'lucide-react';
import { ModalShell, Panel, PanelHeader, StatusText, TabStrip } from '../components/ui';
import { apiFetch } from '../api';
import type { Asset, RequestRecord } from '../types';

const WORKFLOW_STEPS = [
  'Request + MFA',
  'Risk Evaluation',
  'Ticket Validation',
  'Maker-Checker',
  'Temp Grant',
  'Recorded Session',
  'Auto-Revoke & Audit',
];

export function JitModule({
  requests,
  assets,
  currentOperator,
  openNewModalSignal,
  onClearNewModalSignal,
  onRefresh,
  onNotify,
}: {
  requests: RequestRecord[];
  assets: Asset[];
  currentOperator: string;
  openNewModalSignal: boolean;
  onClearNewModalSignal: () => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [filter, setFilter] = useState<'ALL' | 'PENDING' | 'APPROVED' | 'REJECTED' | 'REVOKED'>('ALL');
  const [showCreate, setShowCreate] = useState(false);
  const [assetId, setAssetId] = useState(assets[0]?.id ?? '');
  const [ticketReference, setTicketReference] = useState('CHG-2026-4450');
  const [justification, setJustification] = useState('');
  const [requestedMinutes, setRequestedMinutes] = useState(60);
  const [accessLevel, setAccessLevel] = useState<RequestRecord['accessLevel']>('STANDARD_ADMIN');
  const [isBreakGlass, setIsBreakGlass] = useState(false);

  const modalOpen = showCreate || openNewModalSignal;
  const closeModal = () => {
    setShowCreate(false);
    onClearNewModalSignal();
  };

  const filtered = requests.filter((r) => filter === 'ALL' || r.status === filter);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiFetch('/api/v1/access-requests', {
        method: 'POST',
        body: JSON.stringify({
          assetId: assetId || assets[0]?.id,
          ticketReference,
          justification,
          requestedMinutes: Number(requestedMinutes),
          accessLevel,
          isBreakGlass,
        }),
      });
      closeModal();
      setJustification('');
      setIsBreakGlass(false);
      await onRefresh();
      onNotify(`Submitted JIT request by ${currentOperator} (${ticketReference}).`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Request failed', 'error');
    }
  }

  async function handleDecision(req: RequestRecord, decision: 'APPROVE' | 'REJECT' | 'REVOKE') {
    try {
      await apiFetch(`/api/v1/access-requests/${req.id}/decision`, {
        method: 'POST',
        body: JSON.stringify({
          decision,
          comment:
            decision === 'APPROVE'
              ? `Approved by ${currentOperator} under maker-checker controls.`
              : decision === 'REVOKE'
              ? `Revoked early by ${currentOperator}.`
              : `Rejected by ${currentOperator} pending further justification.`,
        }),
      });
      await onRefresh();
      onNotify(`${decision} applied to ${req.assetName} (${req.ticketReference}).`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Decision denied', 'error');
    }
  }

  return (
    <div className="space-y-5">
      {/* Workflow banner */}
      <Panel className="p-4">
        <div className="text-xs font-semibold text-slate-200 mb-3">
          Banking Maker-Checker Approval Workflow
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-300">
          {WORKFLOW_STEPS.map((step, idx) => (
            <div key={step} className="flex items-center gap-2">
              <span className="px-2.5 py-1 rounded-md bg-[#141e33] border border-[#1f304f] text-slate-200 whitespace-nowrap">
                {idx + 1}. {step}
              </span>
              {idx < WORKFLOW_STEPS.length - 1 && <ArrowRight size={12} className="text-slate-600 shrink-0" />}
            </div>
          ))}
        </div>
      </Panel>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabStrip
          active={filter}
          onChange={setFilter}
          tabs={[
            { id: 'ALL', label: 'All', count: requests.length },
            { id: 'PENDING', label: 'Pending', count: requests.filter((r) => r.status === 'PENDING').length },
            { id: 'APPROVED', label: 'Approved', count: requests.filter((r) => r.status === 'APPROVED').length },
            { id: 'REJECTED', label: 'Rejected', count: requests.filter((r) => r.status === 'REJECTED').length },
            { id: 'REVOKED', label: 'Revoked', count: requests.filter((r) => r.status === 'REVOKED').length },
          ]}
        />
        <button
          type="button"
          onClick={() => setShowCreate(true)}
          className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
        >
          <Plus size={14} /> New JIT Request
        </button>
      </div>

      <Panel>
        <PanelHeader
          title="Just-in-Time Access Requests"
          subtitle={`Acting operator: ${currentOperator} · Self-approval is strictly blocked by the backend API.`}
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
              <tr>
                <th className="py-2.5 px-4 font-medium">Target / Ticket</th>
                <th className="py-2.5 px-4 font-medium">Requester</th>
                <th className="py-2.5 px-4 font-medium">Level & Window</th>
                <th className="py-2.5 px-4 font-medium">Approval Chain</th>
                <th className="py-2.5 px-4 font-medium">Risk</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
                <th className="py-2.5 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#172338]">
              {filtered.map((req) => (
                <tr key={req.id} className="hover:bg-[#131d30]">
                  <td className="py-3 px-4">
                    <div className="font-medium text-slate-100 flex items-center gap-1.5">
                      {req.isBreakGlass && <ShieldAlert size={13} className="text-rose-400 shrink-0" />}
                      {req.assetName}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5">{req.ticketReference} · {req.justification}</div>
                  </td>
                  <td className="py-3 px-4">
                    <div className="font-mono text-slate-200">{req.requester}</div>
                    <div className="text-[11px] text-slate-400">{req.department}</div>
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap">
                    {req.accessLevel} · {req.requestedMinutes}m
                  </td>
                  <td className="py-3 px-4 text-slate-300">
                    <div>{req.approvalChain}</div>
                    {req.approver && <div className="text-[11px] text-slate-400">Decided by {req.approver}</div>}
                  </td>
                  <td className="py-3 px-4"><StatusText status={req.riskLevel} /></td>
                  <td className="py-3 px-4"><StatusText status={req.status} /></td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    {req.status === 'PENDING' && (
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => handleDecision(req, 'APPROVE')}
                          className="px-2.5 py-1 text-[11px] font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-md inline-flex items-center gap-1 cursor-pointer"
                        >
                          <Check size={12} /> Approve
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDecision(req, 'REJECT')}
                          className="px-2.5 py-1 text-[11px] font-medium bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-md inline-flex items-center gap-1 cursor-pointer"
                        >
                          <X size={12} /> Reject
                        </button>
                      </div>
                    )}
                    {req.status === 'APPROVED' && (
                      <button
                        type="button"
                        onClick={() => handleDecision(req, 'REVOKE')}
                        className="px-2.5 py-1 text-[11px] font-medium bg-amber-600/20 hover:bg-amber-600/35 border border-amber-700 text-amber-300 rounded-md cursor-pointer"
                      >
                        Revoke Early
                      </button>
                    )}
                    {['REJECTED', 'REVOKED', 'EXPIRED'].includes(req.status) && (
                      <span className="text-[11px] text-slate-500">Closed</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <ModalShell open={modalOpen} title="Submit Just-in-Time Access Request" subtitle={`Request will be recorded under ${currentOperator}. Switch operator in the header to test maker-checker approval.`} onClose={closeModal}>
        <form onSubmit={handleSubmit} className="space-y-3.5 text-xs">
          <label className="block">
            <span className="text-slate-400 block mb-1">Target Banking Asset</span>
            <select
              value={assetId || assets[0]?.id || ''}
              onChange={(e) => setAssetId(e.target.value)}
              className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100"
            >
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.category} · {a.environment})
                </option>
              ))}
            </select>
          </label>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">CBS / ITSM Ticket Ref</span>
              <input required value={ticketReference} onChange={(e) => setTicketReference(e.target.value)} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Duration (5–240 mins)</span>
              <input required type="number" min={5} max={240} value={requestedMinutes} onChange={(e) => setRequestedMinutes(Number(e.target.value))} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono" />
            </label>
          </div>
          <label className="block">
            <span className="text-slate-400 block mb-1">Access Level</span>
            <select value={accessLevel} onChange={(e) => setAccessLevel(e.target.value as RequestRecord['accessLevel'])} className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100">
              <option value="READ_ONLY">READ_ONLY</option>
              <option value="STANDARD_ADMIN">STANDARD_ADMIN</option>
              <option value="ELEVATED_ROOT">ELEVATED_ROOT</option>
              <option value="BREAK_GLASS">BREAK_GLASS (Emergency)</option>
            </select>
          </label>
          <label className="block">
            <span className="text-slate-400 block mb-1">Business Justification</span>
            <textarea required rows={3} value={justification} onChange={(e) => setJustification(e.target.value)} placeholder="Describe change scope and expected outcome..." className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100" />
          </label>
          <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
            <input type="checkbox" checked={isBreakGlass} onChange={(e) => setIsBreakGlass(e.target.checked)} className="accent-rose-500" />
            Flag as emergency break-glass procedure (triggers mandatory post-incident audit)
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={closeModal} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">Submit Request</button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
