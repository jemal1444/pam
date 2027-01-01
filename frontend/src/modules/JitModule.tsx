import { useEffect, useState } from 'react';
import {
  ArrowRight,
  CalendarClock,
  Check,
  Clock,
  Pause,
  Pencil,
  Play,
  Plus,
  ShieldAlert,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import { KpiTile, ModalShell, Panel, PanelHeader, StatusText, TabStrip } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, getOperatorRoles, permissionDeniedReason } from '../rbac';
import type { Asset, RecurringSchedule, RequestRecord, ScheduleFrequency } from '../types';

const DAY_LABELS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

function formatScheduleCadence(s: RecurringSchedule): string {
  if (s.frequency === 'DAILY') return `Daily · ${s.startTimeUtc} UTC`;
  if (s.frequency === 'WEEKLY') {
    const days = s.daysOfWeek.length > 0 ? s.daysOfWeek.map((d) => DAY_LABELS[d] ?? '').join(', ') : 'Sat';
    return `Weekly (${days}) · ${s.startTimeUtc} UTC`;
  }
  return `Monthly (Day ${s.dayOfMonth}) · ${s.startTimeUtc} UTC`;
}

const WORKFLOW_STEPS = [
  'Request + MFA',
  'Risk Evaluation',
  'Ticket Validation',
  'Multi-Level Chain',
  'Temp Grant',
  'Recorded Session',
  'Auto-Revoke & Audit',
];

function formatCountdown(isoTarget: string | null, nowMs: number): { text: string; expired: boolean; urgent: boolean } {
  if (!isoTarget) return { text: '—', expired: false, urgent: false };
  const diff = new Date(isoTarget).getTime() - nowMs;
  if (diff <= 0) return { text: '00:00', expired: true, urgent: true };
  const totalSec = Math.floor(diff / 1000);
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const text =
    hrs > 0
      ? `${String(hrs).padStart(2, '0')}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`
      : `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  return { text, expired: false, urgent: diff <= 10 * 60_000 };
}

export function JitModule({
  requests,
  schedules,
  assets,
  currentOperator,
  openNewModalSignal,
  onClearNewModalSignal,
  onLaunchSession,
  onOpenBreakGlass,
  onInspect,
  onRefresh,
  onNotify,
  requireMfa,
}: {
  requests: RequestRecord[];
  schedules: RecurringSchedule[];
  assets: Asset[];
  currentOperator: string;
  openNewModalSignal: boolean;
  onClearNewModalSignal: () => void;
  onLaunchSession: (req: RequestRecord) => Promise<void>;
  onOpenBreakGlass?: () => void;
  onInspect: (req: RequestRecord) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
  requireMfa?: (actionLabel: string, callback: () => Promise<void>) => void;
}) {
  const [viewMode, setViewMode] = useState<'requests' | 'schedules'>('requests');
  const [filter, setFilter] = useState<'ALL' | 'PENDING' | 'APPROVED' | 'REJECTED' | 'REVOKED' | 'EXPIRED'>('ALL');
  const [showCreate, setShowCreate] = useState(false);
  const [assetId, setAssetId] = useState(assets[0]?.id ?? '');
  const [ticketReference, setTicketReference] = useState('CHG-2027-4450');
  const [justification, setJustification] = useState('');
  const [requestedMinutes, setRequestedMinutes] = useState(60);
  const [accessLevel, setAccessLevel] = useState<RequestRecord['accessLevel']>('STANDARD_ADMIN');
  const [isBreakGlass, setIsBreakGlass] = useState(false);
  const [nowMs, setNowMs] = useState(Date.now());

  const [decisionTarget, setDecisionTarget] = useState<{ req: RequestRecord; action: 'APPROVE' | 'REJECT' | 'REVOKE' } | null>(null);
  const [decisionComment, setDecisionComment] = useState('');
  const [launchingId, setLaunchingId] = useState<string | null>(null);

  // Recurring maintenance schedule state
  const [scheduleModalOpen, setScheduleModalOpen] = useState(false);
  const [editingScheduleId, setEditingScheduleId] = useState<string | null>(null);
  const [schName, setSchName] = useState('');
  const [schAssetId, setSchAssetId] = useState(assets[0]?.id ?? '');
  const [schTicket, setSchTicket] = useState('MNT-2027-0400');
  const [schAccessLevel, setSchAccessLevel] = useState<RequestRecord['accessLevel']>('STANDARD_ADMIN');
  const [schFrequency, setSchFrequency] = useState<ScheduleFrequency>('WEEKLY');
  const [schDaysOfWeek, setSchDaysOfWeek] = useState<number[]>([6]);
  const [schDayOfMonth, setSchDayOfMonth] = useState(1);
  const [schStartTimeUtc, setSchStartTimeUtc] = useState('02:00');
  const [schDurationMins, setSchDurationMins] = useState(60);
  const [schEndDate, setSchEndDate] = useState('2027-12-31');
  const [schJustification, setSchJustification] = useState('');
  const [schBusyId, setSchBusyId] = useState<string | null>(null);

  const canRequest = canPerform(currentOperator, 'jit:request');
  const canApprove = canPerform(currentOperator, 'jit:approve');
  const canRevoke = canPerform(currentOperator, 'jit:revoke');
  const canLaunch = canPerform(currentOperator, 'session:launch');
  const opRoles = getOperatorRoles(currentOperator);

  useEffect(() => {
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);

  // Auto-revoke expired approved grants on the backend once their live countdown crosses 00:00
  useEffect(() => {
    const hasNewlyExpired = requests.some(
      (r) => r.status === 'APPROVED' && r.expiresAt && new Date(r.expiresAt).getTime() <= nowMs,
    );
    if (hasNewlyExpired) {
      void onRefresh();
    }
  }, [nowMs, requests, onRefresh]);

  const modalOpen = showCreate || openNewModalSignal;
  const closeModal = () => {
    setShowCreate(false);
    onClearNewModalSignal();
  };

  const enriched = requests.map((r) => {
    const expCountdown = formatCountdown(r.expiresAt, nowMs);
    const slaCountdown = formatCountdown(r.slaExpiresAt, nowMs);
    const effectiveStatus =
      r.status === 'APPROVED' && r.expiresAt && expCountdown.expired ? 'EXPIRED' : r.status;
    return { ...r, effectiveStatus, expCountdown, slaCountdown };
  });

  const filtered = enriched.filter((r) => filter === 'ALL' || r.effectiveStatus === filter);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const emergency = isBreakGlass || accessLevel === 'BREAK_GLASS';
    const execute = async () => {
      try {
        await apiFetch('/api/v1/access-requests', {
          method: 'POST',
          body: JSON.stringify({
            assetId: assetId || assets[0]?.id,
            ticketReference,
            justification,
            requestedMinutes: Number(requestedMinutes),
            accessLevel,
            isBreakGlass: emergency,
          }),
        });
        closeModal();
        setJustification('');
        setIsBreakGlass(false);
        await onRefresh();
        onNotify(`Submitted multi-level JIT request by ${currentOperator} (${ticketReference}).`, 'success');
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Request failed', 'error');
      }
    };
    if (emergency && requireMfa) {
      requireMfa(`Submit emergency Break-Glass request (${ticketReference})`, execute);
    } else {
      void execute();
    }
  }

  function openDecision(req: RequestRecord, action: 'APPROVE' | 'REJECT' | 'REVOKE') {
    setDecisionTarget({ req, action });
    setDecisionComment(
      action === 'APPROVE'
        ? `Approved stage under maker-checker controls by ${currentOperator}.`
        : action === 'REVOKE'
        ? `Revoked early by ${currentOperator}.`
        : `Rejected pending further change scope justification.`,
    );
  }

  function submitDecision(e: React.FormEvent) {
    e.preventDefault();
    if (!decisionTarget) return;
    const target = decisionTarget;
    const comment = decisionComment;
    const execute = async () => {
      try {
        await apiFetch(`/api/v1/access-requests/${target.req.id}/decision`, {
          method: 'POST',
          body: JSON.stringify({
            decision: target.action,
            comment,
          }),
        });
        setDecisionTarget(null);
        await onRefresh();
        onNotify(`${target.action} applied to ${target.req.assetName} (${target.req.ticketReference}).`, 'success');
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Decision denied', 'error');
      }
    };
    if (requireMfa) {
      requireMfa(`${target.action} JIT request for ${target.req.assetName} (${target.req.ticketReference})`, execute);
    } else {
      void execute();
    }
  }

  async function handleLaunch(req: RequestRecord) {
    setLaunchingId(req.id);
    try {
      await onLaunchSession(req);
    } finally {
      setLaunchingId(null);
    }
  }

  function openNewScheduleModal() {
    setEditingScheduleId(null);
    setSchName('');
    setSchAssetId(assets[0]?.id ?? '');
    setSchTicket(`MNT-2027-${Math.floor(400 + Math.random() * 599)}`);
    setSchAccessLevel('STANDARD_ADMIN');
    setSchFrequency('WEEKLY');
    setSchDaysOfWeek([6]);
    setSchDayOfMonth(1);
    setSchStartTimeUtc('02:00');
    setSchDurationMins(60);
    setSchEndDate('2027-12-31');
    setSchJustification('');
    setScheduleModalOpen(true);
  }

  function openEditScheduleModal(s: RecurringSchedule) {
    setEditingScheduleId(s.id);
    setSchName(s.name);
    setSchAssetId(s.assetId);
    setSchTicket(s.ticketReference);
    setSchAccessLevel(s.accessLevel);
    setSchFrequency(s.frequency);
    setSchDaysOfWeek(s.daysOfWeek.length > 0 ? [...s.daysOfWeek] : [6]);
    setSchDayOfMonth(s.dayOfMonth || 1);
    setSchStartTimeUtc(s.startTimeUtc);
    setSchDurationMins(s.durationMinutes);
    setSchEndDate(s.endDate ?? '');
    setSchJustification(s.justification);
    setScheduleModalOpen(true);
  }

  function toggleWeekday(day: number) {
    setSchDaysOfWeek((prev) =>
      prev.includes(day) ? (prev.length > 1 ? prev.filter((d) => d !== day) : prev) : [...prev, day].sort((a, b) => a - b),
    );
  }

  async function handleSaveSchedule(e: React.FormEvent) {
    e.preventDefault();
    const payload = {
      name: schName.trim(),
      assetId: schAssetId || assets[0]?.id,
      ticketReference: schTicket.trim(),
      accessLevel: schAccessLevel,
      frequency: schFrequency,
      daysOfWeek: schFrequency === 'WEEKLY' ? schDaysOfWeek : [],
      dayOfMonth: Number(schDayOfMonth),
      startTimeUtc: schStartTimeUtc,
      durationMinutes: Number(schDurationMins),
      endDate: schEndDate.trim() || null,
      justification: schJustification.trim(),
    };
    try {
      if (editingScheduleId) {
        await apiFetch(`/api/v1/access-schedules/${editingScheduleId}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onNotify(`Updated recurring maintenance window "${payload.name}".`, 'success');
      } else {
        await apiFetch('/api/v1/access-schedules', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onNotify(`Scheduled recurring JIT maintenance window "${payload.name}".`, 'success');
      }
      setScheduleModalOpen(false);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to save schedule', 'error');
    }
  }

  async function handleApproveSchedule(s: RecurringSchedule, decision: 'APPROVE' | 'REJECT') {
    setSchBusyId(s.id);
    try {
      await apiFetch(`/api/v1/access-schedules/${s.id}/approve`, {
        method: 'POST',
        body: JSON.stringify({ decision }),
      });
      await onRefresh();
      onNotify(
        decision === 'APPROVE'
          ? `Pre-authorized maintenance window "${s.name}".`
          : `Rejected maintenance window "${s.name}".`,
        'success',
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Schedule decision denied', 'error');
    } finally {
      setSchBusyId(null);
    }
  }

  async function handleToggleScheduleStatus(s: RecurringSchedule) {
    setSchBusyId(s.id);
    const nextStatus = s.status === 'ACTIVE' ? 'PAUSED' : 'ACTIVE';
    try {
      await apiFetch(`/api/v1/access-schedules/${s.id}`, {
        method: 'PUT',
        body: JSON.stringify({ status: nextStatus }),
      });
      await onRefresh();
      onNotify(`Schedule "${s.name}" ${nextStatus === 'ACTIVE' ? 'resumed' : 'paused'}.`, 'info');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to update schedule', 'error');
    } finally {
      setSchBusyId(null);
    }
  }

  async function handleTriggerSchedule(s: RecurringSchedule) {
    setSchBusyId(s.id);
    try {
      const res = await apiFetch<{ request: RequestRecord }>(`/api/v1/access-schedules/${s.id}/trigger`, {
        method: 'POST',
      });
      await onRefresh();
      setViewMode('requests');
      onNotify(`Spawned active ${res.request.requestedMinutes}m JIT grant (${res.request.ticketReference}) from "${s.name}".`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to trigger schedule', 'error');
    } finally {
      setSchBusyId(null);
    }
  }

  async function handleDeleteSchedule(s: RecurringSchedule) {
    setSchBusyId(s.id);
    try {
      await apiFetch(`/api/v1/access-schedules/${s.id}`, { method: 'DELETE' });
      await onRefresh();
      onNotify(`Deleted recurring maintenance window "${s.name}".`, 'info');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Delete denied', 'error');
    } finally {
      setSchBusyId(null);
    }
  }

  const activeSchedulesCount = schedules.filter((s) => s.status === 'ACTIVE').length;
  const approvedSchedulesCount = schedules.filter((s) => s.approvalStatus === 'APPROVED').length;
  const pendingSchedulesCount = schedules.filter((s) => s.approvalStatus === 'PENDING').length;
  const totalScheduledRuns = schedules.reduce((acc, s) => acc + s.runCount, 0);

  return (
    <div className="space-y-5">
      <Panel className="p-4">
        <div className="text-xs font-semibold text-slate-200 mb-3">
          Multi-Level Maker-Checker Approval Workflow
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

      {/* Top-level JIT View Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center bg-[#0f1625] border border-[#1e2d48] rounded-lg p-1 gap-1">
          <button
            type="button"
            onClick={() => setViewMode('requests')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
              viewMode === 'requests' ? 'bg-[#1a2944] text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Live Requests ({enriched.length})
          </button>
          <button
            type="button"
            onClick={() => setViewMode('schedules')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
              viewMode === 'schedules' ? 'bg-[#1a2944] text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <CalendarClock size={13} />
            Recurring Maintenance Windows ({schedules.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onOpenBreakGlass && (
            <button
              type="button"
              onClick={onOpenBreakGlass}
              className="px-3.5 py-2 text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              <ShieldAlert size={14} /> Break-Glass
            </button>
          )}
          {viewMode === 'requests' ? (
            <button
              type="button"
              disabled={!canRequest}
              title={canRequest ? 'Submit new JIT request' : permissionDeniedReason(currentOperator, 'jit:request')}
              onClick={() => setShowCreate(true)}
              className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Plus size={14} /> New JIT Request
            </button>
          ) : (
            <button
              type="button"
              disabled={!canRequest}
              title={canRequest ? 'Schedule a recurring maintenance window' : permissionDeniedReason(currentOperator, 'jit:request')}
              onClick={openNewScheduleModal}
              className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Plus size={14} /> Schedule Window
            </button>
          )}
        </div>
      </div>

      {viewMode === 'requests' && (
        <>
          <TabStrip
            active={filter}
            onChange={setFilter}
            tabs={[
              { id: 'ALL', label: 'All', count: enriched.length },
              { id: 'PENDING', label: 'Pending', count: enriched.filter((r) => r.effectiveStatus === 'PENDING').length },
              { id: 'APPROVED', label: 'Active', count: enriched.filter((r) => r.effectiveStatus === 'APPROVED').length },
              { id: 'EXPIRED', label: 'Expired', count: enriched.filter((r) => r.effectiveStatus === 'EXPIRED').length },
              { id: 'REJECTED', label: 'Rejected', count: enriched.filter((r) => r.effectiveStatus === 'REJECTED').length },
              { id: 'REVOKED', label: 'Revoked', count: enriched.filter((r) => r.effectiveStatus === 'REVOKED').length },
            ]}
          />

      <Panel>
        <PanelHeader
          title="Just-in-Time Access Requests"
          subtitle={`Acting operator: ${currentOperator} (${opRoles.join(', ')}) · Dual-custody stages require distinct identities.`}
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
              <tr>
                <th className="py-2.5 px-4 font-medium">Target / Ticket</th>
                <th className="py-2.5 px-4 font-medium">Requester</th>
                <th className="py-2.5 px-4 font-medium">Level & Timer</th>
                <th className="py-2.5 px-4 font-medium">Approval Stages</th>
                <th className="py-2.5 px-4 font-medium">Risk</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
                <th className="py-2.5 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#172338]">
              {filtered.map((req) => {
                const steps = req.approvalSteps ?? [];
                const nextPending = steps.find((s) => s.status === 'PENDING');
                const isSelf = req.requester === currentOperator;
                const alreadySigned = steps.some((s) => s.status === 'APPROVED' && s.approver === currentOperator);
                const roleMatchesStep =
                  !nextPending ||
                  nextPending.requiredRoles.length === 0 ||
                  nextPending.requiredRoles.some((role) => opRoles.includes(role));
                const approveBlockReason = !canApprove
                  ? permissionDeniedReason(currentOperator, 'jit:approve')
                  : isSelf
                  ? 'Self-approval blocked (maker ≠ checker)'
                  : alreadySigned
                  ? 'Dual-custody requires a second distinct approver'
                  : !roleMatchesStep && nextPending
                  ? `Stage ${nextPending.stage} requires: ${nextPending.requiredRoles.join(', ')}`
                  : '';

                return (
                  <tr
                    key={req.id}
                    onClick={() => onInspect(req)}
                    className="hover:bg-[#131d30] cursor-pointer"
                  >
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-100 flex items-center gap-1.5">
                        {req.isBreakGlass && <ShieldAlert size={13} className="text-rose-400 shrink-0" />}
                        {req.assetName}
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5 max-w-[260px] truncate">
                        {req.ticketReference} · {req.justification}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-mono text-slate-200">{req.requester}</div>
                      <div className="text-[11px] text-slate-400">{req.department}</div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="font-mono text-slate-300">{req.accessLevel} · {req.requestedMinutes}m</div>
                      {req.effectiveStatus === 'PENDING' && req.slaExpiresAt && (
                        <div className={`text-[11px] font-mono tabular-nums inline-flex items-center gap-1 mt-0.5 ${req.slaCountdown.urgent ? 'text-rose-400' : 'text-amber-400'}`}>
                          <Clock size={11} /> SLA {req.slaCountdown.expired ? 'Breached' : req.slaCountdown.text}
                        </div>
                      )}
                      {req.effectiveStatus === 'APPROVED' && req.expiresAt && (
                        <div className={`text-[11px] font-mono tabular-nums inline-flex items-center gap-1 mt-0.5 ${req.expCountdown.urgent ? 'text-amber-400' : 'text-emerald-400'}`}>
                          <Clock size={11} /> {req.expCountdown.text} left
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <div className="space-y-1">
                        {steps.map((s) => (
                          <div key={s.stage} className="flex items-center gap-1.5 text-[11px]">
                            <span className={`font-mono font-semibold ${s.status === 'APPROVED' ? 'text-emerald-400' : s.status === 'REJECTED' ? 'text-rose-400' : 'text-amber-400'}`}>
                              S{s.stage}
                            </span>
                            <span className="text-slate-300 truncate max-w-[160px]">{s.label}</span>
                            {s.approver && (
                              <span className="text-slate-500 font-mono">({s.approver})</span>
                            )}
                          </div>
                        ))}
                      </div>
                    </td>
                    <td className="py-3 px-4"><StatusText status={req.riskLevel} /></td>
                    <td className="py-3 px-4"><StatusText status={req.effectiveStatus} /></td>
                    <td
                      className="py-3 px-4 text-right whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {req.effectiveStatus === 'PENDING' && (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={Boolean(approveBlockReason)}
                            title={approveBlockReason || `Approve Stage ${nextPending?.stage ?? 1}`}
                            onClick={() => openDecision(req, 'APPROVE')}
                            className="px-2.5 py-1 text-[11px] font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                          >
                            <Check size={12} /> {nextPending ? `Approve S${nextPending.stage}` : 'Approve'}
                          </button>
                          <button
                            type="button"
                            disabled={!canApprove || isSelf}
                            title={!canApprove ? permissionDeniedReason(currentOperator, 'jit:approve') : isSelf ? 'Self-decision blocked' : 'Reject request'}
                            onClick={() => openDecision(req, 'REJECT')}
                            className="px-2.5 py-1 text-[11px] font-medium bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                          >
                            <X size={12} /> Reject
                          </button>
                        </div>
                      )}
                      {req.effectiveStatus === 'APPROVED' && (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={!canLaunch || launchingId === req.id}
                            title={canLaunch ? 'Launch interactive brokered session' : permissionDeniedReason(currentOperator, 'session:launch')}
                            onClick={() => handleLaunch(req)}
                            className="px-2.5 py-1 text-[11px] font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                          >
                            <Play size={11} /> Launch
                          </button>
                          <button
                            type="button"
                            disabled={!canRevoke}
                            title={canRevoke ? 'Revoke grant immediately' : permissionDeniedReason(currentOperator, 'jit:revoke')}
                            onClick={() => openDecision(req, 'REVOKE')}
                            className="px-2.5 py-1 text-[11px] font-medium bg-amber-600/20 hover:bg-amber-600/35 border border-amber-700 text-amber-300 rounded-md cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                          >
                            Revoke
                          </button>
                        </div>
                      )}
                      {['REJECTED', 'REVOKED', 'EXPIRED'].includes(req.effectiveStatus) && (
                        <span className="text-[11px] text-slate-500">Closed</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>
        </>
      )}

      {viewMode === 'schedules' && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
            <KpiTile label="Active Windows" value={String(activeSchedulesCount)} meta={`${schedules.length} total schedules`} tone="accent" />
            <KpiTile label="Pre-Authorized" value={String(approvedSchedulesCount)} meta="Maker-checker signed off" tone="good" />
            <KpiTile label="Pending Approval" value={String(pendingSchedulesCount)} meta="Requires distinct approver" tone={pendingSchedulesCount > 0 ? 'warn' : 'default'} />
            <KpiTile label="Completed Runs" value={String(totalScheduledRuns)} meta="Auto-expiring grants issued" />
          </div>

          <Panel>
            <PanelHeader
              title="Recurring JIT Maintenance Windows"
              subtitle="Pre-authorized time-bound access schedules for routine CBS, database, and network maintenance. Material edits automatically trigger re-approval."
            />
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Maintenance Window</th>
                    <th className="py-2.5 px-4 font-medium">Requester</th>
                    <th className="py-2.5 px-4 font-medium">Cadence & Duration</th>
                    <th className="py-2.5 px-4 font-medium">Next Run (UTC)</th>
                    <th className="py-2.5 px-4 font-medium">Approval</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#172338]">
                  {schedules.map((s) => {
                    const isSelf = s.requester === currentOperator;
                    const canApproveSch = canApprove && !isSelf;
                    const canEditSch = canRequest || canApprove;
                    const canDeleteSch = canRevoke || (canRequest && isSelf);
                    const isBusy = schBusyId === s.id;
                    return (
                      <tr key={s.id} className="hover:bg-[#131d30]">
                        <td className="py-3 px-4">
                          <div className="font-medium text-slate-100">{s.name}</div>
                          <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                            {s.assetName} · {s.ticketReference} · {s.accessLevel}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="font-mono text-slate-200">{s.requester}</div>
                          <div className="text-[11px] text-slate-400">{s.department}</div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="font-mono text-slate-200">{formatScheduleCadence(s)}</div>
                          <div className="text-[11px] text-slate-400 font-mono">
                            {s.durationMinutes}m window · {s.runCount} runs{s.endDate ? ` · until ${s.endDate}` : ''}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono tabular-nums text-[11px] text-slate-300 whitespace-nowrap">
                          {s.nextRunAt.slice(0, 16).replace('T', ' ')}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <StatusText status={s.approvalStatus} />
                          {s.approvedBy && (
                            <div className="text-[10px] font-mono text-slate-500 mt-0.5">by {s.approvedBy}</div>
                          )}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <StatusText status={s.status} />
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            {s.approvalStatus === 'PENDING' && (
                              <>
                                <button
                                  type="button"
                                  disabled={!canApproveSch || isBusy}
                                  title={!canApprove ? permissionDeniedReason(currentOperator, 'jit:approve') : isSelf ? 'Self-approval blocked (maker ≠ checker)' : 'Pre-authorize window'}
                                  onClick={() => handleApproveSchedule(s, 'APPROVE')}
                                  className="px-2 py-1 text-[11px] font-medium bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-700 text-emerald-300 rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                                >
                                  <Check size={11} /> Approve
                                </button>
                                <button
                                  type="button"
                                  disabled={!canApproveSch || isBusy}
                                  title={!canApprove ? permissionDeniedReason(currentOperator, 'jit:approve') : isSelf ? 'Self-decision blocked' : 'Reject window'}
                                  onClick={() => handleApproveSchedule(s, 'REJECT')}
                                  className="px-2 py-1 text-[11px] font-medium bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-md cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                                >
                                  Reject
                                </button>
                              </>
                            )}
                            {s.approvalStatus === 'APPROVED' && s.status === 'ACTIVE' && (
                              <button
                                type="button"
                                disabled={!canEditSch || isBusy}
                                title="Trigger this maintenance window immediately and spawn an active JIT grant"
                                onClick={() => handleTriggerSchedule(s)}
                                className="px-2.5 py-1 text-[11px] font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md inline-flex items-center gap-1 cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                              >
                                <Zap size={11} /> Run Now
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={!canEditSch || isBusy}
                              title={s.status === 'ACTIVE' ? 'Pause schedule' : 'Resume schedule'}
                              onClick={() => handleToggleScheduleStatus(s)}
                              className="p-1.5 text-slate-300 hover:text-white bg-[#131d33] border border-[#223354] rounded-md cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                            >
                              {s.status === 'ACTIVE' ? <Pause size={12} /> : <Play size={12} />}
                            </button>
                            <button
                              type="button"
                              disabled={!canEditSch || isBusy}
                              title="Edit recurring window"
                              onClick={() => openEditScheduleModal(s)}
                              className="p-1.5 text-slate-300 hover:text-white bg-[#131d33] border border-[#223354] rounded-md cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                            >
                              <Pencil size={12} />
                            </button>
                            <button
                              type="button"
                              disabled={!canDeleteSch || isBusy}
                              title={canDeleteSch ? 'Delete schedule' : permissionDeniedReason(currentOperator, 'jit:revoke')}
                              onClick={() => handleDeleteSchedule(s)}
                              className="p-1.5 text-rose-300 hover:text-rose-200 bg-rose-950/30 border border-rose-900/70 rounded-md cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {schedules.length === 0 && (
                    <tr>
                      <td colSpan={7} className="py-10 text-center text-slate-500">
                        No recurring maintenance windows scheduled yet. Click <span className="text-slate-300 font-medium">Schedule Window</span> to add one.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      <ModalShell open={modalOpen} title="Submit Just-in-Time Access Request" subtitle={`Request will be recorded under ${currentOperator}. PROD & SWIFT targets trigger a 2-stage approval chain.`} onClose={closeModal}>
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
            Flag as emergency break-glass procedure (triggers mandatory dual custody)
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={closeModal} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">Submit Request</button>
          </div>
        </form>
      </ModalShell>

      <ModalShell
        open={Boolean(decisionTarget)}
        title={decisionTarget ? `${decisionTarget.action} — ${decisionTarget.req.assetName}` : ''}
        subtitle={decisionTarget ? `Ticket ${decisionTarget.req.ticketReference} · Acting identity: ${currentOperator}` : ''}
        onClose={() => setDecisionTarget(null)}
      >
        <form onSubmit={submitDecision} className="space-y-3.5 text-xs">
          <label className="block">
            <span className="text-slate-400 block mb-1">Audit Decision Rationale</span>
            <textarea
              required
              rows={3}
              value={decisionComment}
              onChange={(e) => setDecisionComment(e.target.value)}
              className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100"
            />
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setDecisionTarget(null)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">Cancel</button>
            <button
              type="submit"
              className={`px-4 py-2 text-xs font-medium text-white rounded-lg cursor-pointer ${
                decisionTarget?.action === 'REJECT'
                  ? 'bg-rose-600 hover:bg-rose-500'
                  : decisionTarget?.action === 'REVOKE'
                  ? 'bg-amber-600 hover:bg-amber-500'
                  : 'bg-emerald-600 hover:bg-emerald-500'
              }`}
            >
              Confirm {decisionTarget?.action}
            </button>
          </div>
        </form>
      </ModalShell>

      {/* Create / Edit Recurring Maintenance Window Modal */}
      <ModalShell
        open={scheduleModalOpen}
        title={editingScheduleId ? 'Edit Recurring Maintenance Window' : 'Schedule Recurring JIT Maintenance Window'}
        subtitle="Routine windows require independent maker-checker approval before spawning active grants. Changing cadence, time, duration, or level resets approval."
        onClose={() => setScheduleModalOpen(false)}
      >
        <form onSubmit={handleSaveSchedule} className="space-y-3.5 text-xs">
          <label className="block">
            <span className="text-slate-400 block mb-1">Maintenance Window Name</span>
            <input
              required
              value={schName}
              onChange={(e) => setSchName(e.target.value)}
              placeholder="e.g. Weekend CBS Index & Backup Verification"
              className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100"
            />
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Target Banking Asset</span>
              <select
                value={schAssetId || assets[0]?.id || ''}
                disabled={Boolean(editingScheduleId)}
                onChange={(e) => setSchAssetId(e.target.value)}
                className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 disabled:opacity-60"
              >
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.environment})
                  </option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Maintenance Ticket Ref</span>
              <input
                required
                value={schTicket}
                onChange={(e) => setSchTicket(e.target.value)}
                className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono"
              />
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Frequency</span>
              <select
                value={schFrequency}
                onChange={(e) => setSchFrequency(e.target.value as ScheduleFrequency)}
                className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100"
              >
                <option value="DAILY">Daily</option>
                <option value="WEEKLY">Weekly</option>
                <option value="MONTHLY">Monthly</option>
              </select>
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Start Time (UTC)</span>
              <input
                required
                type="time"
                value={schStartTimeUtc}
                onChange={(e) => setSchStartTimeUtc(e.target.value)}
                className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Duration (5–240m)</span>
              <input
                required
                type="number"
                min={5}
                max={240}
                value={schDurationMins}
                onChange={(e) => setSchDurationMins(Number(e.target.value))}
                className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono"
              />
            </label>
          </div>

          {schFrequency === 'WEEKLY' && (
            <div>
              <span className="text-slate-400 block mb-1.5">Days of Week (UTC)</span>
              <div className="flex flex-wrap gap-1.5">
                {DAY_LABELS.map((label, idx) => {
                  const selected = schDaysOfWeek.includes(idx);
                  return (
                    <button
                      key={label}
                      type="button"
                      onClick={() => toggleWeekday(idx)}
                      className={`px-2.5 py-1 text-[11px] font-mono rounded-md border cursor-pointer ${
                        selected
                          ? 'bg-blue-600/30 border-blue-500 text-blue-200'
                          : 'bg-[#0b111e] border-[#1e2d48] text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {schFrequency === 'MONTHLY' && (
            <label className="block">
              <span className="text-slate-400 block mb-1">Day of Month (1–28)</span>
              <input
                required
                type="number"
                min={1}
                max={28}
                value={schDayOfMonth}
                onChange={(e) => setSchDayOfMonth(Number(e.target.value))}
                className="w-32 px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono"
              />
            </label>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Access Level</span>
              <select
                value={schAccessLevel}
                onChange={(e) => setSchAccessLevel(e.target.value as RequestRecord['accessLevel'])}
                className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100"
              >
                <option value="READ_ONLY">READ_ONLY</option>
                <option value="STANDARD_ADMIN">STANDARD_ADMIN</option>
                <option value="ELEVATED_ROOT">ELEVATED_ROOT</option>
              </select>
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">End Date (optional)</span>
              <input
                type="date"
                value={schEndDate}
                onChange={(e) => setSchEndDate(e.target.value)}
                className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 font-mono"
              />
            </label>
          </div>

          <label className="block">
            <span className="text-slate-400 block mb-1">Routine Maintenance Justification</span>
            <textarea
              required
              rows={3}
              value={schJustification}
              onChange={(e) => setSchJustification(e.target.value)}
              placeholder="Explain the recurring maintenance task and risk controls..."
              className="w-full px-3 py-2 bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100"
            />
          </label>

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setScheduleModalOpen(false)} className="px-4 py-2 text-xs text-slate-300 border border-[#1e2d48] rounded-lg cursor-pointer">
              Cancel
            </button>
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer">
              {editingScheduleId ? 'Save Window' : 'Create Window'}
            </button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
