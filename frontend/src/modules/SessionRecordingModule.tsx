import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Download,
  FastForward,
  FileJson,
  Pause,
  Play,
  Search,
  ShieldAlert,
  StopCircle,
} from 'lucide-react';
import { Panel, StatusText } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import { downloadCsvFile, downloadJsonFile } from '../utils/csv';
import type { RecordedSession } from '../types';

export function SessionRecordingModule({
  sessions,
  currentOperator,
  focusedSessionId,
  requireMfa,
  onRefresh,
  onNotify,
}: {
  sessions: RecordedSession[];
  currentOperator: string;
  focusedSessionId?: string | null;
  requireMfa?: (actionLabel: string, callback: () => Promise<void>) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const canTerminate = canPerform(currentOperator, 'session:terminate');
  const [selectedId, setSelectedId] = useState(focusedSessionId || sessions[0]?.id || '');

  useEffect(() => {
    if (focusedSessionId) {
      setSelectedId(focusedSessionId);
    }
  }, [focusedSessionId]);

  const [listFilter, setListFilter] = useState('');
  const [cmdFilter, setCmdFilter] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [playing, setPlaying] = useState(false);
  const [elapsed, setElapsed] = useState(47);
  const [speed, setSpeed] = useState(1);
  const [skipIdle, setSkipIdle] = useState(true);

  const visibleSessions = sessions.filter((s) => {
    const q = listFilter.toLowerCase();
    return (
      s.target.toLowerCase().includes(q) ||
      s.user.toLowerCase().includes(q) ||
      s.protocol.toLowerCase().includes(q)
    );
  });

  const active = sessions.find((s) => s.id === selectedId) ?? visibleSessions[0] ?? null;

  useEffect(() => {
    if (active) {
      setElapsed(active.durationSec);
      setPlaying(false);
    }
  }, [active?.id]);

  useEffect(() => {
    if (!playing || !active) return;
    const timer = window.setInterval(() => {
      setElapsed((prev) => {
        const next = prev + (skipIdle ? 2 : 1) * speed;
        if (next >= active.durationSec) {
          setPlaying(false);
          return active.durationSec;
        }
        return next;
      });
    }, 600);
    return () => window.clearInterval(timer);
  }, [playing, speed, skipIdle, active]);

  const visibleCommands = useMemo(() => {
    if (!active) return [];
    return active.commands.filter((c) => c.offsetSec <= elapsed);
  }, [active, elapsed]);

  const filteredTimeline = useMemo(() => {
    if (!active) return [];
    const q = cmdFilter.toLowerCase();
    return active.commands.filter((c) => {
      const matchText = c.command.toLowerCase().includes(q) || c.output.toLowerCase().includes(q);
      const matchFlag = !flaggedOnly || c.flagged;
      return matchText && matchFlag;
    });
  }, [active, cmdFilter, flaggedOnly]);

  async function executeTerminate(session: RecordedSession) {
    try {
      await apiFetch(`/api/v1/sessions/${session.id}/terminate`, { method: 'POST' });
      await onRefresh();
      onNotify(`Terminated active session ${session.id} via gateway broker.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Termination failed', 'error');
    }
  }

  function handleTerminate(session: RecordedSession) {
    if (requireMfa) {
      requireMfa(`Force-terminate session ${session.id} (${session.target})`, () => executeTerminate(session));
    } else {
      void executeTerminate(session);
    }
  }

  function handleDownloadEvidenceBundle(session: RecordedSession) {
    const bundle = {
      schemaVersion: '1.0',
      exportedAtUtc: new Date().toISOString(),
      exportedBy: currentOperator,
      session: {
        id: session.id,
        user: session.user,
        role: session.role,
        target: session.target,
        assetCategory: session.assetCategory,
        protocol: session.protocol,
        sourceIp: session.sourceIp,
        gatewayNode: session.gatewayNode,
        ticketReference: session.ticketRef,
        status: session.status,
        riskLevel: session.riskLevel,
        startedAt: session.startedAt,
        durationSec: session.durationSec,
        watermarked: session.watermarked,
        fileTransfers: session.fileTransfers,
        clipboardEvents: session.clipboardEvents,
      },
      integrityProof: {
        algorithm: 'SHA-256',
        recordingHash: session.recordingHash,
        recordingStore: session.recordingStore,
      },
      summary: {
        totalCommands: session.commands.length,
        flaggedCommands: session.commands.filter((c) => c.flagged).length,
      },
      commands: session.commands,
    };
    downloadJsonFile(`bank-pam-evidence-${session.id}.json`, bundle);
    onNotify(`Downloaded forensic evidence bundle for ${session.id}.`, 'success');
  }

  function handleDownloadTimelineCsv(session: RecordedSession) {
    downloadCsvFile(
      `bank-pam-timeline-${session.id}.csv`,
      ['OffsetSec', 'Timestamp', 'User', 'Target', 'Command', 'Flagged', 'FlagReason', 'Output'],
      session.commands.map((c) => [c.offsetSec, c.timestamp, session.user, session.target, c.command, c.flagged ? 'YES' : 'NO', c.flagReason ?? '', c.output]),
    );
    onNotify(`Exported command timeline CSV for ${session.id}.`, 'success');
  }

  const flaggedCount = active ? active.commands.filter((c) => c.flagged).length : 0;

  return (
    <div className="space-y-4">
      <div className="bg-[#111b2e] border border-[#1e2d48] rounded-lg px-4 py-2.5 text-xs text-slate-300 flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-2">
          <ShieldAlert size={14} className="text-amber-400 shrink-0" />
          Banking fail-closed control: critical sessions are blocked from starting if mandatory recording or audit services are unavailable.
        </span>
        <span className="font-mono text-slate-400">WORM archive · SHA-256 verified</span>
      </div>

      {/* 3-Pane Session Recording Console */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 min-h-[560px]">
        {/* Left: Session List */}
        <Panel className="xl:col-span-3 flex flex-col overflow-hidden">
          <div className="p-3 border-b border-[#172338]">
            <div className="relative">
              <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                value={listFilter}
                onChange={(e) => setListFilter(e.target.value)}
                placeholder="Search target, user..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>
          <div className="divide-y divide-[#172338] flex-1 overflow-y-auto">
            {visibleSessions.map((ses) => {
              const isSelected = active?.id === ses.id;
              return (
                <button
                  key={ses.id}
                  type="button"
                  onClick={() => setSelectedId(ses.id)}
                  className={`w-full text-left px-3.5 py-3 transition-colors cursor-pointer ${
                    isSelected ? 'bg-[#1a2842]' : 'hover:bg-[#131d30]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono font-medium text-slate-100 truncate">{ses.sourceIp}</span>
                    <StatusText status={ses.status} />
                  </div>
                  <div className="text-[11px] text-slate-300 truncate mt-1">{ses.target}</div>
                  <div className="text-[11px] text-slate-500 mt-1 flex justify-between">
                    <span>{ses.user} · {ses.protocol}</span>
                    <span className="font-mono tabular-nums">{ses.durationSec}s</span>
                  </div>
                </button>
              );
            })}
          </div>
        </Panel>

        {/* Center: Terminal Playback Player */}
        <Panel className="xl:col-span-6 flex flex-col overflow-hidden">
          {!active ? (
            <div className="p-8 text-xs text-slate-400">Select a recorded session to play back activity.</div>
          ) : (
            <>
              <div className="px-4 py-3 border-b border-[#172338] flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-white font-mono truncate">
                    {active.target} <span className="text-xs font-normal text-slate-400">· {active.protocol}</span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    {active.user} ({active.role}) · Ticket {active.ticketRef} · Transfers: {active.fileTransfers} · Clipboard: {active.clipboardEvents}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => handleDownloadEvidenceBundle(active)}
                    className="px-2.5 py-1.5 text-[11px] font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-200 rounded-lg inline-flex items-center gap-1 cursor-pointer"
                  >
                    <FileJson size={12} /> Evidence Bundle
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownloadTimelineCsv(active)}
                    className="px-2.5 py-1.5 text-[11px] font-medium bg-[#18253d] hover:bg-[#223456] border border-[#283d63] text-slate-200 rounded-lg inline-flex items-center gap-1 cursor-pointer"
                  >
                    <Download size={12} /> Timeline CSV
                  </button>
                  {(active.status === 'Live' || active.status === 'Flagged') && (
                    <button
                      type="button"
                      disabled={!canTerminate}
                      title={canTerminate ? 'Terminate active session' : permissionDeniedReason(currentOperator, 'session:terminate')}
                      onClick={() => handleTerminate(active)}
                      className="px-2.5 py-1.5 text-[11px] font-medium bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-lg inline-flex items-center gap-1 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      <StopCircle size={12} /> Terminate
                    </button>
                  )}
                </div>
              </div>

              {/* Terminal Viewport */}
              <div className="terminal-screen flex-1 p-4 overflow-y-auto text-xs leading-relaxed min-h-[340px]">
                <div className="text-slate-500 mb-3">
                  Bank PAM Recorded Session · Gateway: {active.gatewayNode} · Watermark: {active.watermarked ? `${active.user} / ${active.sourceIp}` : 'Off'}
                </div>
                {visibleCommands.map((cmd, idx) => (
                  <div key={idx} className="mb-3.5">
                    <div className="flex items-center gap-2">
                      <span className="text-emerald-400">[{cmd.timestamp}]</span>
                      <span className="text-blue-300">{active.user}@{active.target}:~$</span>
                      <span className="text-white font-medium">{cmd.command}</span>
                    </div>
                    <pre
                      className={`mt-1 whitespace-pre-wrap pl-2 ${
                        cmd.flagged ? 'text-rose-300 bg-rose-950/40 rounded p-2 border border-rose-900/60' : 'text-slate-300'
                      }`}
                    >
                      {cmd.output}
                    </pre>
                  </div>
                ))}
              </div>

              {/* Playback Scrubber & Controls */}
              <div className="px-4 py-3 bg-[#0c1220] border-t border-[#172338] space-y-2">
                <input
                  type="range"
                  min={0}
                  max={active.durationSec}
                  value={elapsed}
                  onChange={(e) => {
                    setPlaying(false);
                    setElapsed(Number(e.target.value));
                  }}
                  className="w-full accent-blue-500 cursor-pointer"
                />
                <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => {
                        if (elapsed >= active.durationSec) setElapsed(0);
                        setPlaying((p) => !p);
                      }}
                      className="px-2.5 py-1 bg-[#192640] hover:bg-[#223456] text-white rounded-md inline-flex items-center gap-1 cursor-pointer"
                    >
                      {playing ? <Pause size={13} /> : <Play size={13} />}
                      {playing ? 'Pause' : 'Play'}
                    </button>
                    <span className="font-mono tabular-nums text-slate-300">
                      00:{String(Math.floor(elapsed)).padStart(2, '0')} / 00:{String(active.durationSec).padStart(2, '0')}
                    </span>
                  </div>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => setSpeed((s) => (s === 1 ? 2 : s === 2 ? 4 : 1))}
                      className="text-slate-300 hover:text-white inline-flex items-center gap-1 font-mono cursor-pointer"
                    >
                      <FastForward size={13} /> {speed}.0x
                    </button>
                    <label className="inline-flex items-center gap-1.5 text-slate-400 cursor-pointer">
                      <input type="checkbox" checked={skipIdle} onChange={(e) => setSkipIdle(e.target.checked)} className="accent-blue-500" />
                      Skip idle
                    </label>
                  </div>
                </div>
                <div className="text-[11px] font-mono text-slate-500 truncate pt-1 border-t border-[#172338]">
                  SHA-256: {active.recordingHash} · {active.recordingStore}
                </div>
              </div>
            </>
          )}
        </Panel>

        {/* Right: Command Execution Timeline */}
        <Panel className="xl:col-span-3 flex flex-col overflow-hidden">
          <div className="p-3 border-b border-[#172338] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="text-xs font-semibold text-slate-200">Command Timeline</div>
              <button
                type="button"
                onClick={() => setFlaggedOnly((f) => !f)}
                className={`px-2 py-0.5 text-[10px] font-medium rounded border cursor-pointer ${
                  flaggedOnly
                    ? 'bg-rose-600/25 border-rose-600 text-rose-200'
                    : 'bg-[#0b111e] border-[#1e2d48] text-slate-400 hover:text-slate-200'
                }`}
              >
                Flagged ({flaggedCount})
              </button>
            </div>
            <div className="relative">
              <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                value={cmdFilter}
                onChange={(e) => setCmdFilter(e.target.value)}
                placeholder="Search command..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0b111e] border border-[#1e2d48] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>
          <div className="divide-y divide-[#172338] flex-1 overflow-y-auto">
            {filteredTimeline.map((cmd, idx) => (
              <button
                key={idx}
                type="button"
                onClick={() => {
                  setPlaying(false);
                  setElapsed(cmd.offsetSec);
                }}
                className="w-full text-left px-3.5 py-3 hover:bg-[#131d30] transition-colors cursor-pointer"
              >
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span className="font-mono tabular-nums">{cmd.timestamp}</span>
                  {cmd.flagged && (
                    <span className="inline-flex items-center gap-1 text-rose-400 font-medium">
                      <AlertTriangle size={11} /> Flagged
                    </span>
                  )}
                </div>
                <div className="font-mono text-[11px] text-slate-200 mt-1 break-all">{cmd.command}</div>
                {cmd.flagReason && <div className="text-[11px] text-rose-300 mt-1">{cmd.flagReason}</div>}
              </button>
            ))}
            {filteredTimeline.length === 0 && (
              <div className="p-6 text-center text-[11px] text-slate-500">
                No matching commands{flaggedOnly ? ' with policy flags' : ''}.
              </div>
            )}
          </div>
        </Panel>
      </div>
    </div>
  );
}
