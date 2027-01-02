import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bookmark,
  BookmarkPlus,
  Clipboard,
  Download,
  FileJson,
  HardDriveUpload,
  Pause,
  Play,
  StopCircle,
  Trash2,
  X,
} from 'lucide-react';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import { downloadCsvFile, downloadJsonFile } from '../utils/csv';
import { StatusText } from './ui';
import type { RecordedSession } from '../types';

const SPEEDS = [1, 2, 4] as const;

function formatMmSs(totalSec: number): string {
  const s = Math.max(0, Math.floor(totalSec));
  return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
}

export function TerminalWatermarkOverlay({
  operator,
  sessionId,
}: {
  operator: string;
  sessionId: string;
}) {
  const [utcNow, setUtcNow] = useState(() => new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC');

  useEffect(() => {
    const id = window.setInterval(() => {
      setUtcNow(new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC');
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  const stamp = `${operator} · ${sessionId} · ${utcNow}`;
  const tiles = [0, 1, 2, 3, 4, 5, 6, 7, 8];

  return (
    <>
      <div
        aria-hidden="true"
        className="pointer-events-none select-none absolute inset-0 overflow-hidden z-10"
      >
        <div className="w-[150%] h-[150%] -ml-[25%] -mt-[20%] grid grid-cols-3 gap-y-16 gap-x-8 items-center justify-items-center -rotate-18 opacity-[0.14]">
          {tiles.map((idx) => (
            <div
              key={idx}
              className="font-mono text-[11px] font-semibold tracking-wider text-cyan-200 whitespace-nowrap uppercase"
            >
              {stamp}
            </div>
          ))}
        </div>
      </div>
      <div
        aria-hidden="true"
        className="pointer-events-none select-none absolute bottom-2.5 right-3 z-20 px-2.5 py-1 rounded bg-[#050912]/80 border border-cyan-500/30 font-mono text-[10px] text-cyan-200/85 tracking-wide"
      >
        {operator} · {utcNow}
      </div>
    </>
  );
}

export function SessionReplayModal({
  session,
  currentOperator,
  requireMfa,
  onClose,
  onRefresh,
  onNotify,
}: {
  session: RecordedSession | null;
  currentOperator: string;
  requireMfa?: (actionLabel: string, callback: () => Promise<void>) => void;
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [playing, setPlaying] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [speed, setSpeed] = useState<1 | 2 | 4>(1);
  const [skipIdle, setSkipIdle] = useState(true);
  const [bookmarkLabel, setBookmarkLabel] = useState('');
  const [savingBm, setSavingBm] = useState(false);
  const [localSession, setLocalSession] = useState<RecordedSession | null>(session);

  useEffect(() => {
    setLocalSession(session);
    if (session) {
      setElapsed(session.durationSec);
      setPlaying(false);
      setBookmarkLabel('');
    }
  }, [session?.id]);

  useEffect(() => {
    if (session && localSession && session.id === localSession.id) {
      setLocalSession(session);
    }
  }, [session]);

  useEffect(() => {
    if (!playing || !localSession) return;
    const timer = window.setInterval(() => {
      setElapsed((prev) => {
        const next = prev + (skipIdle ? 2 : 1) * speed;
        if (next >= localSession.durationSec) {
          setPlaying(false);
          return localSession.durationSec;
        }
        return next;
      });
    }, 600);
    return () => window.clearInterval(timer);
  }, [playing, speed, skipIdle, localSession]);

  useEffect(() => {
    if (!localSession) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (e.key === 'Escape') {
        onClose();
      } else if (e.key === ' ') {
        e.preventDefault();
        setElapsed((cur) => (cur >= localSession.durationSec ? 0 : cur));
        setPlaying((p) => !p);
      } else if (e.key === '1' || e.key === '2' || e.key === '4') {
        setSpeed(Number(e.key) as 1 | 2 | 4);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [localSession, onClose]);

  const visibleCommands = useMemo(() => {
    if (!localSession) return [];
    return localSession.commands.filter((c) => c.offsetSec <= elapsed);
  }, [localSession, elapsed]);

  if (!localSession) return null;

  const canTerminate = canPerform(currentOperator, 'session:terminate');
  const bookmarks = localSession.bookmarks ?? [];
  const duration = Math.max(localSession.durationSec, 1);

  async function handleAddBookmark(e: React.FormEvent) {
    e.preventDefault();
    if (!localSession) return;
    setSavingBm(true);
    try {
      const res = await apiFetch<{ session: RecordedSession }>(`/api/v1/sessions/${localSession.id}/bookmarks`, {
        method: 'POST',
        body: JSON.stringify({
          offsetSec: Math.floor(elapsed),
          label: bookmarkLabel.trim() || `Key moment at ${formatMmSs(elapsed)}`,
        }),
      });
      setLocalSession(res.session);
      setBookmarkLabel('');
      await onRefresh();
      onNotify(`Saved timestamp bookmark on ${localSession.id}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to save bookmark', 'error');
    } finally {
      setSavingBm(false);
    }
  }

  async function handleDeleteBookmark(bmId: string) {
    if (!localSession) return;
    try {
      const res = await apiFetch<{ session: RecordedSession }>(
        `/api/v1/sessions/${localSession.id}/bookmarks/${bmId}`,
        { method: 'DELETE' },
      );
      setLocalSession(res.session);
      await onRefresh();
      onNotify('Removed session bookmark.', 'info');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to remove bookmark', 'error');
    }
  }

  function handleTerminate() {
    if (!localSession) return;
    const execute = async () => {
      try {
        const updated = await apiFetch<RecordedSession>(`/api/v1/sessions/${localSession.id}/terminate`, {
          method: 'POST',
        });
        setLocalSession(updated);
        await onRefresh();
        onNotify(`Terminated session ${localSession.id}.`, 'success');
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Termination failed', 'error');
      }
    };
    if (requireMfa) {
      requireMfa(`Terminate session ${localSession.id} (${localSession.target})`, execute);
    } else {
      void execute();
    }
  }

  function handleExportBundle() {
    if (!localSession) return;
    downloadJsonFile(`bank-pam-evidence-${localSession.id}.json`, {
      exportedAtUtc: new Date().toISOString(),
      exportedBy: currentOperator,
      session: localSession,
    });
    onNotify(`Downloaded forensic bundle for ${localSession.id}.`, 'success');
  }

  function handleExportCsv() {
    if (!localSession) return;
    downloadCsvFile(
      `bank-pam-timeline-${localSession.id}.csv`,
      ['OffsetSec', 'Timestamp', 'Command', 'Flagged', 'Reason', 'Output'],
      localSession.commands.map((c) => [c.offsetSec, c.timestamp, c.command, c.flagged ? 'YES' : 'NO', c.flagReason ?? '', c.output]),
    );
    onNotify(`Exported timeline CSV for ${localSession.id}.`, 'success');
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-[2px] p-4 no-print">
      <div className="w-full max-w-6xl h-[86vh] max-h-[820px] bg-[#0a101d] border border-[#2a4168] rounded-xl shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-5 py-4 bg-[#0f1729] border-b border-[#1f3152] flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-lg font-semibold text-white font-mono truncate">{localSession.target}</h2>
              <span className="text-xs font-mono text-cyan-300">{localSession.protocol}</span>
              <StatusText status={localSession.status} />
            </div>
            <div className="text-xs text-slate-300 mt-1 flex flex-wrap items-center gap-3">
              <span>{localSession.user} ({localSession.role})</span>
              <span className="font-mono text-slate-400">Ticket {localSession.ticketRef}</span>
              <span className="inline-flex items-center gap-1 text-slate-300">
                <HardDriveUpload size={13} className="text-amber-400" />
                SFTP/SCP: {localSession.fileTransfers}
              </span>
              <span className="inline-flex items-center gap-1 text-slate-300">
                <Clipboard size={13} className="text-cyan-400" />
                Clipboard: {localSession.clipboardEvents}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleExportBundle}
              className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#2b426a] text-slate-100 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              <FileJson size={13} /> Bundle
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#2b426a] text-slate-100 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Download size={13} /> CSV
            </button>
            {(localSession.status === 'Live' || localSession.status === 'Flagged') && (
              <button
                type="button"
                disabled={!canTerminate}
                title={canTerminate ? 'Terminate session' : permissionDeniedReason(currentOperator, 'session:terminate')}
                onClick={handleTerminate}
                className="px-3 py-1.5 text-xs font-semibold bg-rose-600/25 hover:bg-rose-600/40 border border-rose-600 text-rose-200 rounded-lg inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40"
              >
                <StopCircle size={13} /> Terminate
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="p-2 text-slate-400 hover:text-white rounded-lg cursor-pointer"
              aria-label="Close replay modal"
            >
              <X size={18} />
            </button>
          </div>
        </div>

        {/* Main Split Body */}
        <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 overflow-hidden">
          {/* Terminal Pane */}
          <div className="lg:col-span-8 flex flex-col border-b lg:border-b-0 lg:border-r border-[#1f3152] overflow-hidden">
            <div className="relative flex-1 overflow-hidden flex flex-col">
              <TerminalWatermarkOverlay operator={currentOperator} sessionId={localSession.id} />
              <div className="terminal-screen relative z-0 flex-1 p-5 overflow-y-auto text-[13px] leading-relaxed">
                <div className="text-slate-400 mb-3 text-xs font-mono">
                  Gateway: {localSession.gatewayNode} · Source: {localSession.sourceIp} · Viewer Watermark: {currentOperator}
                </div>
                {visibleCommands.map((cmd, idx) => (
                  <div key={idx} className="mb-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-emerald-400">[{cmd.timestamp}]</span>
                      <span className="text-cyan-300">{localSession.user}@{localSession.target}:~$</span>
                      <span className="text-white font-semibold">{cmd.command}</span>
                      {cmd.flagged && (
                        <span className="inline-flex items-center gap-1 text-xs text-rose-300 bg-rose-950/70 border border-rose-700/70 px-2 py-0.5 rounded">
                          <AlertTriangle size={12} /> {cmd.flagReason || 'Flagged'}
                        </span>
                      )}
                    </div>
                    <pre
                      className={`mt-1.5 whitespace-pre-wrap pl-3 ${
                        cmd.flagged
                          ? 'text-rose-200 bg-rose-950/40 rounded-lg p-2.5 border border-rose-900/70'
                          : 'text-slate-300'
                      }`}
                    >
                      {cmd.output}
                    </pre>
                  </div>
                ))}
                {visibleCommands.length === 0 && (
                  <div className="text-slate-500 text-xs">Press Play or scrub forward to inspect recorded commands.</div>
                )}
              </div>
            </div>

            {/* Scrubber & Speed Controls */}
            <div className="px-5 py-3.5 bg-[#0d1424] border-t border-[#1f3152] space-y-3">
              {/* Timeline bar with bookmark & flagged markers */}
              <div className="relative pt-2">
                <input
                  type="range"
                  min={0}
                  max={localSession.durationSec}
                  value={elapsed}
                  onChange={(e) => {
                    setPlaying(false);
                    setElapsed(Number(e.target.value));
                  }}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
                <div className="relative h-2 -mt-0.5">
                  {localSession.commands
                    .filter((c) => c.flagged)
                    .map((c, i) => (
                      <span
                        key={`flag-${i}`}
                        title={`Flagged: ${c.flagReason || c.command}`}
                        style={{ left: `${Math.min(99, (c.offsetSec / duration) * 100)}%` }}
                        className="absolute top-0 w-1.5 h-1.5 rounded-full bg-rose-500 -translate-x-1/2"
                      />
                    ))}
                  {bookmarks.map((bm) => (
                    <span
                      key={bm.id}
                      title={`Bookmark ${bm.timestamp}: ${bm.label}`}
                      style={{ left: `${Math.min(99, (bm.offsetSec / duration) * 100)}%` }}
                      className="absolute top-0 w-2 h-2 rounded-sm bg-amber-400 -translate-x-1/2"
                    />
                  ))}
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => {
                      if (elapsed >= localSession.durationSec) setElapsed(0);
                      setPlaying((p) => !p);
                    }}
                    className="px-3.5 py-1.5 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    {playing ? <Pause size={14} /> : <Play size={14} />}
                    {playing ? 'Pause' : 'Play'}
                  </button>
                  <span className="font-mono text-sm tabular-nums text-white">
                    {formatMmSs(elapsed)} / {formatMmSs(localSession.durationSec)}
                  </span>
                </div>

                {/* Variable Playback Speed Controls (1x, 2x, 4x) */}
                <div className="flex flex-wrap items-center gap-3">
                  <div className="inline-flex items-center bg-[#090e1a] border border-[#243657] rounded-lg p-0.5 gap-0.5" role="group" aria-label="Playback speed">
                    <span className="text-[11px] text-slate-400 px-2 select-none">Speed</span>
                    {SPEEDS.map((s) => (
                      <button
                        key={s}
                        type="button"
                        aria-pressed={speed === s}
                        onClick={() => setSpeed(s)}
                        className={`px-2.5 py-1 text-xs font-mono font-semibold rounded-md cursor-pointer transition-colors ${
                          speed === s ? 'bg-blue-600 text-white' : 'text-slate-300 hover:text-white'
                        }`}
                      >
                        {s}x
                      </button>
                    ))}
                  </div>
                  <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={skipIdle}
                      onChange={(e) => setSkipIdle(e.target.checked)}
                      className="accent-cyan-400"
                    />
                    Skip idle
                  </label>
                </div>
              </div>
            </div>
          </div>

          {/* Right Pane: Timestamp Bookmarks & Quick Jump */}
          <div className="lg:col-span-4 flex flex-col bg-[#0c1322] overflow-hidden">
            <div className="p-4 border-b border-[#1f3152]">
              <div className="text-sm font-semibold text-white flex items-center gap-2 mb-3">
                <Bookmark size={16} className="text-amber-400" />
                Timestamp Bookmarks ({bookmarks.length})
              </div>
              <form onSubmit={handleAddBookmark} className="flex gap-2">
                <input
                  value={bookmarkLabel}
                  onChange={(e) => setBookmarkLabel(e.target.value)}
                  placeholder={`Note at ${formatMmSs(elapsed)}...`}
                  className="flex-1 min-w-0 px-3 py-2 text-xs bg-[#090e1a] border border-[#243657] rounded-lg text-white placeholder:text-slate-500"
                />
                <button
                  type="submit"
                  disabled={savingBm}
                  className="px-3 py-2 text-xs font-semibold bg-amber-500 hover:bg-amber-400 text-slate-950 rounded-lg inline-flex items-center gap-1 cursor-pointer shrink-0 disabled:opacity-50"
                >
                  <BookmarkPlus size={14} /> Add
                </button>
              </form>
            </div>

            <div className="flex-1 overflow-y-auto divide-y divide-[#1a2740]">
              {bookmarks.length === 0 ? (
                <div className="p-5 text-xs text-slate-400 leading-relaxed">
                  No bookmarks yet. Scrub to any moment in the terminal replay and click <strong className="text-slate-200">Add</strong> to pin forensic evidence timestamps.
                </div>
              ) : (
                bookmarks.map((bm) => (
                  <div key={bm.id} className="px-4 py-3 hover:bg-[#131e33] flex items-start justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setPlaying(false);
                        setElapsed(bm.offsetSec);
                      }}
                      className="text-left min-w-0 flex-1 cursor-pointer"
                    >
                      <div className="text-xs font-mono font-semibold text-amber-300">{bm.timestamp}</div>
                      <div className="text-xs text-slate-200 mt-0.5 break-words">{bm.label}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">by {bm.createdBy}</div>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteBookmark(bm.id)}
                      className="p-1.5 text-slate-500 hover:text-rose-400 cursor-pointer"
                      aria-label="Delete bookmark"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                ))
              )}
            </div>

            <div className="p-4 border-t border-[#1f3152] text-[11px] font-mono text-slate-400 truncate">
              SHA-256: {localSession.recordingHash.slice(0, 24)}…
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
