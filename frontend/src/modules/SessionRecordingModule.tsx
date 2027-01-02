import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bookmark,
  BookmarkPlus,
  Clipboard,
  Download,
  FileJson,
  HardDriveUpload,
  Maximize2,
  Pause,
  Play,
  Search,
  ShieldAlert,
  StopCircle,
  Trash2,
} from 'lucide-react';
import { Panel, StatusText } from '../components/ui';
import { TerminalWatermarkOverlay } from '../components/SessionReplayModal';
import { apiDownloadBlob, apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import { downloadCsvFile, downloadJsonFile } from '../utils/csv';
import type { RecordedSession } from '../types';

const SPEEDS = [1, 2, 4] as const;

export function SessionRecordingModule({
  sessions,
  currentOperator,
  focusedSessionId,
  requireMfa,
  onOpenReplayModal,
  onRefresh,
  onNotify,
}: {
  sessions: RecordedSession[];
  currentOperator: string;
  focusedSessionId?: string | null;
  requireMfa?: (actionLabel: string, callback: () => Promise<void>) => void;
  onOpenReplayModal?: (session: RecordedSession) => void;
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
  const [speed, setSpeed] = useState<1 | 2 | 4>(1);
  const [skipIdle, setSkipIdle] = useState(true);
  const [bookmarkLabel, setBookmarkLabel] = useState('');
  const [savingBm, setSavingBm] = useState(false);
  const [exportBusy, setExportBusy] = useState<'active' | 'all' | null>(null);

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

  async function handleAddBookmark(e: React.FormEvent) {
    e.preventDefault();
    if (!active) return;
    setSavingBm(true);
    try {
      await apiFetch(`/api/v1/sessions/${active.id}/bookmarks`, {
        method: 'POST',
        body: JSON.stringify({
          offsetSec: Math.floor(elapsed),
          label: bookmarkLabel.trim() || `Marked at 00:${String(Math.floor(elapsed)).padStart(2, '0')}`,
        }),
      });
      setBookmarkLabel('');
      await onRefresh();
      onNotify(`Saved timestamp bookmark on ${active.id}.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to save bookmark', 'error');
    } finally {
      setSavingBm(false);
    }
  }

  async function handleDeleteBookmark(bmId: string) {
    if (!active) return;
    try {
      await apiFetch(`/api/v1/sessions/${active.id}/bookmarks/${bmId}`, { method: 'DELETE' });
      await onRefresh();
      onNotify('Removed bookmark.', 'info');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to remove bookmark', 'error');
    }
  }

  function handleDownloadEvidenceBundle(session: RecordedSession) {
    downloadJsonFile(`bank-pam-evidence-${session.id}.json`, {
      schemaVersion: '1.1',
      exportedAtUtc: new Date().toISOString(),
      exportedBy: currentOperator,
      session,
    });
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

  async function handleExportSessionsCsv(scope: 'active' | 'all') {
    setExportBusy(scope);
    try {
      const searchParam = listFilter.trim() ? `&search=${encodeURIComponent(listFilter.trim())}` : '';
      const { blob, headers, filename } = await apiDownloadBlob(
        `/api/v1/sessions/export.csv?scope=${scope}${searchParam}`,
      );
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = objectUrl;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(objectUrl);

      const count = headers.get('X-Export-Record-Count') ?? '0';
      onNotify(
        `Exported ${scope === 'active' ? 'active' : 'all'} privileged session logs to CSV (${count} session(s)).`,
        'success',
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Session CSV export failed', 'error');
    } finally {
      setExportBusy(null);
    }
  }

  const flaggedCount = active ? active.commands.filter((c) => c.flagged).length : 0;
  const bookmarks = active?.bookmarks ?? [];
  const totalTransfers = sessions.reduce((acc, s) => acc + s.fileTransfers, 0);
  const totalClipboard = sessions.reduce((acc, s) => acc + s.clipboardEvents, 0);
  const activeSessionsCount = sessions.filter((s) => s.status === 'Live' || s.status === 'Flagged').length;

  return (
    <div className="space-y-4">
      {/* Action Bar: Dedicated Active Privileged Session CSV Export */}
      <Panel className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs text-slate-300">
          <span className="font-semibold text-white">Privileged Session Logs</span>
          <span className="mx-2 text-slate-600">·</span>
          <span className="font-mono text-cyan-300">{activeSessionsCount} active</span>
          <span className="mx-1.5 text-slate-600">/</span>
          <span className="font-mono text-slate-400">{sessions.length} total recorded</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={exportBusy !== null}
            onClick={() => void handleExportSessionsCsv('all')}
            className="px-3 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] disabled:opacity-40 border border-[#2b426a] text-slate-200 rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <Download size={13} /> {exportBusy === 'all' ? 'Exporting...' : 'All Sessions CSV'}
          </button>
          <button
            type="button"
            disabled={exportBusy !== null}
            onClick={() => void handleExportSessionsCsv('active')}
            className="px-3.5 py-1.5 text-xs font-semibold bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <Download size={13} /> {exportBusy === 'active' ? 'Exporting...' : `Export Active Sessions CSV (${activeSessionsCount})`}
          </button>
        </div>
      </Panel>
      {/* Telemetry Strip: Fail-Closed + SFTP/SCP + Clipboard Monitoring */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
        <div className="bg-[#0e1628] border border-[#22324f] rounded-xl px-4 py-3 flex items-center gap-3">
          <ShieldAlert size={18} className="text-amber-400 shrink-0" />
          <div className="text-xs">
            <div className="font-semibold text-white">Fail-Closed WORM Recording</div>
            <div className="text-slate-400 mt-0.5">SHA-256 verified · Mandatory on critical tiers</div>
          </div>
        </div>
        <div className="bg-[#0e1628] border border-[#22324f] rounded-xl px-4 py-3 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-xs">
            <HardDriveUpload size={18} className="text-amber-400 shrink-0" />
            <div>
              <div className="font-semibold text-white">SFTP / SCP File-Transfer Monitor</div>
              <div className="text-slate-400 mt-0.5">Outbound exfiltration blocked by gateway</div>
            </div>
          </div>
          <span className="font-mono text-lg font-bold text-amber-300 tabular-nums">{totalTransfers}</span>
        </div>
        <div className="bg-[#0e1628] border border-[#22324f] rounded-xl px-4 py-3 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-xs">
            <Clipboard size={18} className="text-cyan-400 shrink-0" />
            <div>
              <div className="font-semibold text-white">Clipboard DLP Monitor</div>
              <div className="text-slate-400 mt-0.5">RDP/SSH copy-paste events audited</div>
            </div>
          </div>
          <span className="font-mono text-lg font-bold text-cyan-300 tabular-nums">{totalClipboard}</span>
        </div>
      </div>

      {/* 3-Pane Session Intelligence Console */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 min-h-[580px]">
        {/* Left: Session List */}
        <Panel className="xl:col-span-3 flex flex-col overflow-hidden">
          <div className="p-3 border-b border-[#1c2a44]">
            <div className="relative">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                value={listFilter}
                onChange={(e) => setListFilter(e.target.value)}
                placeholder="Search target, user..."
                className="w-full pl-9 pr-3 py-2 text-xs bg-[#0a101d] border border-[#243657] rounded-lg text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>
          <div className="divide-y divide-[#1a2740] flex-1 overflow-y-auto">
            {visibleSessions.map((ses) => {
              const isSelected = active?.id === ses.id;
              return (
                <button
                  key={ses.id}
                  type="button"
                  onClick={() => setSelectedId(ses.id)}
                  className={`w-full text-left px-4 py-3.5 transition-colors cursor-pointer ${
                    isSelected ? 'bg-[#1a2a47]' : 'hover:bg-[#131d30]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono font-semibold text-white truncate">{ses.sourceIp}</span>
                    <StatusText status={ses.status} />
                  </div>
                  <div className="text-xs text-slate-200 truncate mt-1">{ses.target}</div>
                  <div className="text-[11px] text-slate-400 mt-1 flex justify-between">
                    <span>{ses.user} · {ses.protocol}</span>
                    <span className="font-mono tabular-nums">{ses.durationSec}s</span>
                  </div>
                </button>
              );
            })}
            {visibleSessions.length === 0 && (
              <div className="p-6 text-center text-xs text-slate-400">No recorded sessions available.</div>
            )}
          </div>
        </Panel>

        {/* Center: Terminal Playback Inspector */}
        <Panel className="xl:col-span-6 flex flex-col overflow-hidden">
          {!active ? (
            <div className="p-8 text-sm text-slate-400">Select a recorded session to play back activity.</div>
          ) : (
            <>
              <div className="px-4 py-3.5 border-b border-[#1c2a44] flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-white font-mono truncate">
                    {active.target} <span className="text-xs font-normal text-cyan-300">· {active.protocol}</span>
                  </div>
                  <div className="text-xs text-slate-400 mt-0.5">
                    {active.user} ({active.role}) · Ticket {active.ticketRef} · Transfers: {active.fileTransfers} · Clipboard: {active.clipboardEvents}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {onOpenReplayModal && (
                    <button
                      type="button"
                      onClick={() => onOpenReplayModal(active)}
                      className="px-2.5 py-1.5 text-xs font-medium bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 rounded-lg inline-flex items-center gap-1 cursor-pointer"
                    >
                      <Maximize2 size={12} /> Modal
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handleDownloadEvidenceBundle(active)}
                    className="px-2.5 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#2b426a] text-slate-200 rounded-lg inline-flex items-center gap-1 cursor-pointer"
                  >
                    <FileJson size={12} /> Bundle
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownloadTimelineCsv(active)}
                    className="px-2.5 py-1.5 text-xs font-medium bg-[#18253d] hover:bg-[#223456] border border-[#2b426a] text-slate-200 rounded-lg inline-flex items-center gap-1 cursor-pointer"
                  >
                    <Download size={12} /> CSV
                  </button>
                  {(active.status === 'Live' || active.status === 'Flagged') && (
                    <button
                      type="button"
                      disabled={!canTerminate}
                      title={canTerminate ? 'Terminate active session' : permissionDeniedReason(currentOperator, 'session:terminate')}
                      onClick={() => handleTerminate(active)}
                      className="px-2.5 py-1.5 text-xs font-medium bg-rose-600/20 hover:bg-rose-600/35 border border-rose-700 text-rose-300 rounded-lg inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
                    >
                      <StopCircle size={12} /> Terminate
                    </button>
                  )}
                </div>
              </div>

              {/* Terminal Viewport with Dynamic Operator & Timestamp Watermark */}
              <div className="relative flex-1 overflow-hidden flex flex-col min-h-[320px]">
                <TerminalWatermarkOverlay operator={currentOperator} sessionId={active.id} />
                <div className="terminal-screen relative z-0 flex-1 p-4 overflow-y-auto text-[13px] leading-relaxed">
                  <div className="text-slate-400 mb-3 text-xs font-mono">
                    Gateway: {active.gatewayNode} · Viewer Watermark: {currentOperator}
                  </div>
                  {visibleCommands.map((cmd, idx) => (
                    <div key={idx} className="mb-3.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-emerald-400">[{cmd.timestamp}]</span>
                        <span className="text-cyan-300">{active.user}@{active.target}:~$</span>
                        <span className="text-white font-semibold">{cmd.command}</span>
                      </div>
                      <pre
                        className={`mt-1 whitespace-pre-wrap pl-2.5 ${
                          cmd.flagged ? 'text-rose-200 bg-rose-950/40 rounded-lg p-2 border border-rose-900/60' : 'text-slate-300'
                        }`}
                      >
                        {cmd.output}
                      </pre>
                    </div>
                  ))}
                </div>
              </div>

              {/* Scrubber, Explicit 1x/2x/4x Speed Buttons & Bookmark Form */}
              <div className="px-4 py-3 bg-[#0c1220] border-t border-[#1c2a44] space-y-2.5">
                <div className="relative pt-1">
                  <input
                    type="range"
                    min={0}
                    max={active.durationSec}
                    value={elapsed}
                    onChange={(e) => {
                      setPlaying(false);
                      setElapsed(Number(e.target.value));
                    }}
                    className="w-full accent-cyan-400 cursor-pointer"
                  />
                  <div className="relative h-2 -mt-0.5">
                    {active.commands
                      .filter((c) => c.flagged)
                      .map((c, i) => (
                        <span
                          key={`flag-${i}`}
                          style={{ left: `${Math.min(99, (c.offsetSec / Math.max(active.durationSec, 1)) * 100)}%` }}
                          className="absolute top-0 w-1.5 h-1.5 rounded-full bg-rose-500 -translate-x-1/2"
                        />
                      ))}
                    {bookmarks.map((bm) => (
                      <span
                        key={bm.id}
                        title={`${bm.timestamp}: ${bm.label}`}
                        style={{ left: `${Math.min(99, (bm.offsetSec / Math.max(active.durationSec, 1)) * 100)}%` }}
                        className="absolute top-0 w-2 h-2 rounded-sm bg-amber-400 -translate-x-1/2"
                      />
                    ))}
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => {
                        if (elapsed >= active.durationSec) setElapsed(0);
                        setPlaying((p) => !p);
                      }}
                      className="px-3 py-1.5 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold rounded-md inline-flex items-center gap-1 cursor-pointer"
                    >
                      {playing ? <Pause size={13} /> : <Play size={13} />}
                      {playing ? 'Pause' : 'Play'}
                    </button>
                    <span className="font-mono tabular-nums text-white">
                      {String(Math.floor(elapsed / 60)).padStart(2, '0')}:{String(Math.floor(elapsed % 60)).padStart(2, '0')} /{' '}
                      {String(Math.floor(active.durationSec / 60)).padStart(2, '0')}:{String(active.durationSec % 60).padStart(2, '0')}
                    </span>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="inline-flex items-center bg-[#090e1a] border border-[#243657] rounded-md p-0.5 gap-0.5">
                      {SPEEDS.map((s) => (
                        <button
                          key={s}
                          type="button"
                          onClick={() => setSpeed(s)}
                          className={`px-2 py-0.5 text-xs font-mono font-semibold rounded cursor-pointer ${
                            speed === s ? 'bg-blue-600 text-white' : 'text-slate-300 hover:text-white'
                          }`}
                        >
                          {s}x
                        </button>
                      ))}
                    </div>
                    <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer">
                      <input type="checkbox" checked={skipIdle} onChange={(e) => setSkipIdle(e.target.checked)} className="accent-cyan-400" />
                      Skip idle
                    </label>
                  </div>
                </div>
                <form onSubmit={handleAddBookmark} className="flex gap-2 pt-2 border-t border-[#1c2a44]">
                  <input
                    value={bookmarkLabel}
                    onChange={(e) => setBookmarkLabel(e.target.value)}
                    placeholder={`Bookmark current offset (${String(Math.floor(elapsed / 60)).padStart(2, '0')}:${String(Math.floor(elapsed % 60)).padStart(2, '0')})...`}
                    className="flex-1 min-w-0 px-3 py-1.5 text-xs bg-[#090e1a] border border-[#243657] rounded-lg text-white placeholder:text-slate-500"
                  />
                  <button
                    type="submit"
                    disabled={savingBm}
                    className="px-3 py-1.5 text-xs font-semibold bg-amber-500 hover:bg-amber-400 text-slate-950 rounded-lg inline-flex items-center gap-1 cursor-pointer shrink-0 disabled:opacity-50"
                  >
                    <BookmarkPlus size={13} /> Pin Bookmark
                  </button>
                </form>
              </div>
            </>
          )}
        </Panel>

        {/* Right: Command Timeline + Bookmarks */}
        <Panel className="xl:col-span-3 flex flex-col overflow-hidden">
          {bookmarks.length > 0 && (
            <div className="p-3 border-b border-[#1c2a44] bg-[#101829] space-y-1.5">
              <div className="text-xs font-semibold text-amber-300 flex items-center gap-1.5">
                <Bookmark size={13} /> Bookmarks ({bookmarks.length})
              </div>
              <div className="space-y-1 max-h-[120px] overflow-y-auto">
                {bookmarks.map((bm) => (
                  <div key={bm.id} className="flex items-center justify-between gap-2 text-xs bg-[#0a101d] rounded px-2 py-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setPlaying(false);
                        setElapsed(bm.offsetSec);
                      }}
                      className="text-left min-w-0 flex-1 truncate cursor-pointer text-slate-200 hover:text-amber-300"
                    >
                      <span className="font-mono text-amber-300 mr-1.5">{bm.timestamp}</span>
                      {bm.label}
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteBookmark(bm.id)}
                      className="text-slate-500 hover:text-rose-400 cursor-pointer shrink-0"
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="p-3 border-b border-[#1c2a44] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="text-xs font-semibold text-white">Command Timeline</div>
              <button
                type="button"
                onClick={() => setFlaggedOnly((f) => !f)}
                className={`px-2 py-0.5 text-[11px] font-medium rounded border cursor-pointer ${
                  flaggedOnly
                    ? 'bg-rose-600/25 border-rose-600 text-rose-200'
                    : 'bg-[#0a101d] border-[#243657] text-slate-300 hover:text-white'
                }`}
              >
                Flagged ({flaggedCount})
              </button>
            </div>
            <div className="relative">
              <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                value={cmdFilter}
                onChange={(e) => setCmdFilter(e.target.value)}
                placeholder="Search command..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0a101d] border border-[#243657] rounded-lg text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>
          <div className="divide-y divide-[#1a2740] flex-1 overflow-y-auto">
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
                <div className="font-mono text-xs text-slate-100 mt-1 break-all">{cmd.command}</div>
                {cmd.flagReason && <div className="text-[11px] text-rose-300 mt-1">{cmd.flagReason}</div>}
              </button>
            ))}
            {filteredTimeline.length === 0 && (
              <div className="p-6 text-center text-xs text-slate-400">
                No matching commands{flaggedOnly ? ' with policy flags' : ''}.
              </div>
            )}
          </div>
        </Panel>
      </div>
    </div>
  );
}
