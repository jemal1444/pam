import { useMemo, useState } from 'react';
import { Activity, PlugZap, RefreshCw, Search } from 'lucide-react';
import { Panel, StatusText } from '../components/ui';
import { apiFetch } from '../api';
import type { InfraConnector } from '../types';

const CATEGORIES = ['All', 'Identity', 'Network & FW', 'Core & SWIFT', 'Servers & DB', 'Cloud & API'] as const;

export function BankingConnectorsModule({
  connectors,
  onRefresh,
  onNotify,
}: {
  connectors: InfraConnector[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [category, setCategory] = useState<(typeof CATEGORIES)[number]>('All');
  const [query, setQuery] = useState('');
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const visible = useMemo(() => {
    const q = query.toLowerCase();
    return connectors.filter((c) => {
      if (category !== 'All' && c.category !== category) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.vendor.toLowerCase().includes(q) ||
        c.endpoint.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q)
      );
    });
  }, [connectors, category, query]);

  async function handleTest(conn: InfraConnector) {
    setBusyKey(`${conn.id}:test`);
    try {
      const res = await apiFetch<{ message: string }>(`/api/v1/connectors/${conn.id}/test`, { method: 'POST' });
      await onRefresh();
      onNotify(res.message, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Connection test failed', 'error');
    } finally {
      setBusyKey(null);
    }
  }

  async function handleSync(conn: InfraConnector) {
    setBusyKey(`${conn.id}:sync`);
    try {
      const res = await apiFetch<{ message: string }>(`/api/v1/connectors/${conn.id}/sync`, { method: 'POST' });
      await onRefresh();
      onNotify(res.message, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Sync failed', 'error');
    } finally {
      setBusyKey(null);
    }
  }

  const healthyCount = connectors.filter((c) => c.status === 'Connected').length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategory(cat)}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
                category === cat
                  ? 'bg-cyan-500 text-slate-950 border-cyan-400 font-semibold'
                  : 'bg-[#0e1628] text-slate-300 border-[#243657] hover:text-white'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-3">
          <span className="text-xs font-mono text-emerald-400 whitespace-nowrap">
            {healthyCount}/{connectors.length} healthy
          </span>
          <div className="relative min-w-[210px]">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter connectors..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-[#0a101d] border border-[#243657] rounded-lg text-white placeholder:text-slate-500"
            />
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {visible.map((conn) => {
          const testing = busyKey === `${conn.id}:test`;
          const syncing = busyKey === `${conn.id}:sync`;
          return (
            <Panel key={conn.id} className="p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-base font-semibold text-white truncate">{conn.name}</div>
                    <div className="text-xs text-slate-400 mt-0.5">{conn.vendor}</div>
                  </div>
                  <StatusText status={conn.status} />
                </div>

                <p className="text-xs text-slate-300 leading-relaxed">{conn.description}</p>

                <div className="bg-[#0a101d] border border-[#1d2d4a] rounded-lg px-3 py-2 text-[11px] font-mono text-cyan-300 truncate">
                  {conn.endpoint}
                </div>

                <div className="grid grid-cols-3 gap-2 pt-1 text-xs">
                  <div>
                    <div className="text-slate-500">Protocol</div>
                    <div className="font-mono text-slate-200 truncate">{conn.protocol}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Latency</div>
                    <div className={`font-mono tabular-nums ${conn.latencyMs > 50 ? 'text-amber-400' : 'text-emerald-400'}`}>
                      {conn.latencyMs}ms
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Objects</div>
                    <div className="font-mono tabular-nums text-white">{conn.syncedObjects.toLocaleString()}</div>
                  </div>
                </div>
              </div>

              <div className="space-y-2.5 pt-3 border-t border-[#1c2a44]">
                <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono">
                  <span>Tested: {conn.lastTested}</span>
                  <span>Synced: {conn.lastSync}</span>
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={testing || syncing}
                    onClick={() => void handleTest(conn)}
                    className="flex-1 px-3 py-2 text-xs font-medium bg-[#16243d] hover:bg-[#1f3254] border border-[#2c446e] text-slate-100 rounded-lg inline-flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                  >
                    <Activity size={13} className={testing ? 'animate-pulse text-cyan-400' : 'text-cyan-400'} />
                    {testing ? 'Testing...' : 'Test Connection'}
                  </button>
                  <button
                    type="button"
                    disabled={testing || syncing}
                    onClick={() => void handleSync(conn)}
                    className="flex-1 px-3 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-lg inline-flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                  >
                    <RefreshCw size={13} className={syncing ? 'animate-spin' : ''} />
                    {syncing ? 'Syncing...' : 'Sync Now'}
                  </button>
                </div>
              </div>
            </Panel>
          );
        })}
      </div>

      {visible.length === 0 && (
        <Panel className="p-10 text-center text-sm text-slate-400 flex flex-col items-center gap-2">
          <PlugZap size={24} className="text-slate-500" />
          No banking infrastructure connectors match your filter.
        </Panel>
      )}
    </div>
  );
}
