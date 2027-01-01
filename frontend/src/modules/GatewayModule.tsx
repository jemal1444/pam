import { useMemo, useState } from 'react';
import { Globe, Lock, Network, Search, Server, Shield, Terminal } from 'lucide-react';
import { Panel, PanelHeader, StatusText, TabStrip } from '../components/ui';
import { apiFetch } from '../api';
import { canPerform, permissionDeniedReason } from '../rbac';
import type { Asset, GatewayNode, RecordedSession } from '../types';

const PROTOCOL_FILTERS = ['All', 'SSH', 'RDP', 'Linux', 'DB', 'Web Admin', 'K8s'] as const;

const PROTOCOL_MATRIX = [
  { protocol: 'SSH', target: 'Linux & Unix administration', control: 'Short-lived OpenSSH certificates, command recording' },
  { protocol: 'RDP', target: 'Windows server administration', control: 'NLA enforced, video recording, drive/clipboard blocked' },
  { protocol: 'HTTPS', target: 'Firewall & web console admin', control: 'Reverse proxy isolation, session capture' },
  { protocol: 'Oracle', target: 'Core banking & RAC databases', control: 'DB proxy, DDL/DML audit, bulk export block' },
  { protocol: 'MySQL', target: 'Digital wallet & web databases', control: 'Read-only profiles, ephemeral leases' },
  { protocol: 'Kubernetes', target: 'Cluster & OpenShift workloads', control: 'Short-lived kubeconfig certs, namespace RBAC' },
  { protocol: 'PowerShell', target: 'Restricted Windows / Exchange', control: 'Constrained Language Mode, transcript logging' },
  { protocol: 'Network CLI', target: 'Cisco switches & routers', control: 'CLI keystroke recording, pre-change backup' },
  { protocol: 'SWIFT', target: 'Alliance Access / Lite2', control: 'Isolated subnet, named-user dual custody' },
];

const ARCH_DIAGRAMS = [
  {
    title: 'Privileged Access Management Environment',
    subtitle: 'AIM, CCP, PSM, PSMP, PVWA with Central Vault & DR Vault',
    src: '/assets/aistudio/Privileged_Access_Msanagement_Environment_b8e4f1a5.jpg',
  },
  {
    title: 'Secure Jump Server & Brokered Gateway',
    subtitle: 'External vendor / technician zone, Corporate LAN, Jump Clients & Password Safe',
    src: '/assets/aistudio/Secure_jump_server_and_gateway_e1b87540.jpg',
  },
  {
    title: 'Target Banking PAM Architecture',
    subtitle: 'AD/MFA/TOTP/SAML auth, Access Manager, Job Engine, Session Manager & Identity Vault',
    src: '/assets/aistudio/Target_architecture_0bba60a1.jpg',
  },
];

function matchesJumpFilter(asset: Asset, filter: (typeof PROTOCOL_FILTERS)[number]): boolean {
  const p = asset.protocol.toUpperCase();
  const os = asset.osVersion.toLowerCase();
  switch (filter) {
    case 'All':
      return true;
    case 'SSH':
      return p === 'SSH' || p === 'NETWORK_CLI';
    case 'RDP':
      return p === 'RDP' || p === 'POWERSHELL';
    case 'Linux':
      return os.includes('rhel') || os.includes('ubuntu') || os.includes('linux') || os.includes('centos') || os.includes('ol8');
    case 'DB':
      return p === 'ORACLE' || p === 'MYSQL' || p === 'POSTGRES' || asset.category === 'Database';
    case 'Web Admin':
      return p === 'HTTPS' || p === 'SWIFT';
    case 'K8s':
      return p === 'KUBERNETES' || asset.category === 'Container';
  }
}

export function GatewayModule({
  gateways,
  assets,
  currentOperator,
  onLaunchProxySession,
  onNotify,
}: {
  gateways: GatewayNode[];
  assets: Asset[];
  currentOperator: string;
  onLaunchProxySession: (session: RecordedSession) => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}) {
  const [tab, setTab] = useState<'jump' | 'nodes' | 'protocols' | 'architecture'>('jump');
  const [protocolFilter, setProtocolFilter] = useState<(typeof PROTOCOL_FILTERS)[number]>('All');
  const [query, setQuery] = useState('');
  const [connectingId, setConnectingId] = useState<string | null>(null);

  const canLaunch = canPerform(currentOperator, 'session:launch');

  const filteredAssets = useMemo(() => {
    const q = query.toLowerCase();
    return assets.filter((a) => {
      if (!matchesJumpFilter(a, protocolFilter)) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        a.ip.includes(q) ||
        a.protocol.toLowerCase().includes(q)
      );
    });
  }, [assets, protocolFilter, query]);

  async function handleConnectProxy(asset: Asset) {
    setConnectingId(asset.id);
    try {
      const session = await apiFetch<RecordedSession>('/api/v1/sessions/proxy-launch', {
        method: 'POST',
        body: JSON.stringify({ assetId: asset.id }),
      });
      await onLaunchProxySession(session);
      onNotify(`Isolated zero-credential proxy connected to ${asset.name}. Live recording active.`, 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Proxy connection failed', 'error');
    } finally {
      setConnectingId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabStrip
          active={tab}
          onChange={setTab}
          tabs={[
            { id: 'jump', label: 'Isolated Jump Inventory', count: assets.length },
            { id: 'nodes', label: 'Gateway Cluster', count: gateways.length },
            { id: 'protocols', label: 'Protocol Policies', count: PROTOCOL_MATRIX.length },
            { id: 'architecture', label: 'Reference Architecture', count: ARCH_DIAGRAMS.length },
          ]}
        />
        <span className="text-xs text-slate-400">
          Direct user-to-target routing disabled · Zero-credential proxy injection
        </span>
      </div>

      {tab === 'jump' && (
        <Panel className="overflow-hidden">
          <div className="p-4 border-b border-[#1c2a44] flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {PROTOCOL_FILTERS.map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setProtocolFilter(f)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
                    protocolFilter === f
                      ? 'bg-cyan-500 text-slate-950 border-cyan-400 font-semibold'
                      : 'bg-[#0a101d] text-slate-300 border-[#243657] hover:text-white'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
            <div className="relative min-w-[220px]">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search hostname, IP..."
                className="w-full pl-9 pr-3 py-2 text-xs bg-[#0a101d] border border-[#243657] rounded-lg text-white placeholder:text-slate-500"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            {filteredAssets.length === 0 ? (
              <div className="p-10 text-center text-sm text-slate-400">
                No target assets match the selected protocol filter.
              </div>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="text-xs text-slate-400 border-b border-[#1c2a44] bg-[#0b1222]">
                  <tr>
                    <th className="py-3.5 px-5 font-medium">Target System</th>
                    <th className="py-3.5 px-4 font-medium">Host / IP</th>
                    <th className="py-3.5 px-4 font-medium">Protocol</th>
                    <th className="py-3.5 px-4 font-medium">OS / Platform</th>
                    <th className="py-3.5 px-4 font-medium">Env / Risk</th>
                    <th className="py-3.5 px-5 text-right font-medium">Proxy Console</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1a2740]">
                  {filteredAssets.map((a) => (
                    <tr key={a.id} className="hover:bg-[#131e33]">
                      <td className="py-3.5 px-5">
                        <div className="font-semibold text-white">{a.name}</div>
                        <div className="text-xs text-slate-400">{a.category}</div>
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="font-mono text-slate-200">{a.hostname}</div>
                        <div className="font-mono text-xs text-slate-400">{a.ip}</div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-cyan-300 font-medium">{a.protocol}</td>
                      <td className="py-3.5 px-4 text-slate-300">{a.osVersion}</td>
                      <td className="py-3.5 px-4">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs text-slate-300">{a.environment}</span>
                          <StatusText status={a.criticality} />
                        </div>
                      </td>
                      <td className="py-3.5 px-5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          disabled={!canLaunch || connectingId === a.id}
                          title={canLaunch ? 'Open isolated zero-credential proxy console' : permissionDeniedReason(currentOperator, 'session:launch')}
                          onClick={() => void handleConnectProxy(a)}
                          className="px-3.5 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                        >
                          <Terminal size={13} />
                          {connectingId === a.id ? 'Connecting...' : 'Connect Proxy'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Panel>
      )}

      {tab === 'nodes' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {gateways.map((gw) => {
              const loadPct = Math.round((gw.activeSessions / Math.max(gw.maxSessions, 1)) * 100);
              return (
                <Panel key={gw.id} className="p-5 flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-sm font-mono font-semibold text-white truncate">{gw.name}</div>
                      <div className="text-xs text-slate-400 mt-0.5">{gw.region}</div>
                    </div>
                    <StatusText status={gw.status} />
                  </div>
                  <div className="text-xs font-mono text-slate-400">
                    {gw.protocols.join(' · ')}
                  </div>
                  <div>
                    <div className="flex justify-between text-xs text-slate-400 mb-1">
                      <span>Session Capacity</span>
                      <span className="font-mono tabular-nums text-slate-200">{gw.activeSessions} / {gw.maxSessions} ({loadPct}%)</span>
                    </div>
                    <div className="h-2 bg-[#172338] rounded-full overflow-hidden">
                      <div className="h-full bg-cyan-500 rounded-full" style={{ width: `${Math.max(loadPct, 3)}%` }} />
                    </div>
                  </div>
                  <div className="grid grid-cols-3 gap-2 pt-2 border-t border-[#1c2a44] text-xs">
                    <div>
                      <div className="text-slate-500">CPU / Mem</div>
                      <div className="font-mono tabular-nums text-slate-200">{gw.cpuPct}% / {gw.memPct}%</div>
                    </div>
                    <div>
                      <div className="text-slate-500">Latency</div>
                      <div className="font-mono tabular-nums text-slate-200">{gw.latencyMs}ms</div>
                    </div>
                    <div>
                      <div className="text-slate-500">Cert Expiry</div>
                      <div className={`font-mono tabular-nums ${gw.certExpiresDays < 30 ? 'text-amber-400 font-semibold' : 'text-slate-200'}`}>
                        {gw.certExpiresDays}d
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center justify-between text-xs text-slate-400 pt-1">
                    <span className="inline-flex items-center gap-1"><Shield size={13} className="text-emerald-400" /> NLA: {gw.nlaEnforced ? 'Enforced' : 'Off'}</span>
                    <span className="inline-flex items-center gap-1"><Lock size={13} className="text-emerald-400" /> Recording: {gw.recordingReady ? 'Ready' : 'Offline'}</span>
                  </div>
                </Panel>
              );
            })}
          </div>

          <Panel>
            <PanelHeader title="Mandatory Connection Security Controls" subtitle="Enforced uniformly across all isolated gateway subnets" />
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 p-5 text-sm">
              {[
                { icon: Terminal, title: 'SSH Certificates', desc: 'Short-lived user certs signed per approved JIT ticket.' },
                { icon: Globe, title: 'Browser Remote Access', desc: 'Agentless HTML5/Guacamole brokered sessions.' },
                { icon: Network, title: 'Source IP & Allowlist', desc: 'Strict target allowlisting and subnet restrictions.' },
                { icon: Server, title: 'Clipboard & File Block', desc: 'Drive redirection disabled; transfer blocked on critical tiers.' },
              ].map((ctrl) => (
                <div key={ctrl.title} className="bg-[#0a101d] border border-[#1c2a44] rounded-lg p-4">
                  <ctrl.icon size={16} className="text-cyan-400 mb-2" />
                  <div className="font-semibold text-white">{ctrl.title}</div>
                  <div className="text-xs text-slate-400 mt-1">{ctrl.desc}</div>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      )}

      {tab === 'protocols' && (
        <Panel>
          <PanelHeader title="Supported Banking Gateway Protocols" subtitle="Protocol-specific access controls and recording pipelines" />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-slate-400 border-b border-[#1c2a44] bg-[#0b1222]">
                <tr>
                  <th className="py-3 px-5 font-medium">Protocol</th>
                  <th className="py-3 px-4 font-medium">Banking Functionality</th>
                  <th className="py-3 px-4 font-medium">Enforced Gateway Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2740]">
                {PROTOCOL_MATRIX.map((p) => (
                  <tr key={p.protocol} className="hover:bg-[#131e33]">
                    <td className="py-3.5 px-5 font-mono font-semibold text-cyan-300">{p.protocol}</td>
                    <td className="py-3.5 px-4 text-white">{p.target}</td>
                    <td className="py-3.5 px-4 text-slate-300">{p.control}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {tab === 'architecture' && (
        <div className="space-y-5">
          {ARCH_DIAGRAMS.map((diagram) => (
            <Panel key={diagram.title} className="overflow-hidden">
              <PanelHeader title={diagram.title} subtitle={diagram.subtitle} />
              <div className="p-4 bg-[#f8fafc]">
                <img
                  src={diagram.src}
                  alt={diagram.title}
                  referrerPolicy="no-referrer"
                  className="w-full max-h-[560px] object-contain mx-auto rounded-lg"
                />
              </div>
            </Panel>
          ))}
        </div>
      )}
    </div>
  );
}
