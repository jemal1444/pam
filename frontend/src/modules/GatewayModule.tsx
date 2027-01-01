import { useState } from 'react';
import { Globe, Lock, Network, Server, Shield, Terminal } from 'lucide-react';
import { Panel, PanelHeader, StatusText, TabStrip } from '../components/ui';
import type { GatewayNode } from '../types';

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

export function GatewayModule({ gateways }: { gateways: GatewayNode[] }) {
  const [tab, setTab] = useState<'nodes' | 'protocols' | 'architecture'>('nodes');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabStrip
          active={tab}
          onChange={setTab}
          tabs={[
            { id: 'nodes', label: 'Gateway Cluster', count: gateways.length },
            { id: 'protocols', label: 'Protocol Policies', count: PROTOCOL_MATRIX.length },
            { id: 'architecture', label: 'Reference Architecture', count: ARCH_DIAGRAMS.length },
          ]}
        />
        <span className="text-xs text-slate-400">
          Direct user-to-target routing disabled · Gateway subnets only
        </span>
      </div>

      {tab === 'nodes' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {gateways.map((gw) => {
              const loadPct = Math.round((gw.activeSessions / Math.max(gw.maxSessions, 1)) * 100);
              return (
                <Panel key={gw.id} className="p-5 flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-mono font-semibold text-white truncate">{gw.name}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{gw.region}</div>
                    </div>
                    <StatusText status={gw.status} />
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    {gw.protocols.join(' · ')}
                  </div>
                  <div>
                    <div className="flex justify-between text-[11px] text-slate-400 mb-1">
                      <span>Session Capacity</span>
                      <span className="font-mono tabular-nums text-slate-200">{gw.activeSessions} / {gw.maxSessions} ({loadPct}%)</span>
                    </div>
                    <div className="h-1.5 bg-[#172338] rounded-full overflow-hidden">
                      <div className="h-full bg-blue-500 rounded-full" style={{ width: `${Math.max(loadPct, 3)}%` }} />
                    </div>
                  </div>
                  <div className="grid grid-cols-3 gap-2 pt-2 border-t border-[#172338] text-[11px]">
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
                  <div className="flex items-center justify-between text-[11px] text-slate-400 pt-1">
                    <span className="inline-flex items-center gap-1"><Shield size={12} className="text-emerald-400" /> NLA: {gw.nlaEnforced ? 'Enforced' : 'Off'}</span>
                    <span className="inline-flex items-center gap-1"><Lock size={12} className="text-emerald-400" /> Recording: {gw.recordingReady ? 'Ready' : 'Offline'}</span>
                  </div>
                </Panel>
              );
            })}
          </div>

          <Panel>
            <PanelHeader title="Mandatory Connection Security Controls" subtitle="Enforced uniformly across all isolated gateway subnets" />
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 p-5 text-xs">
              {[
                { icon: Terminal, title: 'SSH Certificates', desc: 'Short-lived user certs signed per approved JIT ticket.' },
                { icon: Globe, title: 'Browser Remote Access', desc: 'Agentless HTML5/Guacamole brokered sessions.' },
                { icon: Network, title: 'Source IP & Allowlist', desc: 'Strict target allowlisting and subnet restrictions.' },
                { icon: Server, title: 'Clipboard & File Block', desc: 'Drive redirection disabled; transfer blocked on critical tiers.' },
              ].map((ctrl) => (
                <div key={ctrl.title} className="bg-[#0b111e] border border-[#172338] rounded-lg p-3.5">
                  <ctrl.icon size={15} className="text-blue-400 mb-2" />
                  <div className="font-semibold text-slate-100">{ctrl.title}</div>
                  <div className="text-[11px] text-slate-400 mt-1">{ctrl.desc}</div>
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
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] text-slate-400 border-b border-[#172338] bg-[#0c1220]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Protocol</th>
                  <th className="py-2.5 px-4 font-medium">Banking Functionality</th>
                  <th className="py-2.5 px-4 font-medium">Enforced Gateway Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#172338]">
                {PROTOCOL_MATRIX.map((p) => (
                  <tr key={p.protocol} className="hover:bg-[#131d30]">
                    <td className="py-3 px-4 font-mono font-semibold text-blue-300">{p.protocol}</td>
                    <td className="py-3 px-4 text-slate-200">{p.target}</td>
                    <td className="py-3 px-4 text-slate-300">{p.control}</td>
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
