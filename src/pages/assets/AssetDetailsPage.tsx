import React, { useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { assetsApi } from '../../services/api/assets';
import { incidentsApi } from '../../services/api/incidents';
import { evidenceApi } from '../../services/api/evidence';
import { RiskScoreBadge } from '../../components/security/RiskScoreBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { Tabs } from '../../components/ui/Tabs';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, ErrorState } from '../../components/ui/LoadingStates';
import { formatTimestamp, formatBytes } from '../../utils/formatters';
import {
  Server,
  ArrowLeft,
  Shield,
  Layers,
  Bug,
  Flame,
  FileCheck2,
  History,
  Lock,
  ExternalLink,
  Cpu,
  Package,
  Network,
  FileSearch,
  RefreshCw,
  AlertTriangle,
  Play,
} from 'lucide-react';

export const AssetDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<string>('overview');
  const [pkgFilter, setPkgFilter] = useState<string>('');
  const [fimSearch, setFimSearch] = useState<string>('');
  const [fimScanMsg, setFimScanMsg] = useState<string | null>(null);

  const { data: asset, isLoading } = useQuery({
    queryKey: ['asset-detail', id],
    queryFn: () => assetsApi.getAssetById(id || 'AST-001'),
  });

  const {
    data: invResponse,
    isLoading: invLoading,
    refetch: refetchInventory,
  } = useQuery({
    queryKey: ['asset-inventory', id],
    queryFn: () => assetsApi.getAssetInventory(id || ''),
    enabled: Boolean(id),
  });

  const {
    data: fimResponse,
    isLoading: fimLoading,
    refetch: refetchFim,
  } = useQuery({
    queryKey: ['asset-fim', id, fimSearch],
    queryFn: () => assetsApi.getAssetFim(id || '', { limit: 200, search: fimSearch.trim() || undefined }),
    enabled: Boolean(id) && activeTab === 'fim',
  });

  const { data: assetIncidents } = useQuery({
    queryKey: ['asset-incidents', id],
    queryFn: incidentsApi.getIncidents,
    enabled: Boolean(id) && activeTab === 'incidents',
    retry: false,
  });

  const { data: assetEvidence } = useQuery({
    queryKey: ['asset-evidence', id],
    queryFn: evidenceApi.getEvidenceList,
    enabled: Boolean(id) && (activeTab === 'evidence' || activeTab === 'history'),
    retry: false,
  });

  const fimScanMutation = useMutation({
    mutationFn: () => assetsApi.triggerFimScan(id || ''),
    onSuccess: (res) => {
      setFimScanMsg(
        res.triggered
          ? `CyberShark FIM syscheck scan triggered for agent ${res.agentId || id}.`
          : `FIM scan unavailable: ${res.engine_error || 'CyberShark Engine unreachable'}`
      );
      queryClient.invalidateQueries({ queryKey: ['asset-fim', id] });
    },
    onError: (err: any) => {
      setFimScanMsg(String(err?.response?.data?.detail || err?.message || 'Failed to trigger FIM scan'));
    },
  });

  if (isLoading) {
    return <LoadingSpinner size="lg" text={`Loading asset telemetry for ${id}...`} />;
  }

  if (!asset) {
    return (
      <ErrorState
        title="Asset Not Found"
        message={`Asset identifier ${id} could not be resolved.`}
        onRetry={() => navigate('/assets')}
      />
    );
  }

  const inv = invResponse?.inventory;
  const livePorts = inv?.ports && inv.ports.length > 0 ? inv.ports : [];
  const liveProcesses = inv?.processes || [];
  const livePackages = (inv?.packages || []).filter((pkg) => {
    if (!pkgFilter.trim()) return true;
    const q = pkgFilter.toLowerCase();
    return (
      String(pkg.name || '').toLowerCase().includes(q) ||
      String(pkg.version || '').toLowerCase().includes(q) ||
      String(pkg.vendor || '').toLowerCase().includes(q)
    );
  });
  const liveNetiface = inv?.netiface || [];
  const liveNetaddr = inv?.netaddr || [];
  const liveHotfixes = inv?.hotfixes || [];
  const exposedRiskPorts = inv?.summary?.exposedRiskPorts || [];

  const tabsConfig = [
    { id: 'overview', label: 'OS & Hardware', icon: <Cpu className="w-3 h-3" /> },
    {
      id: 'ports',
      label: 'Open Ports',
      icon: <Lock className="w-3 h-3" />,
      count: livePorts.length || asset.openPorts.length,
    },
    {
      id: 'services',
      label: 'Processes & Services',
      icon: <Layers className="w-3 h-3" />,
      count: liveProcesses.length || asset.activeServices.length,
    },
    {
      id: 'packages',
      label: 'Installed Packages',
      icon: <Package className="w-3 h-3" />,
      count: inv?.summary?.packagesCount ?? 0,
    },
    {
      id: 'network',
      label: 'Network & Hotfixes',
      icon: <Network className="w-3 h-3" />,
      count: (inv?.summary?.netifaceCount ?? 0) + (inv?.summary?.hotfixesCount ?? 0),
    },
    {
      id: 'fim',
      label: 'File Integrity (FIM)',
      icon: <FileSearch className="w-3 h-3" />,
      count: fimResponse?.total,
    },
    {
      id: 'vulnerabilities',
      label: 'Vulnerabilities',
      icon: <Bug className="w-3 h-3" />,
      count: asset.vulnerabilityCount.critical + asset.vulnerabilityCount.high,
    },
    { id: 'incidents', label: 'Incidents', icon: <Flame className="w-3 h-3" />, count: asset.incidentCount },
    { id: 'evidence', label: 'Evidence', icon: <FileCheck2 className="w-3 h-3" /> },
    { id: 'history', label: 'Scan History', icon: <History className="w-3 h-3" /> },
  ];

  return (
    <div className="space-y-4">
      {/* Header Profile Box */}
      <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg space-y-3">
        <Link
          to="/assets"
          className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:text-cyan-300"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Asset Inventory</span>
        </Link>

        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-[#182235] pt-3">
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-indigo-950/60 border border-indigo-800/80 rounded-lg text-indigo-400">
              <Server className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold font-mono text-slate-100">{asset.hostname}</h1>
                <StatusBadge status={asset.status} size="xs" />
                <span className="text-[10px] font-mono px-2 py-0.5 bg-[#121b2f] text-cyan-300 rounded border border-[#1e2d47]">
                  {asset.ip}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                {asset.os} • Location: <strong className="text-slate-300">{asset.location}</strong>
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4 font-mono text-xs">
            <div className="text-right">
              <span className="text-slate-500 text-[10px] block uppercase">Risk Score</span>
              <RiskScoreBadge score={invResponse?.computedRiskScore ?? asset.riskScore} size="md" showLabel />
            </div>
            <div className="text-right border-l border-[#182235] pl-4">
              <span className="text-slate-500 text-[10px] block uppercase">Evidence Trust</span>
              <span className="text-emerald-400 font-bold text-base">{asset.evidenceTrustScore}/100</span>
            </div>
          </div>
        </div>
      </div>

      {/* Engine Telemetry Diagnostic Banner */}
      {invResponse && !invResponse.engine_connected && (
        <div className="bg-amber-950/40 border border-amber-800/70 px-3 py-2 rounded-lg font-mono text-xs text-amber-200 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              <strong>CyberShark Engine Live Syscollector/FIM Offline:</strong>{' '}
              {invResponse.engine_error || 'Live endpoint inventory collector unreachable.'}{' '}
              {asset.openPorts.length > 0 ? 'Showing stored baseline metadata below.' : ''}
            </span>
          </div>
          <button
            onClick={() => refetchInventory()}
            className="inline-flex items-center gap-1 px-2.5 py-1 bg-amber-900/60 hover:bg-amber-800 rounded text-white shrink-0"
          >
            <RefreshCw className={`w-3 h-3 ${invLoading ? 'animate-spin' : ''}`} />
            <span>Retry</span>
          </button>
        </div>
      )}

      {/* Pluggable Collectors Strip */}
      {invResponse?.modules && invResponse.modules.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 bg-[#080d17] border border-[#182235] px-3 py-2 rounded-lg font-mono text-[11px]">
          <span className="text-slate-400 uppercase font-bold">Pluggable Collectors:</span>
          {invResponse.modules.map((m) => (
            <span
              key={m.moduleId}
              className="px-2 py-0.5 bg-cyan-950/50 border border-cyan-800/70 rounded text-cyan-300"
              title={m.description}
            >
              {m.displayName} ({m.moduleId})
            </span>
          ))}
          {invResponse.agentId && (
            <span className="ml-auto text-slate-400">
              Mapped Engine Agent: <strong className="text-cyan-300">{invResponse.agentId}</strong>
            </span>
          )}
        </div>
      )}

      {/* Tabs */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-hidden">
        <Tabs tabs={tabsConfig} activeTab={activeTab} onChange={setActiveTab} />
      </div>

      {/* Tab Panels */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Main Content (2 Cols) */}
        <div className="lg:col-span-2 space-y-4">
          {/* TAB 1: OS & HARDWARE OVERVIEW */}
          {activeTab === 'overview' && (
            <div className="space-y-4">
              <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-4">
                <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                  Asset Telemetry Profile
                </h3>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 font-mono text-xs">
                  <div className="bg-[#080d17] p-3 rounded border border-[#182235]">
                    <span className="text-slate-500 text-[10px] block uppercase">MAC Address</span>
                    <span className="text-slate-200">{asset.macAddress}</span>
                  </div>
                  <div className="bg-[#080d17] p-3 rounded border border-[#182235]">
                    <span className="text-slate-500 text-[10px] block uppercase">Last Network Scan</span>
                    <span className="text-slate-200">{formatTimestamp(asset.lastScan)}</span>
                  </div>
                  <div className="bg-[#080d17] p-3 rounded border border-[#182235]">
                    <span className="text-slate-500 text-[10px] block uppercase">Last Seen Activity</span>
                    <span className="text-cyan-300">{formatTimestamp(asset.lastSeen)}</span>
                  </div>
                </div>

                <div>
                  <span className="text-xs font-semibold text-slate-300 uppercase tracking-wider block mb-2 font-mono">
                    Applied Security Tags
                  </span>
                  <div className="flex flex-wrap gap-1.5 font-mono text-xs">
                    {asset.tags.map((t) => (
                      <span key={t} className="px-2 py-0.5 bg-[#121b2f] border border-[#1e2d47] rounded text-slate-300">
                        #{t}
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              {/* Live Syscollector OS & Hardware */}
              <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3 font-mono text-xs">
                <div className="flex items-center justify-between border-b border-[#182235] pb-2">
                  <span className="font-bold text-slate-200 uppercase flex items-center gap-1.5">
                    <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                    Syscollector OS &amp; Hardware Specifications
                  </span>
                  <span className="text-[10px] text-slate-400">
                    {invResponse?.engine_connected ? 'Live Agent Inventory' : 'Awaiting Engine Telemetry'}
                  </span>
                </div>
                {inv && (Object.keys(inv.os || {}).length > 0 || Object.keys(inv.hardware || {}).length > 0) ? (
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                    <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                      <span className="text-[10px] text-slate-500 block">OS NAME / RELEASE</span>
                      <span className="text-slate-200">
                        {inv.os?.os?.name || inv.os?.sysname || asset.os} {inv.os?.os?.version || inv.os?.release || ''}
                      </span>
                    </div>
                    <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                      <span className="text-[10px] text-slate-500 block">ARCHITECTURE</span>
                      <span className="text-slate-200">{inv.os?.architecture || '—'}</span>
                    </div>
                    <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                      <span className="text-[10px] text-slate-500 block">CPU MODEL</span>
                      <span className="text-slate-200 truncate block">{inv.hardware?.cpu?.name || '—'}</span>
                    </div>
                    <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                      <span className="text-[10px] text-slate-500 block">CPU CORES / MHz</span>
                      <span className="text-cyan-300">
                        {inv.hardware?.cpu?.cores ?? '—'} cores ({inv.hardware?.cpu?.mhz ?? '—'} MHz)
                      </span>
                    </div>
                    <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                      <span className="text-[10px] text-slate-500 block">TOTAL RAM</span>
                      <span className="text-emerald-300">
                        {inv.hardware?.ram?.total ? `${Math.round(Number(inv.hardware.ram.total) / 1024)} MB` : '—'}
                      </span>
                    </div>
                    <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                      <span className="text-[10px] text-slate-500 block">INVENTORY COUNTS</span>
                      <span className="text-slate-200">
                        {inv.summary.packagesCount} pkgs • {inv.summary.processesCount} procs • {inv.summary.portsCount} ports
                      </span>
                    </div>
                  </div>
                ) : (
                  <div className="p-3 bg-[#080d17] border border-[#182235] rounded text-slate-400">
                    No live Syscollector OS/hardware record received yet for this asset.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: OPEN PORTS */}
          {activeTab === 'ports' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg overflow-hidden">
              {exposedRiskPorts.length > 0 && (
                <div className="px-3 py-2 bg-red-950/40 border-b border-red-900/60 font-mono text-xs text-red-300">
                  Exposed High-Risk Management Ports Detected: <strong>{exposedRiskPorts.join(', ')}</strong>
                </div>
              )}
              <table className="w-full text-left font-mono text-xs">
                <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px]">
                  <tr>
                    <th className="py-2.5 px-3">Port</th>
                    <th className="py-2.5 px-3">Protocol</th>
                    <th className="py-2.5 px-3">Process / Service</th>
                    <th className="py-2.5 px-3">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#182235]">
                  {livePorts.length > 0 ? (
                    livePorts.map((p: any, idx: number) => (
                      <tr key={idx} className="soc-table-row">
                        <td className="py-2 px-3 font-bold text-cyan-300">{p.local?.port ?? p.port ?? '—'}</td>
                        <td className="py-2 px-3 text-slate-400 uppercase">{p.protocol || 'tcp'}</td>
                        <td className="py-2 px-3 text-slate-200">{p.process || p.service || 'unknown'}</td>
                        <td className="py-2 px-3">
                          <span className="text-[10px] px-2 py-0.5 bg-emerald-950/60 text-emerald-300 border border-emerald-800/80 rounded">
                            {p.state || 'LISTENING'}
                          </span>
                        </td>
                      </tr>
                    ))
                  ) : asset.openPorts.length > 0 ? (
                    asset.openPorts.map((p) => (
                      <tr key={p.port} className="soc-table-row">
                        <td className="py-2 px-3 font-bold text-cyan-300">{p.port}</td>
                        <td className="py-2 px-3 text-slate-400">{p.protocol}</td>
                        <td className="py-2 px-3 text-slate-200">{p.service}</td>
                        <td className="py-2 px-3">
                          <span className="text-[10px] px-2 py-0.5 bg-emerald-950/60 text-emerald-300 border border-emerald-800/80 rounded">
                            {p.state}
                          </span>
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={4} className="py-6 text-center text-slate-500">
                        0 open listening ports enumerated for this host.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}

          {/* TAB 3: RUNNING PROCESSES & SERVICES */}
          {activeTab === 'services' && (
            <div className="space-y-4">
              {liveProcesses.length > 0 && (
                <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg overflow-hidden">
                  <div className="p-3 border-b border-[#182235] flex items-center justify-between font-mono text-xs">
                    <span className="font-bold text-slate-200 uppercase">Live Endpoint Processes ({liveProcesses.length})</span>
                    <span className="text-[10px] text-cyan-300">Syscollector Runtime</span>
                  </div>
                  <div className="max-h-80 overflow-y-auto">
                    <table className="w-full text-left font-mono text-xs">
                      <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px]">
                        <tr>
                          <th className="py-2 px-3">PID</th>
                          <th className="py-2 px-3">Process</th>
                          <th className="py-2 px-3">User</th>
                          <th className="py-2 px-3">Command</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#182235]">
                        {liveProcesses.map((proc: any, idx: number) => (
                          <tr key={idx} className="soc-table-row">
                            <td className="py-2 px-3 text-cyan-300 font-bold">{proc.pid ?? '—'}</td>
                            <td className="py-2 px-3 text-slate-200">{proc.name || '—'}</td>
                            <td className="py-2 px-3 text-slate-400">{proc.euser || proc.ruser || '—'}</td>
                            <td className="py-2 px-3 text-slate-400 truncate max-w-xs">{proc.cmd || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-2">
                <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono mb-3">
                  Discovered Daemon Services
                </h3>
                {asset.activeServices.length === 0 ? (
                  <div className="text-xs font-mono text-slate-500">0 daemon services recorded.</div>
                ) : (
                  <div className="grid grid-cols-2 gap-2 font-mono text-xs">
                    {asset.activeServices.map((srv) => (
                      <div key={srv} className="p-2.5 bg-[#080d17] border border-[#182235] rounded flex items-center justify-between">
                        <span className="text-slate-200">{srv}</span>
                        <span className="text-[10px] text-emerald-400">RUNNING</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 4: INSTALLED PACKAGES */}
          {activeTab === 'packages' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg overflow-hidden font-mono text-xs">
              <div className="p-3 border-b border-[#182235] flex flex-wrap items-center justify-between gap-2">
                <span className="font-bold text-slate-200 uppercase">Installed Software Packages ({livePackages.length})</span>
                <input
                  value={pkgFilter}
                  onChange={(e) => setPkgFilter(e.target.value)}
                  placeholder="Filter packages by name, version, vendor..."
                  className="bg-[#080d17] border border-[#1f2d47] rounded px-2.5 py-1 text-slate-200 text-xs"
                />
              </div>
              {livePackages.length === 0 ? (
                <div className="p-6 text-center text-slate-500">
                  0 software packages reported for this endpoint.
                </div>
              ) : (
                <div className="max-h-96 overflow-y-auto">
                  <table className="w-full text-left">
                    <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px]">
                      <tr>
                        <th className="py-2 px-3">Package Name</th>
                        <th className="py-2 px-3">Version</th>
                        <th className="py-2 px-3">Architecture</th>
                        <th className="py-2 px-3">Vendor / Format</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#182235]">
                      {livePackages.map((pkg: any, idx: number) => (
                        <tr key={idx} className="soc-table-row">
                          <td className="py-2 px-3 text-cyan-300 font-bold">{pkg.name || '—'}</td>
                          <td className="py-2 px-3 text-slate-200">{pkg.version || '—'}</td>
                          <td className="py-2 px-3 text-slate-400">{pkg.architecture || '—'}</td>
                          <td className="py-2 px-3 text-slate-400">{pkg.vendor || pkg.format || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* TAB 5: NETWORK INTERFACES & HOTFIXES */}
          {activeTab === 'network' && (
            <div className="space-y-4 font-mono text-xs">
              <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg overflow-hidden">
                <div className="p-3 border-b border-[#182235] font-bold text-slate-200 uppercase">
                  Network Interfaces ({liveNetiface.length}) &amp; Addresses ({liveNetaddr.length})
                </div>
                {liveNetiface.length === 0 && liveNetaddr.length === 0 ? (
                  <div className="p-6 text-center text-slate-500">0 network interfaces collected yet.</div>
                ) : (
                  <table className="w-full text-left">
                    <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px]">
                      <tr>
                        <th className="py-2 px-3">Interface</th>
                        <th className="py-2 px-3">Type / MAC</th>
                        <th className="py-2 px-3">IP Addresses</th>
                        <th className="py-2 px-3">State</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#182235]">
                      {liveNetiface.map((nic: any, idx: number) => {
                        const addrs = liveNetaddr
                          .filter((a: any) => a.iface === nic.name)
                          .map((a: any) => a.address)
                          .filter(Boolean);
                        return (
                          <tr key={idx} className="soc-table-row">
                            <td className="py-2 px-3 text-cyan-300 font-bold">{nic.name || '—'}</td>
                            <td className="py-2 px-3 text-slate-400">{nic.type || 'eth'} • {nic.mac || '—'}</td>
                            <td className="py-2 px-3 text-slate-200">{addrs.join(', ') || '—'}</td>
                            <td className="py-2 px-3 text-emerald-400">{nic.state || 'up'}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>

              <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-2">
                <div className="font-bold text-slate-200 uppercase">Installed OS Hotfixes / Patches ({liveHotfixes.length})</div>
                {liveHotfixes.length === 0 ? (
                  <div className="text-slate-500">0 Windows hotfixes recorded on this host.</div>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {liveHotfixes.map((hf: any, idx: number) => (
                      <span key={idx} className="px-2 py-0.5 bg-[#080d17] border border-[#182235] rounded text-cyan-300">
                        {hf.hotfix || hf.id || JSON.stringify(hf)}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 6: FILE INTEGRITY MONITORING (FIM) */}
          {activeTab === 'fim' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg overflow-hidden font-mono text-xs">
              <div className="p-3 border-b border-[#182235] flex flex-wrap items-center justify-between gap-2">
                <span className="font-bold text-slate-200 uppercase">
                  File Integrity Monitoring (Syscheck) — {fimResponse?.total ?? 0} tracked entries
                </span>
                <div className="flex items-center gap-2">
                  <input
                    value={fimSearch}
                    onChange={(e) => setFimSearch(e.target.value)}
                    placeholder="Filter file path..."
                    className="bg-[#080d17] border border-[#1f2d47] rounded px-2.5 py-1 text-slate-200 text-xs"
                  />
                  <Button
                    variant="primary"
                    size="xs"
                    isLoading={fimScanMutation.isPending}
                    onClick={() => fimScanMutation.mutate()}
                    leftIcon={<Play className="w-3 h-3" />}
                  >
                    Run FIM Scan
                  </Button>
                  <button
                    onClick={() => refetchFim()}
                    className="p-1.5 bg-[#080d17] border border-[#1f2d47] rounded text-slate-300 hover:text-white"
                    title="Refresh FIM entries"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${fimLoading ? 'animate-spin text-cyan-400' : ''}`} />
                  </button>
                </div>
              </div>

              {fimScanMsg && (
                <div className="px-3 py-2 bg-cyan-950/40 border-b border-cyan-800/70 text-cyan-200">
                  {fimScanMsg}
                </div>
              )}

              {fimLoading ? (
                <LoadingSpinner size="md" text="Loading monitored file checksums..." />
              ) : !fimResponse?.records || fimResponse.records.length === 0 ? (
                <div className="p-6 text-center text-slate-500">
                  {fimResponse?.engine_connected === false
                    ? `FIM records unavailable while CyberShark Engine is offline (${fimResponse.engine_error || 'unreachable'}).`
                    : '0 monitored FIM records returned for this host.'}
                </div>
              ) : (
                <div className="max-h-96 overflow-auto">
                  <table className="w-full text-left">
                    <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px]">
                      <tr>
                        <th className="py-2 px-3">Path</th>
                        <th className="py-2 px-3">Size</th>
                        <th className="py-2 px-3">Owner / Perm</th>
                        <th className="py-2 px-3">SHA-256</th>
                        <th className="py-2 px-3">Modified</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#182235]">
                      {fimResponse.records.map((rec, idx) => (
                        <tr key={idx} className="soc-table-row">
                          <td className="py-2 px-3 text-cyan-300 font-bold break-all max-w-xs">{rec.path}</td>
                          <td className="py-2 px-3 text-slate-300">
                            {typeof rec.size === 'number' ? formatBytes(rec.size) : '—'}
                          </td>
                          <td className="py-2 px-3 text-slate-400">
                            {rec.owner || 'root'} {rec.permissions ? `(${rec.permissions})` : ''}
                          </td>
                          <td className="py-2 px-3 text-slate-400 font-mono text-[10px]">
                            {rec.sha256 ? `${rec.sha256.slice(0, 16)}...` : rec.md5 || '—'}
                          </td>
                          <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                            {rec.modifiedAt ? formatTimestamp(rec.modifiedAt) : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* TAB 7: VULNERABILITIES */}
          {activeTab === 'vulnerabilities' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                Detected CVE Exposure Summary
              </h3>
              <div className="p-3 bg-[#080d17] border border-[#182235] rounded flex items-center justify-between font-mono text-xs">
                <span className="text-slate-300">
                  Critical: <strong className="text-red-400">{asset.vulnerabilityCount.critical}</strong> • High:{' '}
                  <strong className="text-orange-400">{asset.vulnerabilityCount.high}</strong> • Medium:{' '}
                  <strong className="text-amber-300">{asset.vulnerabilityCount.medium}</strong>
                </span>
                <Link to="/vulnerabilities" className="text-cyan-400 hover:underline">
                  Inspect Live Vulnerabilities →
                </Link>
              </div>
            </div>
          )}

          {activeTab === 'incidents' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-2 text-xs font-mono">
              <h3 className="font-bold text-slate-200 uppercase">Correlated Incidents for {asset.hostname}</h3>
              {(() => {
                const matched = (assetIncidents || []).filter(
                  (inc: any) =>
                    (inc.affectedAssetIds || []).includes(asset.id) ||
                    (inc.affectedAssetNames || []).includes(asset.hostname) ||
                    String(inc.summary || '').toLowerCase().includes(asset.hostname.toLowerCase()),
                );
                return matched.length === 0 ? (
                  <p className="text-slate-400">0 incidents correlated for {asset.hostname}.</p>
                ) : (
                  matched.map((inc: any) => (
                    <Link key={inc.id} to={`/incidents/${inc.id}`} className="block p-2.5 bg-[#080d17] border border-[#182235] rounded hover:border-cyan-700">
                      <span className="text-cyan-300 font-bold">{inc.id}</span> · {inc.title} ({inc.status})
                    </Link>
                  ))
                );
              })()}
            </div>
          )}

          {(activeTab === 'evidence' || activeTab === 'history') && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-2 text-xs font-mono">
              <h3 className="font-bold text-slate-200 uppercase">Forensic Evidence &amp; Custody Records</h3>
              {(() => {
                const matched = ((assetEvidence as any[]) || []).filter(
                  (ev: any) =>
                    String(ev.source || ev.assetId || '').toLowerCase().includes(asset.hostname.toLowerCase()) ||
                    String(ev.assetId || '') === asset.id,
                );
                return matched.length === 0 ? (
                  <p className="text-slate-400">0 forensic evidence artifacts recorded for {asset.hostname}.</p>
                ) : (
                  matched.map((ev: any) => (
                    <Link key={ev.id} to={`/evidence/${ev.id}`} className="block p-2.5 bg-[#080d17] border border-[#182235] rounded hover:border-cyan-700">
                      <span className="text-cyan-300 font-bold">{ev.id}</span> · {ev.title} (SHA-256: {String(ev.contentHashSha256 || '').slice(0, 16)}...)
                    </Link>
                  ))
                );
              })()}
            </div>
          )}
        </div>

        {/* Right Column Summary */}
        <div className="space-y-4">
          <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3 font-mono text-xs">
            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
              Vulnerability Breakdown
            </h3>
            <div className="space-y-1.5">
              <div className="flex justify-between text-red-400">
                <span>Critical Severity:</span>
                <span className="font-bold">{asset.vulnerabilityCount.critical}</span>
              </div>
              <div className="flex justify-between text-orange-400">
                <span>High Severity:</span>
                <span className="font-bold">{asset.vulnerabilityCount.high}</span>
              </div>
              <div className="flex justify-between text-amber-400">
                <span>Medium Severity:</span>
                <span className="font-bold">{asset.vulnerabilityCount.medium}</span>
              </div>
              <div className="flex justify-between text-emerald-400">
                <span>Low Severity:</span>
                <span className="font-bold">{asset.vulnerabilityCount.low}</span>
              </div>
            </div>

            <div className="border-t border-[#182235] pt-3">
              <Link
                to="/ai-analyst"
                className="w-full py-2 bg-[#121b2f] hover:bg-cyan-600 hover:text-white border border-[#1e2d47] hover:border-cyan-500 rounded text-xs font-semibold transition-all inline-flex items-center justify-center gap-1.5 text-slate-200"
              >
                <span>Ask AI Analyst About Host</span>
                <ExternalLink className="w-3 h-3" />
              </Link>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
