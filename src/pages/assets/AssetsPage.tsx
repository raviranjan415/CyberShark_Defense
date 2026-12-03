import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { assetsApi } from '../../services/api/assets';
import { RiskScoreBadge } from '../../components/security/RiskScoreBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { Server, Search, ExternalLink, Layers } from 'lucide-react';

export const AssetsPage: React.FC = () => {
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [locationFilter, setLocationFilter] = useState<string>('all');

  const { data: assets, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['assets-inventory'],
    queryFn: assetsApi.getAssets,
  });

  const { data: modulesData } = useQuery({
    queryKey: ['inventory-modules'],
    queryFn: assetsApi.getInventoryModules,
  });

  const filteredAssets = (assets || []).filter((ast) => {
    if (typeFilter !== 'all' && ast.type !== typeFilter) return false;
    if (locationFilter !== 'all' && ast.location !== locationFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        ast.hostname.toLowerCase().includes(q) ||
        ast.ip.includes(q) ||
        ast.os.toLowerCase().includes(q) ||
        ast.tags.some((t) => t.toLowerCase().includes(q))
      );
    }
    return true;
  });

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded text-indigo-400">
            <Server className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              SECURITY ASSET INVENTORY & RISK PROFILING
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Continuous endpoint discovery, open port enumeration, CVE posture, and dynamic trust scoring.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs font-mono text-slate-400">
            Total Monitored: <strong className="text-cyan-300">{assets?.length || 0}</strong> hosts
          </span>
        </div>
      </div>

      {/* Pluggable Inventory Modules */}
      {modulesData && modulesData.modules.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 bg-[#080d17] border border-[#182235] px-3 py-2 rounded-lg font-mono text-[11px]">
          <div className="flex items-center gap-2 text-slate-400">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            <span className="uppercase font-bold text-slate-300">Active Inventory Modules:</span>
            {modulesData.modules.map((mod) => (
              <span
                key={mod.moduleId}
                title={mod.description}
                className="px-2 py-0.5 bg-cyan-950/50 border border-cyan-800/70 rounded text-cyan-300"
              >
                {mod.displayName} v{mod.version} ({mod.capabilities.length} collectors)
              </span>
            ))}
          </div>
          <span className="text-[10px] text-slate-500">
            Select any host below to inspect OS, Packages, Ports, Processes &amp; FIM
          </span>
        </div>
      )}

      {/* Filter Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search hostname, IP, OS, tags..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>

        <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <span className="text-slate-500">Asset Type:</span>
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="bg-transparent border-none text-xs text-slate-200 focus:outline-none cursor-pointer w-full"
          >
            <option value="all" className="bg-[#0c1220]">All Asset Types</option>
            <option value="SERVER" className="bg-[#0c1220]">Server</option>
            <option value="WORKSTATION" className="bg-[#0c1220]">Workstation</option>
            <option value="DATABASE" className="bg-[#0c1220]">Database</option>
            <option value="FIREWALL" className="bg-[#0c1220]">Firewall</option>
            <option value="CLOUD_INSTANCE" className="bg-[#0c1220]">Cloud Instance</option>
          </select>
        </div>

        <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <span className="text-slate-500">Location:</span>
          <select
            value={locationFilter}
            onChange={(e) => setLocationFilter(e.target.value)}
            className="bg-transparent border-none text-xs text-slate-200 focus:outline-none cursor-pointer w-full"
          >
            <option value="all" className="bg-[#0c1220]">All Locations</option>
            <option value="DMZ" className="bg-[#0c1220]">DMZ Perimeter</option>
            <option value="INTERNAL_HQ" className="bg-[#0c1220]">Internal HQ</option>
            <option value="AWS_US_EAST" className="bg-[#0c1220]">AWS US-East</option>
          </select>
        </div>
      </div>

      {/* Asset Table */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
        {isLoading ? (
          <LoadingSpinner size="lg" text="Enumerating network assets..." />
        ) : isError ? (
          <div className="p-6 m-4 bg-red-950/60 border border-red-800 rounded-lg text-xs font-mono text-red-200 space-y-2">
            <div className="font-bold">Failed to Load Asset Inventory</div>
            <div>{String((error as any)?.response?.data?.detail || (error as any)?.message || 'Backend API request failed')}</div>
            <button onClick={() => refetch()} className="px-3 py-1 bg-red-900 hover:bg-red-800 rounded text-white">Retry</button>
          </div>
        ) : filteredAssets.length === 0 ? (
          <EmptyState title="0 Assets Found — Check Connected Forwarders" description="Enroll an endpoint forwarder or clear search filters to view monitored hosts." />
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Hostname</th>
                <th className="py-2.5 px-3">IPv4 Address</th>
                <th className="py-2.5 px-3">Operating System</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">Location</th>
                <th className="py-2.5 px-3">Risk Score</th>
                <th className="py-2.5 px-3">Evidence Trust</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {filteredAssets.map((ast) => (
                <tr key={ast.id} className="soc-table-row transition-colors">
                  <td className="py-2.5 px-3 font-bold text-cyan-300 whitespace-nowrap">
                    <Link to={`/assets/${ast.id}`} className="hover:underline">
                      {ast.hostname}
                    </Link>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">{ast.ip}</td>
                  <td className="py-2.5 px-3 text-slate-300 font-sans text-xs max-w-[200px] truncate">
                    {ast.os}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="text-[10px] px-1.5 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded">
                      {ast.type}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">{ast.location}</td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <RiskScoreBadge score={ast.riskScore} />
                  </td>
                  <td className="py-2.5 px-3 text-emerald-400 font-semibold whitespace-nowrap">
                    {ast.evidenceTrustScore}/100
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <StatusBadge status={ast.status} size="xs" />
                  </td>
                  <td className="py-2.5 px-3 text-right whitespace-nowrap">
                    <Link
                      to={`/assets/${ast.id}`}
                      className="px-2.5 py-1 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-[11px] font-mono text-slate-300 transition-colors inline-flex items-center gap-1"
                    >
                      <span>Details</span>
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
