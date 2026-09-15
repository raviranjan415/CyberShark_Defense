import React, { useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { assetsApi } from '../../services/api/assets';
import { RiskScoreBadge } from '../../components/security/RiskScoreBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { Tabs } from '../../components/ui/Tabs';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, ErrorState } from '../../components/ui/LoadingStates';
import { formatTimestamp } from '../../utils/formatters';
import {
  Server,
  ArrowLeft,
  Shield,
  Activity,
  Layers,
  Bug,
  Flame,
  Globe2,
  FileCheck2,
  History,
  Lock,
  ExternalLink,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const AssetDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState<string>('overview');

  const { data: asset, isLoading } = useQuery({
    queryKey: ['asset-detail', id],
    queryFn: () => assetsApi.getAssetById(id || 'AST-001'),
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

  const tabsConfig = [
    { id: 'overview', label: 'Overview', icon: <Server className="w-3 h-3" /> },
    { id: 'ports', label: 'Open Ports', icon: <Lock className="w-3 h-3" />, count: asset.openPorts.length },
    { id: 'services', label: 'Services', icon: <Layers className="w-3 h-3" />, count: asset.activeServices.length },
    { id: 'vulnerabilities', label: 'Vulnerabilities', icon: <Bug className="w-3 h-3" />, count: asset.vulnerabilityCount.critical + asset.vulnerabilityCount.high },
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
              <RiskScoreBadge score={asset.riskScore} size="md" showLabel />
            </div>
            <div className="text-right border-l border-[#182235] pl-4">
              <span className="text-slate-500 text-[10px] block uppercase">Evidence Trust</span>
              <span className="text-emerald-400 font-bold text-base">{asset.evidenceTrustScore}/100</span>
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-hidden">
        <Tabs tabs={tabsConfig} activeTab={activeTab} onChange={setActiveTab} />
      </div>

      {/* Tab Panels */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Main Content (2 Cols) */}
        <div className="lg:col-span-2 space-y-4">
          {/* TAB 1: OVERVIEW */}
          {activeTab === 'overview' && (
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
          )}

          {/* TAB 2: OPEN PORTS */}
          {activeTab === 'ports' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg overflow-hidden">
              <table className="w-full text-left font-mono text-xs">
                <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px]">
                  <tr>
                    <th className="py-2.5 px-3">Port</th>
                    <th className="py-2.5 px-3">Protocol</th>
                    <th className="py-2.5 px-3">Service Name</th>
                    <th className="py-2.5 px-3">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#182235]">
                  {asset.openPorts.map((p) => (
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
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* TAB 3: SERVICES */}
          {activeTab === 'services' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-2">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono mb-3">
                Discovered Daemon Services
              </h3>
              <div className="grid grid-cols-2 gap-2 font-mono text-xs">
                {asset.activeServices.map((srv) => (
                  <div key={srv} className="p-2.5 bg-[#080d17] border border-[#182235] rounded flex items-center justify-between">
                    <span className="text-slate-200">{srv}</span>
                    <span className="text-[10px] text-emerald-400">RUNNING</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 4: VULNERABILITIES */}
          {activeTab === 'vulnerabilities' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                Detected CVE Exposure
              </h3>
              <div className="p-3 bg-[#080d17] border border-red-900/40 rounded flex items-center justify-between">
                <div>
                  <span className="text-xs font-bold font-mono text-red-400">CVE-2024-38077 (CVSS 9.8)</span>
                  <p className="text-xs text-slate-300 mt-0.5">Windows Remote Desktop Licensing Heap Overflow</p>
                </div>
                <Link to="/vulnerabilities/VULN-001" className="text-xs font-mono text-cyan-400 hover:underline">
                  Inspect CVE →
                </Link>
              </div>
            </div>
          )}

          {/* OTHER TABS FALLBACK */}
          {(activeTab === 'incidents' || activeTab === 'evidence' || activeTab === 'history') && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 text-xs font-mono text-slate-300">
              Correlated forensic telemetry and provenance hashes synchronized for {asset.hostname}.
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
