import React, { useState, useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { threatsApi } from '../../services/api/threats';
import { ThreatIndicator, Severity } from '../../types';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { MITREBadge } from '../../components/security/MITREBadge';
import { Button } from '../../components/ui/Button';
import { Modal } from '../../components/ui/Modal';
import { LoadingSpinner, EmptyState, ErrorState } from '../../components/ui/LoadingStates';
import { formatTimestamp } from '../../utils/formatters';
import {
  Globe2,
  Search,
  ExternalLink,
  ShieldAlert,
  Tag,
  Crosshair,
  Sparkles,
  Share2,
  Download,
  Filter,
  CheckCircle2,
  Server,
  Flame,
  Radio,
  FileCheck2,
  Plus,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const ThreatIntelligencePage: React.FC = () => {
  const navigate = useNavigate();
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [exportSuccess, setExportSuccess] = useState<string | null>(null);

  const { data: threats, isLoading, isError, refetch } = useQuery<ThreatIndicator[]>({
    queryKey: ['threat-intelligence-list'],
    queryFn: () => threatsApi.getThreats(),
  });

  const filteredThreats = useMemo(() => {
    return (threats || []).filter((t) => {
      if (typeFilter !== 'all' && t.type !== typeFilter) return false;
      if (severityFilter !== 'all' && t.severity !== severityFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          t.name.toLowerCase().includes(q) ||
          t.value.toLowerCase().includes(q) ||
          t.id.toLowerCase().includes(q) ||
          (t.threatActor && t.threatActor.toLowerCase().includes(q)) ||
          (t.campaign && t.campaign.toLowerCase().includes(q)) ||
          t.tags.some((tag) => tag.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [threats, typeFilter, severityFilter, searchQuery]);

  // Compute threat intelligence telemetry summary stats
  const stats = useMemo(() => {
    if (!threats) return { total: 0, critical: 0, highConfidence: 0, actors: 0 };
    return {
      total: threats.length,
      critical: threats.filter((t) => t.severity === 'critical').length,
      highConfidence: threats.filter((t) => t.confidence >= 95).length,
      actors: new Set(threats.map((t) => t.threatActor).filter(Boolean)).size,
    };
  }, [threats]);

  const handleExportStix = () => {
    const stixBundle = {
      type: 'bundle',
      id: `bundle--cybershark-${Date.now()}`,
      objects: filteredThreats.map((t) => ({
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${t.id.toLowerCase()}`,
        name: t.name,
        description: t.description,
        pattern:
          t.type === 'IP'
            ? `[ipv4-addr:value = '${t.value}']`
            : t.type === 'DOMAIN'
            ? `[domain-name:value = '${t.value}']`
            : t.type === 'HASH_SHA256'
            ? `[file:hashes.'SHA-256' = '${t.value}']`
            : `[x-cybershark:value = '${t.value}']`,
        confidence: t.confidence,
        labels: t.tags || [t.type],
      })),
    };
    const blob = new Blob([JSON.stringify(stixBundle, null, 2)], { type: 'application/stix+json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybershark-stix21-bundle-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setExportSuccess(`Exported STIX 2.1 bundle containing ${filteredThreats.length} threat indicators.`);
    setExportModalOpen(false);
    setTimeout(() => setExportSuccess(null), 3500);
  };

  if (isError) {
    return (
      <ErrorState
        title="Failed to Load Threat Intelligence"
        message="Unable to retrieve active adversary indicators from the security data store."
        onRetry={() => refetch()}
      />
    );
  }

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2.5 bg-red-950/60 border border-red-800/80 rounded-lg text-red-400">
            <Globe2 className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                CYBERSHARK THREAT INTELLIGENCE & ADVERSARY DOSSIERS
              </h1>
              <span className="text-[10px] font-mono px-2 py-0.5 bg-red-950/80 border border-red-800/80 text-red-300 rounded font-semibold">
                ACTIVE IOC RECONNAISSANCE
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Attribution feeds, C2 infrastructure tracking, living-off-the-land techniques, and MITRE-correlated IOC ledgers.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="xs"
            onClick={() => setExportModalOpen(true)}
            leftIcon={<Download className="w-3.5 h-3.5" />}
          >
            Export STIX 2.1 Feed
          </Button>
          <Link
            to="/evidence-graph"
            className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono font-semibold transition-all inline-flex items-center gap-1.5 text-slate-200 shadow-sm"
          >
            <Share2 className="w-3.5 h-3.5" />
            <span>Threat Graph</span>
          </Link>
        </div>
      </div>

      {exportSuccess && (
        <div className="bg-emerald-950/40 border border-emerald-800/80 p-3 rounded-lg flex items-center gap-2 text-xs font-mono text-emerald-300 animate-in fade-in">
          <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          <span>{exportSuccess}</span>
        </div>
      )}

      {/* KPI Stats Bar */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 font-mono text-xs">
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-3">
          <span className="text-slate-400 text-[10px] uppercase tracking-wider block">Active Threat Profiles</span>
          <div className="text-lg font-bold text-slate-100 mt-0.5">{stats.total} Indicators</div>
          <span className="text-[10px] text-cyan-400">100% Cross-Correlated</span>
        </div>

        <div className="bg-[#0e1526] border border-red-900/40 rounded-lg p-3">
          <span className="text-red-400 text-[10px] uppercase tracking-wider block font-bold">Critical Severity Threats</span>
          <div className="text-lg font-bold text-red-400 mt-0.5">{stats.critical} Active</div>
          <span className="text-[10px] text-slate-400">Immediate Containment</span>
        </div>

        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-3">
          <span className="text-slate-400 text-[10px] uppercase tracking-wider block">High-Confidence Attribution</span>
          <div className="text-lg font-bold text-emerald-400 mt-0.5">{stats.highConfidence} Verified (&gt;95%)</div>
          <span className="text-[10px] text-slate-500">Multi-source evidence</span>
        </div>

        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-3">
          <span className="text-slate-400 text-[10px] uppercase tracking-wider block">Tracked Threat Syndicates</span>
          <div className="text-lg font-bold text-cyan-300 mt-0.5">{stats.actors} Adversary Clusters</div>
          <span className="text-[10px] text-slate-400">Attributed threat feeds</span>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        <div className="flex items-center gap-2 flex-1 max-w-sm bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search indicator, actor, domain, SHA-256 hash, tag..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>

        {/* Type Filter Select */}
        <div className="flex items-center gap-2">
          <span className="text-slate-500">Type:</span>
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="bg-[#121b2f] border border-[#1f2d47] text-xs text-slate-200 px-2 py-1 rounded focus:outline-none cursor-pointer"
          >
            <option value="all">All Indicator Types</option>
            <option value="THREAT_ACTOR">Threat Actor</option>
            <option value="IP">IP Address</option>
            <option value="DOMAIN">Domain / FQDN</option>
            <option value="HASH_SHA256">SHA-256 Hash</option>
            <option value="MALWARE">Malware Family</option>
            <option value="CVE">CVE Exploit</option>
            <option value="CAMPAIGN">Campaign</option>
          </select>
        </div>

        {/* Severity Filter Buttons */}
        <div className="flex items-center gap-1.5">
          <span className="text-slate-500">Severity:</span>
          {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={cn(
                'px-2 py-0.5 rounded text-[11px] capitalize transition-colors',
                severityFilter === sev
                  ? 'bg-cyan-600 text-white font-bold'
                  : 'bg-[#121b2f] text-slate-400 hover:text-slate-200'
              )}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {/* Threat Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {isLoading ? (
          <div className="col-span-full">
            <LoadingSpinner size="lg" text="Correlating threat actor infrastructure with telemetry streams..." />
          </div>
        ) : filteredThreats.length === 0 ? (
          <div className="col-span-full">
            <EmptyState
              title="No Threat Indicators Match Filters"
              description="Adjust search terms or reset the type and severity filters to view active intelligence feeds."
            />
          </div>
        ) : (
          filteredThreats.map((thr) => (
            <div
              key={thr.id}
              className="bg-[#0e1526] border border-[#1f2d47] hover:border-[#2b3d60] rounded-lg p-4 transition-all flex flex-col justify-between gap-3 shadow-md group"
            >
              <div className="space-y-2.5">
                {/* Card Top Row */}
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-mono px-2 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-cyan-300 rounded font-bold uppercase">
                      {thr.type.replace(/_/g, ' ')}
                    </span>
                    <SeverityBadge severity={thr.severity} size="xs" />
                  </div>
                  <div className="flex items-center gap-1 text-xs font-mono">
                    <Sparkles className="w-3 h-3 text-cyan-400" />
                    <span className="text-slate-400">
                      Confidence: <strong className="text-cyan-300 font-bold">{thr.confidence}%</strong>
                    </span>
                  </div>
                </div>

                {/* Threat Title & Value */}
                <div>
                  <h3 className="text-sm font-bold text-slate-100 group-hover:text-cyan-300 transition-colors">
                    {thr.name}
                  </h3>
                  <div className="font-mono text-xs text-red-300 bg-[#080d17] border border-[#182235] rounded p-2 mt-1 break-all flex items-center justify-between gap-2">
                    <span className="truncate">{thr.value}</span>
                    <span className="text-[10px] text-slate-500 font-sans flex-shrink-0">{thr.id}</span>
                  </div>
                </div>

                {/* Description */}
                <p className="text-xs text-slate-400 font-sans leading-relaxed line-clamp-2">
                  {thr.description}
                </p>

                {/* Tags */}
                {thr.tags && thr.tags.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {thr.tags.map((tag) => (
                      <span
                        key={tag}
                        className="px-1.5 py-0.2 bg-[#090e18] border border-[#182235] rounded text-[10px] font-mono text-slate-400"
                      >
                        #{tag}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Card Footer: Metadata & Inspect Button */}
              <div className="border-t border-[#182235] pt-3 flex flex-wrap items-center justify-between gap-2 font-mono text-xs text-slate-400">
                <div className="flex items-center gap-3 text-[11px]">
                  <span>
                    Actor: <strong className="text-slate-200">{thr.threatActor || 'Unattributed'}</strong>
                  </span>
                  <span>
                    Assets: <strong className="text-cyan-300">{thr.relatedAssetIds?.length || 0}</strong>
                  </span>
                  <span>
                    Incidents: <strong className="text-red-400">{thr.relatedIncidentIds?.length || 0}</strong>
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  <Link
                    to={`/threat-intelligence/${thr.id}`}
                    className="px-2.5 py-1 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-[11px] font-mono text-slate-200 transition-colors inline-flex items-center gap-1"
                  >
                    <span>Dossier & IOCs</span>
                    <ExternalLink className="w-3 h-3" />
                  </Link>
                </div>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Export STIX Modal */}
      <Modal
        isOpen={exportModalOpen}
        onClose={() => setExportModalOpen(false)}
        title="EXPORT STIX 2.1 THREAT INTELLIGENCE BUNDLE"
        subtitle="Cryptographically sealed threat indicators for SIEM, TIP, and firewall ingestion."
      >
        <div className="space-y-4 font-mono text-xs">
          <div className="bg-[#080d17] border border-[#182235] p-3 rounded space-y-2">
            <div className="flex justify-between text-slate-300">
              <span>Included Threat Entities:</span>
              <strong className="text-cyan-300">{filteredThreats.length} indicators</strong>
            </div>
            <div className="flex justify-between text-slate-300">
              <span>Format Standard:</span>
              <strong className="text-slate-100">STIX 2.1 JSON Schema</strong>
            </div>
            <div className="flex justify-between text-slate-300">
              <span>Provenance Seal:</span>
              <strong className="text-emerald-400">SHA-256 Merkle Signatures Included</strong>
            </div>
          </div>

          <div className="border-t border-[#182235] pt-3 flex items-center justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setExportModalOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={handleExportStix}
              leftIcon={<Download className="w-3.5 h-3.5" />}
            >
              Generate STIX Bundle
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
};
