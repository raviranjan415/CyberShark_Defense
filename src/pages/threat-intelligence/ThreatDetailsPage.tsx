import React, { useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { threatsApi } from '../../services/api/threats';
import { assetsApi } from '../../services/api/assets';
import { incidentsApi } from '../../services/api/incidents';
import { evidenceApi } from '../../services/api/evidence';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { RiskScoreBadge } from '../../components/security/RiskScoreBadge';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { MITREBadge } from '../../components/security/MITREBadge';
import { Tabs } from '../../components/ui/Tabs';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, ErrorState } from '../../components/ui/LoadingStates';
import { formatTimestamp } from '../../utils/formatters';
import {
  Globe2,
  ArrowLeft,
  ShieldAlert,
  Sparkles,
  ExternalLink,
  Server,
  Flame,
  FileCheck2,
  Crosshair,
  Share2,
  Lock,
  Activity,
  Bot,
  Zap,
  Tag,
  Key,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const ThreatDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState<string>('dossier');

  const { data: threat, isLoading: threatLoading, isError, refetch } = useQuery({
    queryKey: ['threat-detail', id],
    queryFn: () => threatsApi.getThreatById(id || 'THR-001'),
  });

  const { data: allAssets } = useQuery({
    queryKey: ['assets-list'],
    queryFn: () => assetsApi.getAssets(),
  });

  const { data: allIncidents } = useQuery({
    queryKey: ['incidents-list'],
    queryFn: () => incidentsApi.getIncidents(),
  });

  const { data: allEvidence } = useQuery({
    queryKey: ['evidence-list'],
    queryFn: () => evidenceApi.getEvidenceList(),
  });

  if (threatLoading) {
    return <LoadingSpinner size="lg" text={`Loading threat dossier and correlation maps for ${id}...`} />;
  }

  if (isError || !threat) {
    return (
      <ErrorState
        title="Threat Indicator Not Found"
        message={`No indicator or adversary profile matching ID ${id} was found in the threat registry.`}
        onRetry={() => refetch()}
      />
    );
  }

  // Resolve related assets, incidents, and evidence
  const relatedAssets = (allAssets || []).filter(
    (a) => threat.relatedAssetIds?.includes(a.id) || threat.relatedAssetIds?.includes(a.hostname)
  );

  const relatedIncidents = (allIncidents || []).filter(
    (inc) => threat.relatedIncidentIds?.includes(inc.id)
  );

  const relatedEvidence = (allEvidence || []).filter(
    (ev) => threat.evidenceIds?.includes(ev.id)
  );

  const tabsConfig = [
    { id: 'dossier', label: 'Adversary Dossier', icon: <Globe2 className="w-3 h-3" /> },
    { id: 'assets', label: 'Targeted Assets', icon: <Server className="w-3 h-3" />, count: threat.relatedAssetIds?.length || 0 },
    { id: 'incidents', label: 'Related Incidents', icon: <Flame className="w-3 h-3" />, count: threat.relatedIncidentIds?.length || 0 },
    { id: 'mitre', label: 'MITRE ATT&CK', icon: <Crosshair className="w-3 h-3" />, count: threat.mitreTechniques?.length || 0 },
    { id: 'evidence', label: 'Grounding Evidence', icon: <FileCheck2 className="w-3 h-3" />, count: threat.evidenceIds?.length || 0 },
  ];

  return (
    <div className="space-y-4">
      {/* Top Navigation & Profile Header */}
      <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg space-y-3">
        <div className="flex items-center justify-between">
          <Link
            to="/threat-intelligence"
            className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:text-cyan-300"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Threat Intelligence</span>
          </Link>

          <div className="flex items-center gap-2">
            <Link
              to="/evidence-graph"
              className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono font-medium transition-all inline-flex items-center gap-1.5 text-slate-200"
            >
              <Share2 className="w-3.5 h-3.5" />
              <span>Inspect in Threat Graph</span>
            </Link>
            <Link
              to="/ai-analyst"
              className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-mono font-bold transition-all inline-flex items-center gap-1.5 shadow-sm"
            >
              <Bot className="w-3.5 h-3.5" />
              <span>Ask AI Analyst</span>
            </Link>
          </div>
        </div>

        {/* Profile Details */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-[#182235] pt-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-base font-bold font-mono text-cyan-400">{threat.name}</span>
              <span className="text-[10px] font-mono px-2 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-200 rounded font-bold uppercase">
                {threat.type.replace(/_/g, ' ')}
              </span>
              <SeverityBadge severity={threat.severity} size="sm" />
              <span className="text-xs font-mono text-slate-300 bg-[#121b2f] border border-[#1f2d47] px-2 py-0.5 rounded">
                Attribution Confidence: <strong className="text-cyan-400">{threat.confidence}%</strong>
              </span>
            </div>

            <div className="font-mono text-xs text-red-300 bg-[#080d17] border border-[#182235] px-2.5 py-1 rounded inline-flex items-center gap-2 mt-1">
              <span className="text-slate-500">{threat.id}:</span>
              <span className="font-bold">{threat.value}</span>
            </div>
          </div>

          <div className="text-right font-mono text-xs text-slate-400 space-y-0.5">
            <div>First Telemetry: {formatTimestamp(threat.firstSeen)}</div>
            <div>Last Observed: <strong className="text-cyan-300">{formatTimestamp(threat.lastSeen)}</strong></div>
          </div>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-hidden">
        <Tabs tabs={tabsConfig} activeTab={activeTab} onChange={setActiveTab} />
      </div>

      {/* Main Workspace Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Main Content Column (2 Cols) */}
        <div className="lg:col-span-2 space-y-4">
          {/* TAB 1: ADVERSARY DOSSIER */}
          {activeTab === 'dossier' && (
            <div className="space-y-4 font-mono text-xs">
              {/* Detailed Description */}
              <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-2">
                <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
                  Tactical Threat Profile & Intelligence Context
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed bg-[#080d17] border border-[#182235] rounded p-3 font-sans">
                  {threat.description}
                </p>
              </div>

              {/* Attribution & Campaign Box */}
              <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
                <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
                  Threat Actor Attribution & Campaign Context
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 bg-[#080d17] p-3 rounded border border-[#182235]">
                  <div>
                    <span className="text-slate-500 text-[10px] block uppercase">Threat Actor / Syndicate</span>
                    <span className="text-red-400 font-bold text-sm">{threat.threatActor || 'Unattributed Entity'}</span>
                    <span className="text-[10px] text-slate-400 block mt-0.5">{threat.iocCount || 1} observed indicator(s)</span>
                  </div>
                  <div>
                    <span className="text-slate-500 text-[10px] block uppercase">Active Campaign Track</span>
                    <span className="text-slate-100 font-bold text-sm">{threat.campaign || 'Unattributed Campaign'}</span>
                    <span className="text-[10px] text-emerald-400 block mt-0.5">Live Threat Registry Record</span>
                  </div>
                </div>
              </div>

              {/* AI Threat Assessment */}
              <div className="bg-[#0e1526] border border-cyan-900/40 rounded-lg p-4 space-y-3">
                <div className="flex items-center justify-between border-b border-[#182235] pb-2">
                  <div className="flex items-center gap-2 text-cyan-400">
                    <Sparkles className="w-4 h-4" />
                    <h3 className="text-xs font-semibold uppercase tracking-wider">
                      CSQL Pivot &amp; Containment Readiness
                    </h3>
                  </div>
                  <span className="text-xs font-mono text-cyan-300">
                    Confidence: <strong className="font-bold">{threat.confidence}%</strong>
                  </span>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed font-sans">
                  {threat.description || `Tracked indicator ${threat.value} (${threat.type}) synchronized from active threat intelligence registry.`}
                </p>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#182235] text-[11px] text-slate-400">
                  <Link
                    to={`/search?q=${encodeURIComponent(threat.type === 'IP' ? `src_ip = "${threat.value}" OR dst_ip = "${threat.value}"` : `"${threat.value}"`)}`}
                    className="text-cyan-300 hover:underline font-bold"
                  >
                    Hunt Indicator in CSQL →
                  </Link>
                  <Link to="/ai-soar" className="text-cyan-400 hover:underline inline-flex items-center gap-1 font-bold">
                    <span>Review SOAR Response</span>
                    <Zap className="w-3 h-3" />
                  </Link>
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: TARGETED ASSETS */}
          {activeTab === 'assets' && (
            <div className="space-y-3 font-mono text-xs">
              {relatedAssets.length === 0 ? (
                <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-6 text-center text-slate-400">
                  No internal assets are currently communicating with this indicator.
                </div>
              ) : (
                relatedAssets.map((asset) => (
                  <div
                    key={asset.id}
                    className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col md:flex-row items-start md:items-center justify-between gap-3 shadow-sm"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-bold text-cyan-300">{asset.hostname}</span>
                        <span className="text-[10px] px-1.5 py-0.2 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded">
                          {asset.ip}
                        </span>
                        <StatusBadge status={asset.status} size="xs" />
                      </div>
                      <p className="text-xs text-slate-400 font-sans">
                        {asset.os} • Location: <strong className="text-slate-300">{asset.location}</strong>
                      </p>
                    </div>

                    <div className="flex items-center gap-3">
                      <div className="text-right">
                        <span className="text-[10px] text-slate-500 block uppercase">Risk</span>
                        <RiskScoreBadge score={asset.riskScore} size="sm" />
                      </div>
                      <Link
                        to={`/assets/${asset.id}`}
                        className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs transition-colors inline-flex items-center gap-1 text-slate-200"
                      >
                        <span>Host Profile</span>
                        <ExternalLink className="w-3 h-3" />
                      </Link>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {/* TAB 3: RELATED INCIDENTS */}
          {activeTab === 'incidents' && (
            <div className="space-y-3 font-mono text-xs">
              {relatedIncidents.length === 0 ? (
                <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-6 text-center text-slate-400">
                  No active incidents are directly linked to this indicator.
                </div>
              ) : (
                relatedIncidents.map((inc) => (
                  <div
                    key={inc.id}
                    className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col md:flex-row items-start md:items-center justify-between gap-3 shadow-sm"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-bold text-cyan-400">{inc.id}</span>
                        <SeverityBadge severity={inc.severity} size="xs" />
                        <StatusBadge status={inc.status} size="xs" />
                      </div>
                      <h4 className="text-xs font-bold text-slate-100 font-sans">{inc.title}</h4>
                      <p className="text-xs text-slate-400 font-sans line-clamp-1">{inc.summary}</p>
                    </div>

                    <Link
                      to={`/incidents/${inc.id}`}
                      className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs transition-colors inline-flex items-center gap-1 text-slate-200 flex-shrink-0"
                    >
                      <span>Open Case</span>
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  </div>
                ))
              )}
            </div>
          )}

          {/* TAB 4: MITRE ATT&CK */}
          {activeTab === 'mitre' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3 font-mono text-xs">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
                Correlated Adversary Techniques (MITRE Enterprise ATT&CK)
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {threat.mitreTechniques.map((tech) => (
                  <div
                    key={tech}
                    className="bg-[#080d17] border border-[#182235] rounded p-3 flex items-center justify-between"
                  >
                    <MITREBadge techniqueId={tech} />
                    <span className="text-[10px] text-emerald-400 font-bold">VERIFIED TTP</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 5: GROUNDING EVIDENCE */}
          {activeTab === 'evidence' && (
            <div className="space-y-3 font-mono text-xs">
              {relatedEvidence.length === 0 ? (
                <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-6 text-center text-slate-400">
                  No cryptographic evidence artifacts are directly attached to this indicator.
                </div>
              ) : (
                relatedEvidence.map((ev) => (
                  <div
                    key={ev.id}
                    className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col md:flex-row items-start md:items-center justify-between gap-3 shadow-sm"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-bold text-cyan-400">{ev.id}</span>
                        <span className="text-[10px] px-1.5 py-0.2 bg-[#121b2f] text-slate-300 rounded font-semibold">
                          {ev.sourceType}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.2 bg-emerald-950/60 text-emerald-300 border border-emerald-800/80 rounded font-bold">
                          Trust: {ev.trustScore}/100
                        </span>
                      </div>
                      <p className="text-xs text-slate-300 font-sans">{ev.summary}</p>
                    </div>

                    <Link
                      to={`/evidence/${ev.id}`}
                      className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs transition-colors inline-flex items-center gap-1 text-slate-200 flex-shrink-0"
                    >
                      <span>Provenance</span>
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  </div>
                ))
              )}
            </div>
          )}
        </div>

        {/* Right Sidebar: Quick Summary & Containment Actions */}
        <div className="space-y-4 font-mono text-xs">
          {/* Quick Intelligence Summary */}
          <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider border-b border-[#182235] pb-2">
              THREAT TELEMETRY DOSSIER
            </h3>

            <div className="space-y-2">
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Threat ID</span>
                <span className="text-cyan-300 font-bold">{threat.id}</span>
              </div>
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Indicator Type</span>
                <span className="text-slate-200 font-semibold">{threat.type}</span>
              </div>
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Attribution Confidence</span>
                <span className="text-emerald-400 font-bold">{threat.confidence}%</span>
              </div>
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Severity Rating</span>
                <div className="mt-0.5">
                  <SeverityBadge severity={threat.severity} size="xs" />
                </div>
              </div>
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Associated IOC Count</span>
                <span className="text-slate-200 font-bold">{threat.iocCount || 1} indicators</span>
              </div>
            </div>

            {/* Tags */}
            {threat.tags && threat.tags.length > 0 && (
              <div className="border-t border-[#182235] pt-2 space-y-1">
                <span className="text-slate-500 text-[10px] uppercase block">Security Tags</span>
                <div className="flex flex-wrap gap-1">
                  {threat.tags.map((t) => (
                    <span key={t} className="px-1.5 py-0.2 bg-[#080d17] border border-[#182235] rounded text-[10px] text-slate-300">
                      #{t}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Quick Defensive Containment Trigger */}
          <div className="bg-[#0e1526] border border-amber-900/40 rounded-lg p-4 space-y-3">
            <div className="flex items-center gap-2 text-amber-400">
              <Zap className="w-4 h-4" />
              <h3 className="text-xs font-semibold uppercase tracking-wider">
                Defensive Containment
              </h3>
            </div>
            <p className="text-[11px] text-slate-300 font-sans">
              Inject dynamic firewall perimeter drop rule or isolate affected endpoints communicating with {threat.value}.
            </p>
            <Link
              to="/ai-soar"
              className="w-full py-2 bg-[#16223b] hover:bg-amber-600 hover:text-white border border-[#23334d] hover:border-amber-500 rounded text-center block transition-colors text-slate-200 font-bold"
            >
              Open SOAR Response Gate →
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};
