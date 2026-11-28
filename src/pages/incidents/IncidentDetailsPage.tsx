import React, { useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { incidentsApi } from '../../services/api/incidents';
import { assetsApi } from '../../services/api/assets';
import { evidenceApi } from '../../services/api/evidence';
import { useSoarStore } from '../../store/soarStore';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { MITREBadge } from '../../components/security/MITREBadge';
import { Tabs } from '../../components/ui/Tabs';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, ErrorState } from '../../components/ui/LoadingStates';
import { formatTimestamp, formatTimeOnly } from '../../utils/formatters';
import {
  Flame,
  ArrowLeft,
  Clock,
  ScrollText,
  Server,
  Bug,
  Globe2,
  Crosshair,
  FileCheck2,
  Sparkles,
  Zap,
  ShieldAlert,
  ArrowRight,
  Radio,
  CheckCircle2,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const IncidentDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState<string>('timeline');
  const { openApprovalModal, actions } = useSoarStore();

  const {
    data: incident,
    isLoading,
    refetch,
  } = useQuery({
    queryKey: ['incident-detail', id],
    queryFn: () => incidentsApi.getIncidentById(id || 'INC-00124'),
  });

  const { data: allAssets } = useQuery({
    queryKey: ['assets-list'],
    queryFn: assetsApi.getAssets,
  });

  const { data: allEvidence } = useQuery({
    queryKey: ['evidence-list'],
    queryFn: evidenceApi.getEvidenceList,
  });

  if (isLoading) {
    return <LoadingSpinner size="lg" text={`Loading investigation workspace for ${id}...`} />;
  }

  if (!incident) {
    return (
      <ErrorState
        title="Incident Record Not Found"
        message={`No incident matching ID ${id} was found in the security data store.`}
        onRetry={() => navigate('/incidents')}
      />
    );
  }

  const linkedAction = actions.find((a) => a.incidentId === incident.id);

  const tabsConfig = [
    { id: 'overview', label: 'Overview', icon: <Flame className="w-3 h-3" /> },
    { id: 'timeline', label: 'Attack Timeline', icon: <Clock className="w-3 h-3" />, count: incident.timeline?.length || 5 },
    { id: 'logs', label: 'Correlated Logs', icon: <ScrollText className="w-3 h-3" /> },
    { id: 'assets', label: 'Target Assets', icon: <Server className="w-3 h-3" />, count: incident.affectedAssetNames.length },
    { id: 'threat-intel', label: 'Threat Intel', icon: <Globe2 className="w-3 h-3" /> },
    { id: 'mitre', label: 'MITRE ATT&CK', icon: <Crosshair className="w-3 h-3" />, count: incident.mitreTechniques.length },
    { id: 'evidence', label: 'Evidence Ledger', icon: <FileCheck2 className="w-3 h-3" />, count: incident.evidenceIds.length },
    { id: 'ai-analysis', label: 'AI Investigation', icon: <Sparkles className="w-3 h-3" /> },
    { id: 'soar', label: 'SOAR Containment', icon: <Zap className="w-3 h-3" /> },
  ];

  return (
    <div className="space-y-4">
      {/* Back button & Incident Headline Workspace Header */}
      <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg space-y-3">
        <div className="flex items-center justify-between">
          <Link
            to="/incidents"
            className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:text-cyan-300"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to All Incidents</span>
          </Link>

          <div className="flex items-center gap-2">
            {linkedAction && (
              <Button
                variant="primary"
                size="xs"
                onClick={() => openApprovalModal(linkedAction)}
                leftIcon={<Zap className="w-3 h-3" />}
              >
                Review SOAR Action ({linkedAction.approvalStatus})
              </Button>
            )}
          </div>
        </div>

        {/* Case Header Details */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#182235] pt-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-bold font-mono text-cyan-400 bg-cyan-950/80 border border-cyan-800/80 px-2.5 py-0.5 rounded">
                {incident.id}
              </span>
              <SeverityBadge severity={incident.severity} size="sm" />
              <StatusBadge status={incident.status} size="sm" />
              <span className="text-xs font-mono text-slate-300 bg-[#121b2f] border border-[#1f2d47] px-2 py-0.5 rounded">
                AI Confidence: <strong className="text-cyan-400">{incident.confidence}%</strong>
              </span>
              <span className="text-xs font-mono text-slate-400 bg-[#121b2f] border border-[#1f2d47] px-2 py-0.5 rounded">
                Affected Assets: <strong className="text-slate-200">{incident.affectedAssetNames.length}</strong>
              </span>
            </div>

            <h1 className="text-base font-bold text-slate-100 mt-1">{incident.title}</h1>
          </div>

          <div className="text-right font-mono text-xs text-slate-400 space-y-0.5">
            <div>
              Assigned: <strong className="text-slate-200">{incident.assignedAnalyst}</strong>
            </div>
            <div>Detected: {formatTimestamp(incident.createdAt)}</div>
          </div>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-hidden">
        <Tabs tabs={tabsConfig} activeTab={activeTab} onChange={setActiveTab} />
      </div>

      {/* Main Workspace Body */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Main 2-Column Content */}
        <div className="lg:col-span-2 space-y-4">
          {/* TAB 1: OVERVIEW */}
          {activeTab === 'overview' && (
            <div className="space-y-4">
              <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
                <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                  Executive Incident Summary
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed bg-[#080d17] border border-[#182235] rounded p-3">
                  {incident.summary}
                </p>

                <div className="grid grid-cols-2 gap-3 pt-2 font-mono text-xs">
                  <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                    <span className="text-slate-500 block text-[10px] uppercase">Containment Status</span>
                    <span className="text-amber-400 font-bold mt-0.5 block">{incident.containmentStatus}</span>
                  </div>
                  <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                    <span className="text-slate-500 block text-[10px] uppercase">Attacker Origin IPs</span>
                    <span className="text-red-400 font-bold mt-0.5 block">{incident.attackerIps.join(', ') || 'N/A'}</span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: ATTACK TIMELINE (Visual Stage Sequence) */}
          {activeTab === 'timeline' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-5 space-y-5">
              <div className="border-b border-[#182235] pb-3">
                <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                  ATTACK SEQUENCE & FORENSIC TIMELINE
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Reconstructed sequence of adversary events correlated across multiple telemetry sources.
                </p>
              </div>

              {/* Visual Multi-Stage Timeline */}
              <div className="relative pl-6 space-y-6">
                {/* Vertical timeline spine */}
                <div className="absolute left-2.5 top-2 bottom-2 w-0.5 bg-gradient-to-b from-red-500 via-orange-500 to-cyan-500" />

                {(incident.timeline || []).map((tl, idx) => (
                  <div key={tl.id} className="relative flex items-start gap-4">
                    {/* Node Dot */}
                    <div className="absolute -left-6 top-1 w-5 h-5 rounded-full bg-[#0c121e] border-2 border-red-500 flex items-center justify-center text-[9px] font-mono font-bold text-red-400">
                      {idx + 1}
                    </div>

                    {/* Timeline Event Card */}
                    <div className="flex-1 bg-[#0a0f1d] border border-[#1f2d47] rounded-lg p-3.5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="text-[10px] font-mono px-2 py-0.5 bg-indigo-950/60 border border-indigo-800/80 text-indigo-300 rounded font-semibold uppercase">
                            {tl.stage}
                          </span>
                          <SeverityBadge severity={tl.severity} size="xs" />
                        </div>
                        <span className="text-[11px] font-mono text-slate-400">
                          {formatTimeOnly(tl.timestamp)} UTC
                        </span>
                      </div>

                      <h4 className="text-xs font-bold text-slate-100">{tl.title}</h4>
                      <p className="text-xs text-slate-300 font-sans leading-relaxed">{tl.description}</p>

                      <div className="flex flex-wrap items-center justify-between border-t border-[#182235] pt-2 text-[11px] font-mono text-slate-400">
                        <span>Source: <strong className="text-slate-300">{tl.source}</strong></span>
                        {tl.evidenceId && <AICitationBadge evidenceId={tl.evidenceId} />}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 3: CORRELATED LOGS */}
          {activeTab === 'logs' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                Telemetry Associated with this Incident
              </h3>
              <div className="space-y-2 font-mono text-xs">
                <div className="p-2.5 bg-[#080d17] border border-[#182235] rounded text-[11px] space-y-1">
                  <div className="flex justify-between text-slate-400">
                    <span>EVT-90002 • 10:20:18 UTC</span>
                    <SeverityBadge severity="critical" size="xs" />
                  </div>
                  <div className="text-cyan-300">
                    csagent: proc=powershell.exe ppid=3120 connect=198.51.100.24:443
                  </div>
                </div>
                <div className="p-2.5 bg-[#080d17] border border-[#182235] rounded text-[11px] space-y-1">
                  <div className="flex justify-between text-slate-400">
                    <span>EVT-90003 • 10:20:17 UTC</span>
                    <SeverityBadge severity="medium" size="xs" />
                  </div>
                  <div className="text-slate-300">
                    Security 4769: TargetUserName=krbtgt ClientAddress=10.10.4.112
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* TAB 4: TARGET ASSETS */}
          {activeTab === 'assets' && (
            <div className="space-y-3">
              {incident.affectedAssetNames.map((assetName) => {
                const assetData = allAssets?.find((a) => a.hostname === assetName);
                return (
                  <div
                    key={assetName}
                    className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col md:flex-row items-start md:items-center justify-between gap-3"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-bold font-mono text-cyan-400">{assetName}</span>
                        {assetData && (
                          <span className="text-[10px] font-mono px-1.5 py-0.2 bg-[#121b2f] text-slate-300 rounded">
                            {assetData.ip} • {assetData.location}
                          </span>
                        )}
                      </div>
                      <p className="text-xs text-slate-400 mt-1">{assetData?.os || 'Enterprise Node'}</p>
                    </div>

                    <Link
                      to={`/assets/${assetData?.id || assetName}`}
                      className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono transition-all text-slate-200"
                    >
                      Inspect Host Profile →
                    </Link>
                  </div>
                );
              })}
            </div>
          )}

          {/* TAB 5: THREAT INTEL */}
          {activeTab === 'threat-intel' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                Attributed Threat Actor & IOCs
              </h3>
              <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-red-400 font-mono">APEX-SHARK (APT-38 Sub-cluster)</span>
                  <span className="text-[10px] font-mono text-slate-400">Confidence: 94%</span>
                </div>
                <p className="text-xs text-slate-300">
                  State-sponsored adversary leveraging living-off-the-land PowerShell scripts and CobaltStrike / Sliver beacons.
                </p>
                <div className="border-t border-[#182235] pt-2 text-xs font-mono text-slate-400">
                  Known IOCs: <strong className="text-cyan-300">198.51.100.24, sync-update-telemetry.org</strong>
                </div>
              </div>
            </div>
          )}

          {/* TAB 6: MITRE ATT&CK */}
          {activeTab === 'mitre' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                Correlated ATT&CK Techniques
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {incident.mitreTechniques.map((tech) => (
                  <div key={tech} className="bg-[#080d17] border border-[#182235] rounded p-2.5 flex items-center justify-between">
                    <MITREBadge techniqueId={tech} />
                    <span className="text-[10px] font-mono text-emerald-400">CORRELATED</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 7: EVIDENCE LEDGER */}
          {activeTab === 'evidence' && (
            <div className="space-y-3">
              {incident.evidenceIds.map((evId) => {
                const evData = allEvidence?.find((e) => e.id === evId);
                return (
                  <div
                    key={evId}
                    className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col md:flex-row items-start md:items-center justify-between gap-3"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-bold font-mono text-cyan-400">{evId}</span>
                        {evData && (
                          <span className="text-[10px] font-mono px-2 py-0.5 bg-emerald-950/60 border border-emerald-800/80 text-emerald-300 rounded">
                            Trust: {evData.trustScore}/100 • Verified
                          </span>
                        )}
                      </div>
                      <p className="text-xs text-slate-300 mt-1">{evData?.summary || 'Cryptographically sealed evidentiary record.'}</p>
                    </div>

                    <Link
                      to={`/evidence/${evId}`}
                      className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono transition-all text-slate-200 whitespace-nowrap"
                    >
                      Inspect Trust Score →
                    </Link>
                  </div>
                );
              })}
            </div>
          )}

          {/* TAB 8: AI ANALYSIS */}
          {activeTab === 'ai-analysis' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between border-b border-[#182235] pb-3">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-cyan-400" />
                  <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                    CYBERSHARK AI INVESTIGATION ENGINE
                  </h3>
                </div>
                <span className="text-xs font-mono text-cyan-400 font-bold">Confidence: 94%</span>
              </div>

              <div className="space-y-3 text-xs">
                <div className="bg-[#080d17] border border-[#182235] rounded p-3 text-slate-300">
                  <h4 className="font-bold text-slate-100 mb-1">Key AI Triage Finding</h4>
                  <p>
                    Correlated multi-stage attack starting with external brute-force from 198.51.100.24, pivoting to internal workstation DESKTOP-001, executing obfuscated memory-resident PowerShell stager, and establishing regular beaconing to sync-update-telemetry.org.
                  </p>
                </div>
                <div className="bg-[#080d17] border border-[#182235] rounded p-3 text-slate-300">
                  <h4 className="font-bold text-slate-100 mb-1">Recommended Response Strategy</h4>
                  <p>
                    Execute kernel network isolation on host DESKTOP-001 under Policy IR-004 to block active C2 channel while preserving forensic memory. Invalidate domain administrator Kerberos session.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* TAB 9: SOAR CONTAINMENT */}
          {activeTab === 'soar' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-5 space-y-4">
              <div className="border-b border-[#182235] pb-3">
                <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                  SOAR RESPONSE ACTIONS & CONTAINMENT GATES
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Automated and human-gated response actions staged for this incident.
                </p>
              </div>

              {linkedAction ? (
                <div className="bg-[#0a0f1d] border border-[#1f2d47] rounded-lg p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold font-mono text-cyan-400">{linkedAction.actionType}</span>
                    <StatusBadge status={linkedAction.approvalStatus} size="xs" />
                  </div>
                  <p className="text-xs text-slate-300">{linkedAction.title}</p>
                  <div className="text-[11px] font-mono text-slate-400">
                    Target: <strong className="text-cyan-300">{linkedAction.targetEntity}</strong> • Policy: <strong className="text-slate-300">{linkedAction.policyRule}</strong>
                  </div>
                  <Button
                    variant="primary"
                    size="xs"
                    onClick={() => openApprovalModal(linkedAction)}
                    leftIcon={<ShieldAlert className="w-3.5 h-3.5" />}
                  >
                    Open Action Approval Dialog
                  </Button>
                </div>
              ) : (
                <div className="text-xs text-slate-400 font-mono">
                  No automated containment actions pending for this incident.
                </div>
              )}
            </div>
          )}
        </div>

        {/* Right-Side Investigation Summary Card */}
        <div className="space-y-4">
          <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-4">
            <div className="border-b border-[#182235] pb-3">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                INVESTIGATION SUMMARY
              </h3>
            </div>

            <div className="space-y-3 font-mono text-xs">
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Incident ID</span>
                <span className="text-cyan-300 font-bold">{incident.id}</span>
              </div>
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Assigned Analyst</span>
                <span className="text-slate-200 font-semibold">{incident.assignedAnalyst}</span>
              </div>
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Attack Confidence</span>
                <span className="text-emerald-400 font-bold">{incident.confidence}%</span>
              </div>
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Evidence Artifacts</span>
                <div className="flex flex-wrap gap-1.5 mt-1">
                  {incident.evidenceIds.map((ev) => (
                    <AICitationBadge key={ev} evidenceId={ev} />
                  ))}
                </div>
              </div>
              <div>
                <span className="text-slate-500 text-[10px] uppercase block">Threat Attribution</span>
                <span className="text-red-400 font-bold block mt-0.5">APEX-SHARK</span>
              </div>
            </div>

            <div className="border-t border-[#182235] pt-3">
              <Link
                to="/evidence-graph"
                className="w-full py-2 bg-[#121b2f] hover:bg-cyan-600 hover:text-white border border-[#1e2d47] hover:border-cyan-500 rounded text-xs font-mono font-semibold transition-all inline-flex items-center justify-center gap-1.5 text-slate-200"
              >
                <span>View Evidence Graph</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
