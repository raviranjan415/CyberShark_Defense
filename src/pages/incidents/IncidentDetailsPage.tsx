import React, { useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { incidentsApi } from '../../services/api/incidents';
import { collaborationApi } from '../../services/api/collaboration';
import { ShareArtifactModal } from '../../components/collaboration/ShareArtifactModal';
import { assetsApi } from '../../services/api/assets';
import { evidenceApi } from '../../services/api/evidence';
import { useSoarStore } from '../../store/soarStore';
import { useAuthStore } from '../../store/authStore';
import { IncidentStatus } from '../../types';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { RiskScoreBadge } from '../../components/security/RiskScoreBadge';
import { IncidentLifecyclePanel } from '../../components/phase2/IncidentLifecyclePanel';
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
  Share2,
  Terminal,
  Camera,
  HardDrive,
  WifiOff,
  MessageSquare,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const IncidentDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { hasPermission } = useAuthStore();
  const canInvestigate = hasPermission('INVESTIGATE_INCIDENTS');
  const [activeTab, setActiveTab] = useState<string>('timeline');
  const [closureClass, setClosureClass] = useState<'True Positive' | 'Benign Positive' | 'False Positive' | ''>('True Positive');
  const [worknoteInput, setWorknoteInput] = useState('');
  const [assigneeInput, setAssigneeInput] = useState('');
  const [workflowError, setWorkflowError] = useState<string | null>(null);
  const [captureFeedback, setCaptureFeedback] = useState<{
    ok: boolean;
    engineOffline?: boolean;
    message: string;
    evidenceId?: string;
  } | null>(null);
  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [warRoomBusy, setWarRoomBusy] = useState(false);
  const { openApprovalModal, actions } = useSoarStore();

  const {
    data: incident,
    isLoading,
    refetch,
  } = useQuery({
    queryKey: ['incident-detail', id],
    queryFn: () => incidentsApi.getIncidentById(id || 'INC-00124'),
  });

  const { data: incidentEventsData } = useQuery({
    queryKey: ['incident-events', id],
    queryFn: () => incidentsApi.getIncidentEvents(id || ''),
    enabled: !!id,
  });

  const { data: allAssets } = useQuery({
    queryKey: ['assets-list'],
    queryFn: assetsApi.getAssets,
  });

  const { data: allEvidence } = useQuery({
    queryKey: ['evidence-list'],
    queryFn: evidenceApi.getEvidenceList,
  });

  const statusMutation = useMutation({
    mutationFn: (payload: { status: IncidentStatus; closureClassification?: string; notes?: string }) =>
      incidentsApi.updateIncidentStatus(incident!.id, payload.status, payload.closureClassification, payload.notes),
    onSuccess: () => {
      setWorkflowError(null);
      queryClient.invalidateQueries({ queryKey: ['incident-detail', id] });
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
    },
    onError: (err: any) => {
      setWorkflowError(String(err?.response?.data?.detail || err?.message || 'Status transition failed'));
    },
  });

  const assignMutation = useMutation({
    mutationFn: (analyst: string) => incidentsApi.assignIncident(incident!.id, analyst),
    onSuccess: () => {
      setAssigneeInput('');
      setWorkflowError(null);
      queryClient.invalidateQueries({ queryKey: ['incident-detail', id] });
    },
    onError: (err: any) => {
      setWorkflowError(String(err?.response?.data?.detail || err?.message || 'Assignee update failed'));
    },
  });

  const worknoteMutation = useMutation({
    mutationFn: (note: string) => incidentsApi.addWorknote(incident!.id, note),
    onSuccess: () => {
      setWorknoteInput('');
      setWorkflowError(null);
      queryClient.invalidateQueries({ queryKey: ['incident-detail', id] });
    },
    onError: (err: any) => {
      setWorkflowError(String(err?.response?.data?.detail || err?.message || 'Failed to add worknote'));
    },
  });

  const fimCaptureMutation = useMutation({
    mutationFn: (assetId: string) =>
      evidenceApi.captureFimSnapshot({
        assetId,
        incidentId: incident?.id,
        limit: 50,
      }),
    onSuccess: (res) => {
      if (!res.engine_connected || !res.captured) {
        setCaptureFeedback({
          ok: false,
          engineOffline: !res.engine_connected,
          message:
            res.engine_error ||
            'CyberShark Engine (:55000) is offline — live FIM snapshot could not be acquired.',
        });
        return;
      }
      setCaptureFeedback({
        ok: true,
        evidenceId: res.evidence?.id,
        message: `Captured live FIM snapshot (${res.fileCount ?? 0} entries) as ${res.evidence?.id || 'evidence'}.`,
      });
      queryClient.invalidateQueries({ queryKey: ['incident-detail', id] });
      queryClient.invalidateQueries({ queryKey: ['evidence-list'] });
    },
    onError: (err: any) => {
      setCaptureFeedback({
        ok: false,
        message: String(err?.response?.data?.detail || err?.message || 'Live FIM capture request failed'),
      });
    },
  });

  const inventoryCaptureMutation = useMutation({
    mutationFn: (assetId: string) =>
      evidenceApi.captureInventorySnapshot({
        assetId,
        incidentId: incident?.id,
      }),
    onSuccess: (res) => {
      if (!res.engine_connected || !res.captured) {
        setCaptureFeedback({
          ok: false,
          engineOffline: !res.engine_connected,
          message:
            res.engine_error ||
            'CyberShark Engine (:55000) is offline — live inventory snapshot could not be acquired.',
        });
        return;
      }
      setCaptureFeedback({
        ok: true,
        evidenceId: res.evidence?.id,
        message: `Captured live endpoint inventory snapshot as ${res.evidence?.id || 'evidence'}.`,
      });
      queryClient.invalidateQueries({ queryKey: ['incident-detail', id] });
      queryClient.invalidateQueries({ queryKey: ['evidence-list'] });
    },
    onError: (err: any) => {
      setCaptureFeedback({
        ok: false,
        message: String(err?.response?.data?.detail || err?.message || 'Live inventory capture request failed'),
      });
    },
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

  const linkedEvents = incidentEventsData?.events || [];
  const linkedAction = actions.find((a) => a.incidentId === incident.id);

  const WORKFLOW_STAGES: Array<'NEW' | 'TRIAGING' | 'IN_PROGRESS' | 'CONTAINED' | 'RESOLVED' | 'CLOSED'> = [
    'NEW',
    'TRIAGING',
    'IN_PROGRESS',
    'CONTAINED',
    'RESOLVED',
    'CLOSED',
  ];

  const formatSlaCountdown = (sec?: number | null, breached?: boolean) => {
    if (breached) return 'SLA BREACHED';
    if (sec == null) return 'No SLA';
    const mins = Math.max(0, Math.floor(sec / 60));
    const hrs = Math.floor(mins / 60);
    const remM = mins % 60;
    return hrs > 0 ? `${hrs}h ${remM}m left` : `${remM}m left`;
  };

  const tabsConfig = [
    { id: 'overview', label: 'Overview', icon: <Flame className="w-3 h-3" /> },
    { id: 'timeline', label: 'Attack Timeline', icon: <Clock className="w-3 h-3" />, count: incident.timeline?.length || 0 },
    { id: 'logs', label: 'Correlated Logs', icon: <ScrollText className="w-3 h-3" />, count: linkedEvents.length },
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

          <div className="flex flex-wrap items-center gap-2">
            <Link
              to={`/evidence-graph?incidentId=${encodeURIComponent(incident.id)}`}
              className="px-2.5 py-1 bg-[#16223b] hover:bg-indigo-600 hover:text-white border border-[#23334d] rounded text-xs font-mono font-semibold text-indigo-300 inline-flex items-center gap-1.5 transition-colors"
            >
              <Share2 className="w-3.5 h-3.5" />
              <span>Open Attack Graph</span>
            </Link>
            <Button
              variant="secondary"
              size="xs"
              onClick={() => setShareModalOpen(true)}
              leftIcon={<Share2 className="w-3 h-3" />}
            >
              Share Internally
            </Button>
            <Button
              variant="secondary"
              size="xs"
              isLoading={warRoomBusy}
              onClick={async () => {
                setWarRoomBusy(true);
                try {
                  const ch = await collaborationApi.createOrOpenChannel({
                    channel_type: 'INVESTIGATION',
                    incident_id: incident.id,
                    name: `${incident.id} — ${(incident.title || 'Incident War Room').slice(0, 38)}`,
                  });
                  navigate(`/soc-chat?channel=${encodeURIComponent(ch.id)}`);
                } catch (e: any) {
                  setWorkflowError(String(e?.response?.data?.detail || e?.message || 'Failed to open War Room'));
                } finally {
                  setWarRoomBusy(false);
                }
              }}
              leftIcon={<MessageSquare className="w-3 h-3" />}
            >
              Open War Room
            </Button>
            {(incident.affectedAssetIds?.[0] || incident.affectedAssetNames?.[0]) && (
              <>
                <Button
                  variant="secondary"
                  size="xs"
                  isLoading={fimCaptureMutation.isPending}
                  onClick={() =>
                    fimCaptureMutation.mutate(
                      incident.affectedAssetIds?.[0] || incident.affectedAssetNames?.[0] || ''
                    )
                  }
                  leftIcon={<Camera className="w-3 h-3" />}
                >
                  Capture FIM Snapshot
                </Button>
                <Button
                  variant="secondary"
                  size="xs"
                  isLoading={inventoryCaptureMutation.isPending}
                  onClick={() =>
                    inventoryCaptureMutation.mutate(
                      incident.affectedAssetIds?.[0] || incident.affectedAssetNames?.[0] || ''
                    )
                  }
                  leftIcon={<HardDrive className="w-3 h-3" />}
                >
                  Capture Inventory Snapshot
                </Button>
              </>
            )}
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

        {captureFeedback && (
          <div
            className={cn(
              'p-2.5 rounded border font-mono text-xs flex flex-wrap items-center justify-between gap-2',
              captureFeedback.ok
                ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-200'
                : captureFeedback.engineOffline
                ? 'bg-amber-950/50 border-amber-800/80 text-amber-200'
                : 'bg-red-950/50 border-red-800/80 text-red-200'
            )}
          >
            <div className="flex items-center gap-2">
              {captureFeedback.engineOffline ? (
                <WifiOff className="w-4 h-4 text-amber-400" />
              ) : (
                <CheckCircle2 className="w-4 h-4" />
              )}
              <span>{captureFeedback.message}</span>
            </div>
            {captureFeedback.evidenceId && (
              <Link
                to={`/evidence/${captureFeedback.evidenceId}`}
                className="text-cyan-300 hover:underline font-semibold"
              >
                Inspect Custody →
              </Link>
            )}
          </div>
        )}

        {/* Case Header Details */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#182235] pt-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-bold font-mono text-cyan-400 bg-cyan-950/80 border border-cyan-800/80 px-2.5 py-0.5 rounded">
                {incident.id}
              </span>
              <SeverityBadge severity={incident.severity} size="sm" />
              <StatusBadge status={incident.status} size="sm" />
              <RiskScoreBadge score={incident.riskScore ?? incident.confidence ?? 0} size="sm" />
              <span className="text-xs font-mono text-slate-300 bg-[#121b2f] border border-[#1f2d47] px-2 py-0.5 rounded">
                AI Confidence: <strong className="text-cyan-400">{incident.confidence}%</strong>
              </span>
              <span className="text-xs font-mono text-slate-400 bg-[#121b2f] border border-[#1f2d47] px-2 py-0.5 rounded">
                Affected Assets: <strong className="text-slate-200">{incident.affectedAssetNames.length}</strong>
              </span>
              <span
                className={cn(
                  'text-xs font-mono px-2 py-0.5 rounded border',
                  incident.slaBreached
                    ? 'bg-red-950/70 border-red-800 text-red-300'
                    : 'bg-[#121b2f] border-[#1f2d47] text-emerald-300',
                )}
              >
                SLA: <strong>{formatSlaCountdown(incident.slaRemainingSeconds, incident.slaBreached)}</strong>
              </span>
              {incident.closureClassification && (
                <span className="text-xs font-mono text-amber-300 bg-amber-950/40 border border-amber-800/60 px-2 py-0.5 rounded">
                  Classification: <strong>{incident.closureClassification}</strong>
                </span>
              )}
            </div>

            <h1 className="text-base font-bold text-slate-100 mt-1">{incident.title}</h1>
          </div>

          <div className="text-right font-mono text-xs text-slate-400 space-y-1">
            <div>
              Assigned: <strong className="text-slate-200">{incident.assignedAnalyst}</strong>
            </div>
            <div>Detected: {formatTimestamp(incident.createdAt)}</div>
            {canInvestigate && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (assigneeInput.trim()) assignMutation.mutate(assigneeInput.trim());
                }}
                className="flex items-center justify-end gap-1 pt-1"
              >
                <input
                  value={assigneeInput}
                  onChange={(e) => setAssigneeInput(e.target.value)}
                  placeholder="Reassign analyst..."
                  className="bg-[#080d17] border border-[#1f2d47] rounded px-2 py-0.5 text-[11px] text-slate-200 w-36 focus:outline-none focus:border-cyan-500"
                />
                <Button type="submit" size="xs" variant="secondary" isLoading={assignMutation.isPending}>
                  Assign
                </Button>
              </form>
            )}
          </div>
        </div>

        {/* Incident Lifecycle Workflow Controls */}
        {canInvestigate && (
          <div className="border-t border-[#182235] pt-3 flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[10px] uppercase text-slate-400 mr-1">Workflow Stage:</span>
              {WORKFLOW_STAGES.map((stage) => {
                const isCurrent = incident.status === stage;
                const isClose = stage === 'CLOSED';
                return (
                  <button
                    key={stage}
                    type="button"
                    disabled={isCurrent || statusMutation.isPending}
                    onClick={() => {
                      if (isClose && !closureClass) {
                        setWorkflowError('Closure classification is required before marking an incident CLOSED.');
                        return;
                      }
                      statusMutation.mutate({
                        status: stage,
                        closureClassification: isClose ? closureClass : undefined,
                      });
                    }}
                    className={cn(
                      'px-2 py-1 rounded border text-[11px] transition-colors',
                      isCurrent
                        ? 'bg-cyan-500/20 border-cyan-500 text-cyan-300 font-bold cursor-default'
                        : 'bg-[#080d17] border-[#1f2d47] text-slate-300 hover:border-cyan-500 hover:text-cyan-200',
                    )}
                  >
                    {stage}
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-2">
              <span className="text-[10px] uppercase text-slate-400">Closure Classification *:</span>
              <select
                value={closureClass}
                onChange={(e) => setClosureClass(e.target.value as any)}
                className="bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1 text-[11px] text-slate-200"
              >
                <option value="">Select classification...</option>
                <option value="True Positive">True Positive</option>
                <option value="Benign Positive">Benign Positive</option>
                <option value="False Positive">False Positive</option>
              </select>
            </div>

            {workflowError && (
              <div className="w-full p-2 bg-red-950/60 border border-red-800 rounded text-red-300 text-[11px]">
                {workflowError}
              </div>
            )}
          </div>
        )}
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
                  <div key={tl.id || `tl-${idx}`} className="relative flex items-start gap-4">
                    {/* Node Dot */}
                    <div className="absolute -left-6 top-1 w-5 h-5 rounded-full bg-[#0c121e] border-2 border-red-500 flex items-center justify-center text-[9px] font-mono font-bold text-red-400">
                      {idx + 1}
                    </div>

                    {/* Timeline Event Card */}
                    <div className="flex-1 bg-[#0a0f1d] border border-[#1f2d47] rounded-lg p-3.5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="text-[10px] font-mono px-2 py-0.5 bg-indigo-950/60 border border-indigo-800/80 text-indigo-300 rounded font-semibold uppercase">
                            {tl.stage || 'SEQUENCE'}
                          </span>
                          <SeverityBadge severity={tl.severity || incident.severity} size="xs" />
                        </div>
                        <span className="text-[11px] font-mono text-slate-400">
                          {formatTimeOnly(tl.timestamp)} UTC
                        </span>
                      </div>

                      <h4 className="text-xs font-bold text-slate-100">{tl.title || tl.event}</h4>
                      {(tl.description || tl.notes) && (
                        <p className="text-xs text-slate-300 font-sans leading-relaxed">{tl.description || tl.notes}</p>
                      )}

                      <div className="flex flex-wrap items-center justify-between border-t border-[#182235] pt-2 text-[11px] font-mono text-slate-400">
                        <span>Actor/Source: <strong className="text-slate-300">{tl.source || tl.actor || 'Detection Engine'}</strong></span>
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
                Telemetry Associated with this Incident ({linkedEvents.length})
              </h3>
              {linkedEvents.length === 0 ? (
                <div className="p-4 bg-[#080d17] border border-[#182235] rounded text-xs font-mono text-slate-400">
                  No raw events linked to this incident in the current event store.
                </div>
              ) : (
                <div className="space-y-2 font-mono text-xs max-h-[420px] overflow-y-auto">
                  {linkedEvents.map((ev) => {
                    const csqlPivot = ev.host
                      ? `host = "${ev.host}"${ev.sourceIp ? ` AND src_ip = "${ev.sourceIp}"` : ''}`
                      : ev.sourceIp
                      ? `src_ip = "${ev.sourceIp}"`
                      : `event_type = "${ev.eventType}"`;
                    return (
                      <div key={ev.id} className="p-2.5 bg-[#080d17] border border-[#182235] rounded text-[11px] space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-slate-400">
                          <span>
                            {ev.id} • {formatTimestamp(ev.timestamp)} • {ev.source} ({ev.host})
                          </span>
                          <div className="flex items-center gap-2">
                            <SeverityBadge severity={ev.severity} size="xs" />
                            <Link
                              to={`/search?q=${encodeURIComponent(csqlPivot)}`}
                              className="inline-flex items-center gap-1 px-2 py-0.5 bg-cyan-950/60 hover:bg-cyan-600 text-cyan-300 hover:text-white border border-cyan-800/80 rounded text-[10px] transition-colors"
                            >
                              <Terminal className="w-3 h-3" />
                              <span>Pivot to CSQL</span>
                            </Link>
                          </div>
                        </div>
                        <div className="text-cyan-300 break-all">
                          {ev.rawLog || `${ev.eventType} | user=${ev.user} src=${ev.sourceIp} dst=${ev.destinationIp}`}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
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

                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        variant="secondary"
                        size="xs"
                        isLoading={fimCaptureMutation.isPending}
                        onClick={() => fimCaptureMutation.mutate(assetData?.id || assetName)}
                        leftIcon={<Camera className="w-3 h-3" />}
                      >
                        FIM Snapshot
                      </Button>
                      <Button
                        variant="secondary"
                        size="xs"
                        isLoading={inventoryCaptureMutation.isPending}
                        onClick={() => inventoryCaptureMutation.mutate(assetData?.id || assetName)}
                        leftIcon={<HardDrive className="w-3 h-3" />}
                      >
                        Inventory Snapshot
                      </Button>
                      <Link
                        to={`/assets/${assetData?.id || assetName}`}
                        className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono transition-all text-slate-200"
                      >
                        Inspect Host Profile →
                      </Link>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* TAB 5: THREAT INTEL */}
          {activeTab === 'threat-intel' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                Observed Indicators & Techniques
              </h3>
              <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2 font-mono text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-red-400">
                    MITRE ATT&CK: {incident.mitreTechniques.join(', ') || 'None mapped'}
                  </span>
                  <span className="text-[10px] text-slate-400">Confidence: {incident.confidence}%</span>
                </div>
                <p className="text-xs text-slate-300 font-sans">
                  {incident.summary || 'Correlated telemetry indicators derived directly from incident alerts and watchlists.'}
                </p>
                <div className="border-t border-[#182235] pt-2 text-xs text-slate-400">
                  Observed Source / Attacker IPs:{' '}
                  <strong className="text-cyan-300">{incident.attackerIps.join(', ') || 'None recorded'}</strong>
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

          {/* TAB 8: ANALYST NOTES & TRIAGE */}
          {activeTab === 'ai-analysis' && (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-4">
              <div className="flex items-center justify-between border-b border-[#182235] pb-3">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-cyan-400" />
                  <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider font-mono">
                    INVESTIGATION SUMMARY & ANALYST WORKNOTES
                  </h3>
                </div>
                <span className="text-xs font-mono text-cyan-400 font-bold">
                  Confidence: {incident.confidence}%
                </span>
              </div>

              <div className="bg-[#080d17] border border-[#182235] rounded p-3 text-xs text-slate-300 space-y-1">
                <h4 className="font-bold text-slate-100">Correlated Incident Finding</h4>
                <p>{incident.summary}</p>
              </div>

              {canInvestigate && (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (worknoteInput.trim()) worknoteMutation.mutate(worknoteInput.trim());
                  }}
                  className="flex gap-2"
                >
                  <input
                    value={worknoteInput}
                    onChange={(e) => setWorknoteInput(e.target.value)}
                    placeholder="Add verified analyst investigation worknote..."
                    className="flex-1 bg-[#080d17] border border-[#1f2d47] rounded px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                  />
                  <Button type="submit" size="xs" variant="primary" isLoading={worknoteMutation.isPending}>
                    Add Worknote
                  </Button>
                </form>
              )}

              <div className="space-y-2">
                {(incident.worknotes || []).length === 0 ? (
                  <div className="text-xs font-mono text-slate-500 p-3 bg-[#080d17] border border-[#182235] rounded">
                    No analyst worknotes recorded yet.
                  </div>
                ) : (
                  (incident.worknotes || []).map((wn) => (
                    <div key={wn.id} className="bg-[#080d17] border border-[#182235] rounded p-3 text-xs space-y-1">
                      <div className="flex justify-between font-mono text-[10px] text-slate-400">
                        <span className="text-cyan-300 font-semibold">
                          {wn.author} ({wn.authorRole})
                        </span>
                        <span>{formatTimestamp(wn.createdAt)}</span>
                      </div>
                      <p className="text-slate-200">{wn.note}</p>
                    </div>
                  ))
                )}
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
                <span className="text-slate-500 text-[10px] uppercase block">Composite Risk Score</span>
                <div className="mt-1">
                  <RiskScoreBadge score={incident.riskScore ?? incident.confidence ?? 0} size="md" />
                </div>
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
                <span className="text-slate-500 text-[10px] uppercase block">Closure / Lifecycle</span>
                <span className="text-cyan-300 font-bold block mt-0.5">
                  {incident.closureClassification || incident.lifecyclePhase || incident.status}
                </span>
              </div>
            </div>

            <div className="border-t border-[#182235] pt-3">
              <Link
                to={`/evidence-graph?incidentId=${encodeURIComponent(incident.id)}`}
                className="w-full py-2 bg-[#121b2f] hover:bg-cyan-600 hover:text-white border border-[#1e2d47] hover:border-cyan-500 rounded text-xs font-mono font-semibold transition-all inline-flex items-center justify-center gap-1.5 text-slate-200"
              >
                <span>Open Attack Graph</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          </div>
        </div>
      </div>

      {/* Phase 2 9-State Lifecycle, Merge, Reopen, Checklist & Ownership History */}
      <IncidentLifecyclePanel
        incident={incident}
        onUpdated={() => queryClient.invalidateQueries({ queryKey: ['incident-detail', id] })}
      />

      <ShareArtifactModal
        isOpen={shareModalOpen}
        onClose={() => setShareModalOpen(false)}
        artifactType="INCIDENT"
        artifactId={incident.id}
        artifactLabel={`${incident.id} — ${incident.title}`}
        defaultNote={`Escalating/sharing Incident ${incident.id} (${incident.severity}) internally for triage.`}
        extraPayload={{ title: incident.title, severity: incident.severity, status: incident.status }}
      />
    </div>
  );
};
