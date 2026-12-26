import React, { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useSoarStore } from '../../store/soarStore';
import { useAuthStore } from '../../store/authStore';
import { soarApi, SoarDryRunPreview } from '../../services/api/soar';
import { dfirApi } from '../../services/api/dfir';
import { incidentsApi } from '../../services/api/incidents';
import { WorkflowStepper } from '../../components/soar/WorkflowStepper';
import { StatusBadge } from '../../components/security/StatusBadge';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { Button } from '../../components/ui/Button';
import {
  Zap,
  ShieldAlert,
  CheckCircle2,
  Sparkles,
  Award,
  RefreshCw,
  FileKey2,
  Terminal,
  PlayCircle,
  RotateCcw,
  WifiOff,
} from 'lucide-react';
import { Link } from 'react-router-dom';

const ACTIVE_RESPONSE_TYPES = [
  { id: 'BLOCK_IP', label: 'BLOCK_IP (firewall-drop + TTL)', defaultTarget: '198.51.100.24', targetType: 'NETWORK' },
  { id: 'ISOLATE_ENDPOINT', label: 'ISOLATE_ENDPOINT', defaultTarget: 'AST-001', targetType: 'ENDPOINT' },
  { id: 'RESTART_AGENT', label: 'RESTART_AGENT', defaultTarget: '001', targetType: 'ENDPOINT' },
  { id: 'RUN_FIM_SCAN', label: 'RUN_FIM_SCAN', defaultTarget: '001', targetType: 'ENDPOINT' },
] as const;

export const AISoarPage: React.FC = () => {
  const { user, hasPermission } = useAuthStore();
  const { actions, fetchActions, openApprovalModal, isLoading } = useSoarStore();

  const [newActionType, setNewActionType] = useState<string>('BLOCK_IP');
  const [newTarget, setNewTarget] = useState<string>('198.51.100.24');
  const [newAgentId, setNewAgentId] = useState<string>('001');
  const [newIncidentId, setNewIncidentId] = useState<string>('');
  const [ttlSeconds, setTtlSeconds] = useState<number>(600);
  const [dryPreview, setDryPreview] = useState<SoarDryRunPreview | null>(null);
  const [queueMessage, setQueueMessage] = useState<string | null>(null);
  const [queueError, setQueueError] = useState<string | null>(null);
  const [busyMode, setBusyMode] = useState<'dry' | 'queue' | string | null>(null);

  const { data: incidentsList } = useQuery({
    queryKey: ['incidents-for-soar'],
    queryFn: incidentsApi.getIncidents,
    retry: false,
  });

  useEffect(() => {
    fetchActions();
  }, [fetchActions]);

  const pendingActions = actions.filter((a) => a.approvalStatus === 'PENDING_APPROVAL');
  const executedActions = actions.filter(
    (a) =>
      a.approvalStatus === 'DISPATCH_FAILED' || a.approvalStatus === 'APPROVED' ||
      a.approvalStatus === 'VERIFIED' ||
      a.approvalStatus === 'EXECUTED' ||
      a.approvalStatus === 'ROLLED_BACK'
  );

  const handleStageAction = async (dryRun: boolean) => {
    setBusyMode(dryRun ? 'dry' : 'queue');
    setQueueError(null);
    setQueueMessage(null);
    try {
      const meta = ACTIVE_RESPONSE_TYPES.find((t) => t.id === newActionType);
      const res = await soarApi.createAction({
        incidentId: newIncidentId || incidentsList?.[0]?.id || 'INC-LIVE-SOAR',
        actionType: newActionType,
        targetEntity: newTarget.trim() || meta?.defaultTarget || '198.51.100.24',
        targetType: meta?.targetType || 'ENDPOINT',
        agentId: newAgentId.trim() || undefined,
        ttlSeconds: newActionType === 'BLOCK_IP' ? ttlSeconds : undefined,
        dryRun,
      });
      if ('dryRun' in res && res.dryRun) {
        setDryPreview(res);
      } else {
        setDryPreview(null);
        setQueueMessage(
          `Queued ${(res as any).actionType || newActionType} (${(res as any).id || 'action'}) awaiting L3 approval.`
        );
        await fetchActions();
      }
    } catch (err: any) {
      setQueueError(String(err?.response?.data?.detail || err?.message || 'SOAR staging request failed'));
    } finally {
      setBusyMode(null);
    }
  };

  const handleRollback = async (actionId: string) => {
    setBusyMode(actionId);
    setQueueError(null);
    try {
      await dfirApi.rollbackAction(
        actionId,
        user ? `${user.name} (${user.role})` : 'SOC Supervisor'
      );
      setQueueMessage(`Rolled back containment action ${actionId}.`);
      await fetchActions();
    } catch (err: any) {
      setQueueError(String(err?.response?.data?.detail || err?.message || 'Rollback failed'));
    } finally {
      setBusyMode(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-amber-950/60 border border-amber-800/80 rounded text-amber-400">
            <Zap className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                AI-SOAR & GATED HUMAN-IN-THE-LOOP RESPONSE
              </h1>
              <span className="text-[10px] font-mono px-2 py-0.5 bg-amber-950/80 border border-amber-800/80 text-amber-300 rounded font-semibold">
                POLICY-BOUNDED EXECUTION
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Automated threat response pipeline with blast-radius simulation, strict policy gating, and mandatory human approval for high-impact containment.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="xs"
            isLoading={isLoading}
            onClick={() => fetchActions()}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Refresh Queue
          </Button>
          <Link
            to="/playbooks"
            className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono font-medium transition-all text-slate-200"
          >
            View Playbooks →
          </Link>
        </div>
      </div>

      {/* Stage Active Response Action + Dry-Run Simulator */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-4 space-y-3 font-mono text-xs">
        <div className="flex items-center justify-between border-b border-[#182235] pb-2">
          <span className="text-cyan-300 font-bold uppercase tracking-wider">
            STAGE CYBERSHARK ENGINE ACTIVE RESPONSE (DRY-RUN OR QUEUE)
          </span>
          <span className="text-[11px] text-slate-500">Strict Human Approval Required Before Execution</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-5 gap-2.5">
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">Action Type</label>
            <select
              value={newActionType}
              onChange={(e) => {
                setNewActionType(e.target.value);
                const found = ACTIVE_RESPONSE_TYPES.find((t) => t.id === e.target.value);
                if (found) setNewTarget(found.defaultTarget);
              }}
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            >
              {ACTIVE_RESPONSE_TYPES.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">Target Entity</label>
            <input
              value={newTarget}
              onChange={(e) => setNewTarget(e.target.value)}
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            />
          </div>
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">Agent ID</label>
            <input
              value={newAgentId}
              onChange={(e) => setNewAgentId(e.target.value)}
              placeholder="e.g. 001"
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            />
          </div>
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">Incident ID</label>
            <select
              value={newIncidentId}
              onChange={(e) => setNewIncidentId(e.target.value)}
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            >
              <option value="">Auto-link Latest Incident</option>
              {(incidentsList || []).map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.id} — {inc.title.slice(0, 24)}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">TTL (BLOCK_IP sec)</label>
            <input
              type="number"
              disabled={newActionType !== 'BLOCK_IP'}
              value={ttlSeconds}
              onChange={(e) => setTtlSeconds(Number(e.target.value) || 600)}
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200 disabled:opacity-40"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="xs"
            isLoading={busyMode === 'dry'}
            onClick={() => handleStageAction(true)}
            leftIcon={<Terminal className="w-3.5 h-3.5" />}
          >
            Preview Dry-Run
          </Button>
          <Button
            variant="primary"
            size="xs"
            isLoading={busyMode === 'queue'}
            onClick={() => handleStageAction(false)}
            leftIcon={<PlayCircle className="w-3.5 h-3.5" />}
          >
            Queue Action for Approval
          </Button>
        </div>

        {queueError && (
          <div className="p-2 bg-red-950/60 border border-red-800 rounded text-red-200 text-[11px]">
            {queueError}
          </div>
        )}
        {queueMessage && (
          <div className="p-2 bg-emerald-950/40 border border-emerald-800/70 rounded text-emerald-200 text-[11px]">
            {queueMessage}
          </div>
        )}
        {dryPreview && (
          <div className="p-2.5 bg-[#080d17] border border-cyan-800/70 rounded text-[11px] space-y-1">
            <div className="text-cyan-300 font-bold">
              DRY-RUN PREVIEW (executed=false): {dryPreview.command} {dryPreview.arguments.join(' ')}
            </div>
            <div className="text-slate-300">
              Agents: <strong>{dryPreview.targetAgentIds.join(', ') || 'Pending match'}</strong> · Rollback:{' '}
              <span className="text-indigo-300">{dryPreview.expectedRollback}</span>
            </div>
          </div>
        )}
      </div>

      {/* 16-Step SOAR Stepper */}
      <div className="space-y-1.5">
        <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block px-1">
          END-TO-END SECURITY OPERATIONS ORCHESTRATION PIPELINE
        </span>
        <WorkflowStepper currentStep="HUMAN_APPROVAL" />
      </div>

      {/* Pending Approval Requests Section */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-red-400" />
            <h2 className="text-xs font-semibold text-slate-100 uppercase tracking-wider font-mono">
              PENDING ACTION APPROVAL REQUESTS ({pendingActions.length})
            </h2>
          </div>
          <span className="text-xs font-mono text-slate-400">Requires L3 Authorization</span>
        </div>

        {pendingActions.length === 0 ? (
          <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-6 text-center text-xs font-mono text-slate-400">
            <CheckCircle2 className="w-6 h-6 text-emerald-400 mx-auto mb-2" />
            No pending action requests. All automated gates satisfied.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3.5">
            {pendingActions.map((action) => (
              <div
                key={action.id}
                className="bg-[#0e1526] border-2 border-red-800/80 rounded-lg p-4 space-y-3 shadow-lg"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-3">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold font-mono text-red-400 bg-red-950/60 border border-red-800/80 px-2 py-0.5 rounded">
                      {action.actionType}
                    </span>
                    <span className="text-xs font-semibold text-slate-100">{action.title}</span>
                  </div>
                  <StatusBadge status={action.approvalStatus} size="xs" />
                </div>

                {/* Parameter Details Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 font-mono text-xs">
                  <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                    <span className="text-slate-500 text-[10px] block uppercase">Target Entity</span>
                    <span className="text-cyan-300 font-bold">{action.targetEntity}</span>
                  </div>
                  <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                    <span className="text-slate-500 text-[10px] block uppercase">AI Confidence</span>
                    <div className="flex items-center gap-1 text-cyan-400 font-bold">
                      <Sparkles className="w-3 h-3" />
                      <span>{action.aiConfidence}%</span>
                    </div>
                  </div>
                  <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                    <span className="text-slate-500 text-[10px] block uppercase">Evidence Trust</span>
                    <div className="flex items-center gap-1 text-emerald-400 font-bold">
                      <Award className="w-3 h-3" />
                      <span>{action.evidenceTrustScore}/100</span>
                    </div>
                  </div>
                  <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
                    <span className="text-slate-500 text-[10px] block uppercase">Policy Compliance</span>
                    <span className="text-emerald-400 font-bold">✓ ALLOWED</span>
                  </div>
                </div>

                <p className="text-xs text-slate-300 bg-[#080d17] border border-[#182235] rounded p-2.5 font-mono">
                  Simulation Outcome: <strong className="text-slate-200">{action.simulationResult.description}</strong>
                </p>

                {/* Evidence citations & Action button */}
                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#182235] pt-3">
                  <div className="flex items-center gap-1.5 font-mono text-xs">
                    <span className="text-slate-500 text-[11px]">Supporting Evidence:</span>
                    {action.supportingEvidenceIds.map((ev) => (
                      <AICitationBadge key={ev} evidenceId={ev} />
                    ))}
                  </div>

                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => openApprovalModal(action)}
                    leftIcon={<ShieldAlert className="w-3.5 h-3.5" />}
                  >
                    Open Action Approval Dialog
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Executed & Verified History */}
      <div className="space-y-3 pt-2">
        <h2 className="text-xs font-semibold text-slate-300 uppercase tracking-wider font-mono">
          RECENT RESPONSE OUTCOMES
        </h2>

        <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg divide-y divide-[#182235]">
          {executedActions.map((action) => (
            <div
              key={action.id}
              className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3 font-mono text-xs"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="font-bold text-cyan-300">{action.actionType}</span>
                  <StatusBadge status={action.approvalStatus} size="xs" />
                  <span className="text-[11px] text-slate-400">
                    Target: <strong className="text-slate-200">{action.targetEntity}</strong>
                  </span>
                </div>
                <p className="text-slate-300 font-sans text-xs">{action.title}</p>
                {action.engine_connected === false && (
                  <div className="inline-flex items-center gap-1.5 text-[11px] text-amber-300">
                    <WifiOff className="w-3 h-3 text-amber-400" />
                    <span>Engine offline during execution — staged cleanly</span>
                  </div>
                )}
                <div className="text-[11px] text-slate-400 flex flex-wrap items-center gap-3">
                  <span>Approved by: <strong className="text-slate-300">{action.approvedBy}</strong></span>
                  {action.command && (
                    <span>Command: <strong className="text-cyan-300">{action.command}</strong></span>
                  )}
                  {action.auditHash && (
                    <span className="flex items-center gap-1 text-slate-500">
                      <FileKey2 className="w-3 h-3 text-cyan-400" />
                      {action.auditHash.slice(0, 16)}...
                    </span>
                  )}
                </div>
              </div>

              <div className="flex items-center gap-2">
                {(action.approvalStatus === 'DISPATCH_FAILED' || (action as any).lifecycleState === 'FAILED') && hasPermission('SOAR_REQUEST_ACTION') && (
                  <Button
                    variant="secondary"
                    size="xs"
                    isLoading={busyMode === `retry-${action.id}`}
                    onClick={async () => {
                      setBusyMode(`retry-${action.id}`);
                      setQueueError(null);
                      try {
                        await soarApi.retryAction(action.id);
                        setQueueMessage(`Re-staged failed action ${action.id} for fresh approval.`);
                        await fetchActions();
                      } catch (err: any) {
                        setQueueError(String(err?.response?.data?.detail || err?.message || 'Retry failed'));
                      } finally {
                        setBusyMode(null);
                      }
                    }}
                    leftIcon={<RefreshCw className="w-3 h-3" />}
                  >
                    Retry
                  </Button>
                )}
                {action.approvalStatus === 'EXECUTED' && hasPermission('SOAR_APPROVE_ACTION') && (
                  <Button
                    variant="secondary"
                    size="xs"
                    isLoading={busyMode === action.id}
                    onClick={() => handleRollback(action.id)}
                    leftIcon={<RotateCcw className="w-3 h-3" />}
                  >
                    Rollback
                  </Button>
                )}
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => openApprovalModal(action)}
                >
                  View Audit Trail
                </Button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
