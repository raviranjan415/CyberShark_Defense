import React, { useEffect } from 'react';
import { useSoarStore } from '../../store/soarStore';
import { SOARActionRequest } from '../../types';
import { WorkflowStepper } from '../../components/soar/WorkflowStepper';
import { StatusBadge } from '../../components/security/StatusBadge';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimestamp } from '../../utils/formatters';
import {
  Zap,
  ShieldAlert,
  CheckCircle2,
  Sparkles,
  Award,
  Layers,
  Lock,
  ArrowRight,
  RefreshCw,
  FileKey2,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { cn } from '../../utils/cn';

export const AISoarPage: React.FC = () => {
  const { actions, fetchActions, openApprovalModal, isLoading } = useSoarStore();

  useEffect(() => {
    fetchActions();
  }, [fetchActions]);

  const pendingActions = actions.filter((a) => a.approvalStatus === 'PENDING_APPROVAL');
  const executedActions = actions.filter(
    (a) => a.approvalStatus === 'APPROVED' || a.approvalStatus === 'VERIFIED'
  );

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
          RECENT EXECUTED ACTIONS & AUDIT VERIFICATION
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
                <div className="text-[11px] text-slate-400 flex items-center gap-3">
                  <span>Approved by: <strong className="text-slate-300">{action.approvedBy}</strong></span>
                  {action.auditHash && (
                    <span className="flex items-center gap-1 text-slate-500">
                      <FileKey2 className="w-3 h-3 text-cyan-400" />
                      {action.auditHash.slice(0, 16)}...
                    </span>
                  )}
                </div>
              </div>

              <Button
                variant="secondary"
                size="xs"
                onClick={() => openApprovalModal(action)}
              >
                View Audit Trail
              </Button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
