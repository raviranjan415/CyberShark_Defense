import React, { useEffect, useState } from 'react';
import { Modal } from '../ui/Modal';
import { Button } from '../ui/Button';
import { SOARActionRequest } from '../../types';
import { useAuthStore } from '../../store/authStore';
import { soarApi, SoarDryRunPreview } from '../../services/api/soar';
import { AICitationBadge } from '../ai/AICitationBadge';
import {
  ShieldAlert,
  CheckCircle2,
  AlertTriangle,
  FileKey2,
  Lock,
  Layers,
  Sparkles,
  Award,
  Radio,
  XCircle,
  Terminal,
  WifiOff,
  RotateCcw,
} from 'lucide-react';

export interface SOARApprovalModalProps {
  isOpen: boolean;
  onClose: () => void;
  action: SOARActionRequest | null;
  onApprove: (actionId: string, approverName: string) => Promise<void>;
  onReject: (actionId: string, rejectorName: string) => Promise<void>;
}

export const SOARApprovalModal: React.FC<SOARApprovalModalProps> = ({
  isOpen,
  onClose,
  action,
  onApprove,
  onReject,
}) => {
  const { user, hasPermission } = useAuthStore();
  const [confirming, setConfirming] = useState(false);
  const [isProcessing, setIsProcessing] = useState(false);
  const [isPreviewing, setIsPreviewing] = useState(false);
  const [dryRunPreview, setDryRunPreview] = useState<SoarDryRunPreview | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);

  useEffect(() => {
    setConfirming(false);
    setDryRunPreview(null);
    setModalError(null);
  }, [action?.id]);

  if (!action) return null;

  const canApprove = hasPermission('SOAR_APPROVE_ACTION');
  const isExecuted =
    action.approvalStatus === 'APPROVED' ||
    action.approvalStatus === 'VERIFIED' ||
    action.approvalStatus === 'EXECUTED';
  const isRolledBack = action.approvalStatus === 'ROLLED_BACK';
  const isRejected = action.approvalStatus === 'REJECTED';

  const handleDryRunPreview = async () => {
    setIsPreviewing(true);
    setModalError(null);
    try {
      const preview = await soarApi.dryRunAction(action.id);
      setDryRunPreview(preview);
    } catch (err: any) {
      setModalError(
        String(err?.response?.data?.detail || err?.message || 'Dry-run simulation failed')
      );
    } finally {
      setIsPreviewing(false);
    }
  };

  const handleApproveExecute = async () => {
    if (!confirming) {
      setConfirming(true);
      return;
    }
    setIsProcessing(true);
    setModalError(null);
    try {
      await onApprove(action.id, user ? `${user.name} (${user.role})` : 'Authorized Analyst');
      setConfirming(false);
    } catch (err: any) {
      setModalError(
        String(err?.response?.data?.detail || err?.message || 'Action execution failed')
      );
    } finally {
      setIsProcessing(false);
    }
  };

  const handleReject = async () => {
    setIsProcessing(true);
    setModalError(null);
    try {
      await onReject(action.id, user ? `${user.name} (${user.role})` : 'Authorized Analyst');
      setConfirming(false);
    } catch (err: any) {
      setModalError(
        String(err?.response?.data?.detail || err?.message || 'Action rejection failed')
      );
    } finally {
      setIsProcessing(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={
        <div className="flex items-center gap-2.5">
          <div className="p-1.5 bg-cyan-950/80 border border-cyan-800/80 rounded text-cyan-400">
            <Radio className="w-4 h-4" />
          </div>
          <div>
            <span className="text-[10px] font-mono tracking-widest text-cyan-400 uppercase block">
              GATED HUMAN-IN-THE-LOOP RESPONSE
            </span>
            <h3 className="text-sm font-bold text-slate-100 uppercase tracking-wide">
              ACTION REQUEST: {action.actionType.replace(/_/g, ' ')}
            </h3>
          </div>
        </div>
      }
      maxWidth="xl"
    >
      <div className="space-y-4 font-sans text-xs">
        {/* Core Parameters Grid */}
        <div className="grid grid-cols-2 gap-3 bg-[#080d17] border border-[#182235] rounded-lg p-3.5 font-mono">
          <div>
            <span className="text-[10px] text-slate-400 uppercase tracking-wider block">Target Entity</span>
            <span className="text-xs font-bold text-cyan-300">{action.targetEntity}</span>
          </div>
          <div>
            <span className="text-[10px] text-slate-400 uppercase tracking-wider block">Incident ID</span>
            <span className="text-xs font-bold text-slate-200">{action.incidentId}</span>
          </div>
          <div>
            <span className="text-[10px] text-slate-400 uppercase tracking-wider block">AI Reasoning Confidence</span>
            <div className="flex items-center gap-1.5 mt-0.5">
              <Sparkles className="w-3 h-3 text-cyan-400" />
              <span className="text-xs font-bold text-cyan-400">{action.aiConfidence}%</span>
            </div>
          </div>
          <div>
            <span className="text-[10px] text-slate-400 uppercase tracking-wider block">Evidence Trust Score</span>
            <div className="flex items-center gap-1.5 mt-0.5">
              <Award className="w-3 h-3 text-emerald-400" />
              <span className="text-xs font-bold text-emerald-400">{action.evidenceTrustScore}/100</span>
            </div>
          </div>
        </div>

        {/* Blast Radius & Policy Gate */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="bg-[#0e1526] border border-[#1f2d47] rounded p-3">
            <div className="flex items-center gap-1.5 text-slate-300 font-semibold mb-1">
              <Layers className="w-3.5 h-3.5 text-cyan-400" />
              <span>Blast Radius Scope</span>
            </div>
            <p className="text-slate-300 text-[11px] leading-relaxed">{action.blastRadiusSummary}</p>
            <div className="mt-2 text-[10px] font-mono text-slate-400">
              Impacted Entities: <strong className="text-cyan-300">{action.blastRadiusCount} endpoint</strong>
            </div>
          </div>

          <div className="bg-[#0e1526] border border-[#1f2d47] rounded p-3">
            <div className="flex items-center justify-between mb-1">
              <div className="flex items-center gap-1.5 text-slate-300 font-semibold">
                <Lock className="w-3.5 h-3.5 text-indigo-400" />
                <span>Policy Compliance</span>
              </div>
              <span className="text-[10px] font-mono font-bold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-1.5 py-0.2 rounded">
                ✓ ALLOWED
              </span>
            </div>
            <p className="text-slate-300 text-[11px] font-mono">{action.policyRule}</p>
            <div className="mt-2 text-[10px] text-slate-400">
              Strictness: <strong className="text-slate-200">Requires Tier-3 Analyst Authorization</strong>
            </div>
          </div>
        </div>

        {/* Simulation Preview */}
        <div className="bg-[#0a0f1d] border border-cyan-900/40 rounded p-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold text-cyan-400 uppercase tracking-wider">
              Pre-Execution Simulation & Active Response Plan
            </span>
            <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2 py-0.5 rounded">
              {action.simulationResult?.status?.replace(/_/g, ' ') || 'SIMULATED'}
            </span>
          </div>
          <p className="text-[11px] text-slate-300">{action.simulationResult?.description}</p>
          {(dryRunPreview || action.command) && (
            <div className="p-2.5 bg-[#080d17] border border-[#182235] rounded font-mono text-[11px] space-y-1 text-slate-300">
              <div className="text-cyan-300 font-bold">
                Command: {dryRunPreview?.command || action.command}{' '}
                {(dryRunPreview?.arguments || action.arguments || []).join(' ')}
              </div>
              <div>
                Target Agents:{' '}
                <strong className="text-slate-200">
                  {(dryRunPreview?.targetAgentIds || action.targetAgentIds || []).join(', ') || 'Auto-resolved from asset'}
                </strong>
              </div>
              <div>
                Expected Rollback:{' '}
                <span className="text-indigo-300">
                  {typeof dryRunPreview?.expectedRollback === 'object' ? JSON.stringify(dryRunPreview.expectedRollback) : dryRunPreview?.expectedRollback || action.expectedRollback || 'Check the endpoint rollback plan'}
                </span>
              </div>
              {dryRunPreview && (
                <div className="text-[10px] text-amber-300 font-semibold">
                  Dry-Run Verified (executed=false) · Dispatch Mode: {dryRunPreview.dispatchMode}
                </div>
              )}
            </div>
          )}
        </div>

        {modalError && (
          <div className="p-2.5 bg-red-950/60 border border-red-800 rounded font-mono text-[11px] text-red-200">
            {modalError}
          </div>
        )}

        {/* Supporting Evidence Citations */}
        <div>
          <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider block mb-1.5">
            Supporting Evidentiary Citations
          </span>
          <div className="flex flex-wrap gap-2">
            {action.supportingEvidenceIds.map((evId) => (
              <AICitationBadge key={evId} evidenceId={evId} />
            ))}
          </div>
        </div>

        {action.approvalStatus === 'DISPATCH_FAILED' && <p role="alert" className="p-3 text-rose-300">Dispatch failed or unconfirmed. Check endpoint state before retrying.</p>}
        {isExecuted && (
          <div className="bg-emerald-950/30 border border-emerald-800/80 rounded-lg p-3.5 space-y-2">
            <div className="flex items-center gap-2 text-emerald-300 font-semibold">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>Action recorded · Verify endpoint state ({action.approvalStatus})</span>
            </div>
            {action.engine_connected === false && (
              <div className="p-2 bg-amber-950/60 border border-amber-800/80 rounded font-mono text-[11px] text-amber-200 flex items-center gap-2">
                <WifiOff className="w-3.5 h-3.5 text-amber-400 flex-shrink-0" />
                <span>
                  CyberShark Engine (:55000) offline:{' '}
                  {action.engine_error || 'Live active-response dispatch deferred; action recorded in audit ledger.'}
                </span>
              </div>
            )}
            <div className="space-y-1 text-[11px] text-slate-300 font-mono">
              <div>
                Approved by: <strong className="text-emerald-200">{action.approvedBy}</strong>
              </div>
              <div>
                Verification: <strong className="text-slate-200">{action.verificationDetails}</strong>
              </div>
              {action.activeResponse?.command && (
                <div>
                  Dispatched Command: <strong className="text-cyan-300">{action.activeResponse.command}</strong>{' '}
                  {(action.activeResponse.arguments || []).join(' ')}
                </div>
              )}
              {action.auditHash && (
                <div className="flex items-center gap-1.5 text-[10px] text-slate-400 mt-1">
                  <FileKey2 className="w-3 h-3 text-cyan-400" />
                  <span>Audit Hash: {action.auditHash}</span>
                </div>
              )}
            </div>
          </div>
        )}

        {isRolledBack && (
          <div className="bg-indigo-950/30 border border-indigo-800/80 rounded-lg p-3.5 space-y-1 text-indigo-200 font-mono text-[11px]">
            <div className="flex items-center gap-2 font-semibold">
              <RotateCcw className="w-4 h-4 text-indigo-400" />
              <span>Action Rolled Back ({action.rolledBackBy || 'Analyst'})</span>
            </div>
            {action.rollbackDetails && <div className="text-slate-300">{action.rollbackDetails}</div>}
          </div>
        )}

        {isRejected && (
          <div className="bg-red-950/30 border border-red-800/80 rounded-lg p-3.5 flex items-center gap-2 text-red-300 font-semibold">
            <XCircle className="w-4 h-4 text-red-400" />
            <span>Response Action Rejected by Security Supervisor</span>
          </div>
        )}

        {/* Action Buttons */}
        {action.approvalStatus === 'PENDING_APPROVAL' && (
          <div className="border-t border-[#182235] pt-4 flex flex-wrap items-center justify-between gap-3">
            {!canApprove ? (
              <div className="flex items-center gap-1.5 text-amber-400 text-[11px]">
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Your active role ({user?.role}) does not have SOAR approval privileges.</span>
              </div>
            ) : confirming ? (
              <div className="flex items-center gap-2 w-full justify-between bg-red-950/30 border border-red-800/60 p-2.5 rounded">
                <span className="text-red-300 text-xs font-semibold">
                  Confirm high-consequence containment action on {action.targetEntity}?
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => setConfirming(false)}
                    disabled={isProcessing}
                  >
                    Cancel
                  </Button>
                  <Button
                    variant="danger"
                    size="xs"
                    isLoading={isProcessing}
                    onClick={handleApproveExecute}
                  >
                    Confirm & Execute
                  </Button>
                </div>
              </div>
            ) : (
              <>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={handleReject}
                  isLoading={isProcessing}
                  className="text-slate-400 hover:text-red-400"
                >
                  Reject Request
                </Button>

                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={handleDryRunPreview}
                    isLoading={isPreviewing}
                    leftIcon={<Terminal className="w-3.5 h-3.5" />}
                  >
                    Preview Dry-Run
                  </Button>
                  <Button variant="secondary" size="sm" onClick={onClose}>
                    Dismiss
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={handleApproveExecute}
                    leftIcon={<ShieldAlert className="w-3.5 h-3.5" />}
                  >
                    Approve & Execute
                  </Button>
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
};
