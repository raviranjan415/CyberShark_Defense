import React, { useState } from 'react';
import { Modal } from '../ui/Modal';
import { Button } from '../ui/Button';
import { SOARActionRequest } from '../../types';
import { useAuthStore } from '../../store/authStore';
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

  if (!action) return null;

  const canApprove = hasPermission('SOAR_APPROVE_ACTION');
  const isExecuted = action.approvalStatus === 'APPROVED' || action.approvalStatus === 'VERIFIED';
  const isRejected = action.approvalStatus === 'REJECTED';

  const handleApproveExecute = async () => {
    if (!confirming) {
      setConfirming(true);
      return;
    }
    setIsProcessing(true);
    try {
      await onApprove(action.id, user ? `${user.name} (${user.role})` : 'Authorized Analyst');
      setConfirming(false);
    } finally {
      setIsProcessing(false);
    }
  };

  const handleReject = async () => {
    setIsProcessing(true);
    try {
      await onReject(action.id, user ? `${user.name} (${user.role})` : 'Authorized Analyst');
      setConfirming(false);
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
        <div className="bg-[#0a0f1d] border border-cyan-900/40 rounded p-3">
          <div className="flex items-center justify-between mb-1.5">
            <span className="text-[11px] font-semibold text-cyan-400 uppercase tracking-wider">
              Pre-Execution Simulation Result
            </span>
            <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2 py-0.5 rounded">
              NO SERVICE DISRUPTION
            </span>
          </div>
          <p className="text-[11px] text-slate-300">{action.simulationResult.description}</p>
        </div>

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

        {/* Post-Execution Audit Verification Status */}
        {isExecuted && (
          <div className="bg-emerald-950/30 border border-emerald-800/80 rounded-lg p-3.5 space-y-2">
            <div className="flex items-center gap-2 text-emerald-300 font-semibold">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>Response Action Executed & Verified</span>
            </div>
            <div className="space-y-1 text-[11px] text-slate-300 font-mono">
              <div>
                Approved by: <strong className="text-emerald-200">{action.approvedBy}</strong>
              </div>
              <div>
                Verification: <strong className="text-slate-200">{action.verificationDetails}</strong>
              </div>
              {action.auditHash && (
                <div className="flex items-center gap-1.5 text-[10px] text-slate-400 mt-1">
                  <FileKey2 className="w-3 h-3 text-cyan-400" />
                  <span>Audit Hash: {action.auditHash}</span>
                </div>
              )}
            </div>
          </div>
        )}

        {isRejected && (
          <div className="bg-red-950/30 border border-red-800/80 rounded-lg p-3.5 flex items-center gap-2 text-red-300 font-semibold">
            <XCircle className="w-4 h-4 text-red-400" />
            <span>Response Action Rejected by Security Supervisor</span>
          </div>
        )}

        {/* Action Buttons */}
        {!isExecuted && !isRejected && (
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

                <div className="flex items-center gap-2">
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
