import React from 'react';
import { cn } from '../../utils/cn';
import { SOARStepType } from '../../types';
import {
  Database,
  SlidersHorizontal,
  Radar,
  GitMerge,
  ShieldCheck,
  Award,
  Search,
  Sparkles,
  ListOrdered,
  FileCheck2,
  Lock,
  PlayCircle,
  UserCheck,
  Zap,
  CheckCircle2,
  FileSpreadsheet,
} from 'lucide-react';

export interface WorkflowStepperProps {
  currentStep?: SOARStepType;
  completedSteps?: SOARStepType[];
  interactive?: boolean;
  onStepClick?: (step: SOARStepType) => void;
  className?: string;
  condensed?: boolean;
}

const WORKFLOW_STEPS: Array<{ type: SOARStepType; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { type: 'COLLECT', label: 'COLLECT', icon: Database },
  { type: 'NORMALIZE', label: 'NORMALIZE', icon: SlidersHorizontal },
  { type: 'DETECT', label: 'DETECT', icon: Radar },
  { type: 'CORRELATE', label: 'CORRELATE', icon: GitMerge },
  { type: 'VERIFY', label: 'VERIFY', icon: ShieldCheck },
  { type: 'TRUST_SCORE', label: 'TRUST SCORE', icon: Award },
  { type: 'INVESTIGATE', label: 'INVESTIGATE', icon: Search },
  { type: 'AI_REASONING', label: 'AI REASONING', icon: Sparkles },
  { type: 'PRIORITIZE', label: 'PRIORITIZE', icon: ListOrdered },
  { type: 'RESPONSE_PLAN', label: 'RESPONSE PLAN', icon: FileCheck2 },
  { type: 'POLICY_GATE', label: 'POLICY GATE', icon: Lock },
  { type: 'SIMULATION', label: 'SIMULATION', icon: PlayCircle },
  { type: 'HUMAN_APPROVAL', label: 'HUMAN APPROVAL', icon: UserCheck },
  { type: 'EXECUTE', label: 'EXECUTE', icon: Zap },
  { type: 'VERIFY_OUTCOME', label: 'VERIFY', icon: CheckCircle2 },
  { type: 'AUDIT', label: 'AUDIT', icon: FileSpreadsheet },
];

export const WorkflowStepper: React.FC<WorkflowStepperProps> = ({
  currentStep = 'HUMAN_APPROVAL',
  completedSteps = [
    'COLLECT', 'NORMALIZE', 'DETECT', 'CORRELATE', 'VERIFY', 'TRUST_SCORE',
    'INVESTIGATE', 'AI_REASONING', 'PRIORITIZE', 'RESPONSE_PLAN', 'POLICY_GATE', 'SIMULATION'
  ],
  interactive = false,
  onStepClick,
  className,
  condensed = false,
}) => {
  return (
    <div className={cn('bg-[#0c121e] border border-[#1f2d47] rounded-lg p-3 overflow-x-auto no-scrollbar', className)}>
      <div className="flex items-center min-w-max gap-1">
        {WORKFLOW_STEPS.map((step, idx) => {
          const isCompleted = completedSteps.includes(step.type);
          const isCurrent = currentStep === step.type;
          const Icon = step.icon;

          return (
            <React.Fragment key={step.type}>
              {/* Step Node */}
              <div
                onClick={() => interactive && onStepClick?.(step.type)}
                className={cn(
                  'flex items-center gap-1.5 px-2.5 py-1.5 rounded text-[11px] font-mono select-none transition-all',
                  isCurrent &&
                    'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50 shadow-sm shadow-cyan-500/10 font-bold',
                  isCompleted &&
                    !isCurrent &&
                    'bg-emerald-950/40 text-emerald-300 border border-emerald-800/60 font-medium',
                  !isCompleted &&
                    !isCurrent &&
                    'bg-[#080d17] text-slate-500 border border-[#182235]',
                  interactive && 'cursor-pointer hover:border-slate-500 active:scale-95'
                )}
                title={`Security Operations Pipeline: Step ${idx + 1} - ${step.label}`}
              >
                <Icon className={cn('w-3 h-3', isCurrent ? 'text-cyan-400' : isCompleted ? 'text-emerald-400' : 'text-slate-600')} />
                {!condensed && <span className="tracking-wider">{step.label}</span>}
              </div>

              {/* Arrow connector */}
              {idx < WORKFLOW_STEPS.length - 1 && (
                <span className={cn('text-xs font-mono select-none px-0.5', isCompleted ? 'text-emerald-600' : 'text-slate-700')}>
                  →
                </span>
              )}
            </React.Fragment>
          );
        })}
      </div>
    </div>
  );
};
