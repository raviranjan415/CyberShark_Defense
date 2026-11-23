import React from 'react';
import { cn } from '../../utils/cn';
import { Sparkles } from 'lucide-react';

export interface AIConfidenceMeterProps {
  confidence: number;
  evidenceCoverage?: number;
  sourceReliability?: number;
  className?: string;
  size?: 'sm' | 'md';
}

export const AIConfidenceMeter: React.FC<AIConfidenceMeterProps> = ({
  confidence,
  evidenceCoverage,
  sourceReliability,
  className,
  size = 'sm',
}) => {
  const getConfidenceStyle = (val: number) => {
    if (val >= 90) return { color: 'text-cyan-400', bar: 'bg-cyan-500', label: 'HIGH CONFIDENCE' };
    if (val >= 70) return { color: 'text-emerald-400', bar: 'bg-emerald-500', label: 'MODERATE CONFIDENCE' };
    return { color: 'text-amber-400', bar: 'bg-amber-500', label: 'LOW CONFIDENCE' };
  };

  const style = getConfidenceStyle(confidence);

  return (
    <div className={cn('flex flex-col gap-1.5 font-mono', className)}>
      <div className="flex items-center justify-between text-xs">
        <div className="flex items-center gap-1.5 text-slate-300">
          <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
          <span className="font-semibold text-[11px] uppercase tracking-wider">AI REASONING CONFIDENCE</span>
        </div>
        <div className="flex items-center gap-1">
          <span className={cn('font-bold', style.color)}>{confidence}%</span>
          <span className="text-[10px] text-slate-500">({style.label})</span>
        </div>
      </div>

      {/* Progress Track */}
      <div className="w-full h-1.5 bg-[#121b2f] border border-[#1f2d47] rounded-full overflow-hidden">
        <div
          className={cn('h-full rounded-full transition-all duration-700', style.bar)}
          style={{ width: `${confidence}%` }}
        />
      </div>

      {/* Secondary Metrics */}
      {(evidenceCoverage !== undefined || sourceReliability !== undefined) && (
        <div className="flex items-center gap-4 text-[10px] text-slate-400 mt-0.5">
          {evidenceCoverage !== undefined && (
            <span>
              Evidence Coverage: <strong className="text-slate-200 font-semibold">{evidenceCoverage}%</strong>
            </span>
          )}
          {sourceReliability !== undefined && (
            <span>
              Source Reliability: <strong className="text-slate-200 font-semibold">{sourceReliability}%</strong>
            </span>
          )}
        </div>
      )}
    </div>
  );
};
