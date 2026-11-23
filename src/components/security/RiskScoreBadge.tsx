import React from 'react';
import { cn } from '../../utils/cn';

export interface RiskScoreBadgeProps {
  score: number; // 0 - 100
  showLabel?: boolean;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

export const RiskScoreBadge: React.FC<RiskScoreBadgeProps> = ({
  score,
  showLabel = false,
  size = 'sm',
  className,
}) => {
  const getRiskDetails = (val: number) => {
    if (val >= 85) return { color: 'text-red-400', bg: 'bg-red-950/60 border-red-800/80', label: 'CRITICAL' };
    if (val >= 70) return { color: 'text-orange-400', bg: 'bg-orange-950/60 border-orange-800/80', label: 'HIGH' };
    if (val >= 40) return { color: 'text-amber-400', bg: 'bg-amber-950/60 border-amber-800/80', label: 'MEDIUM' };
    return { color: 'text-emerald-400', bg: 'bg-emerald-950/60 border-emerald-800/80', label: 'LOW' };
  };

  const { color, bg, label } = getRiskDetails(score);

  const sizes = {
    sm: 'text-xs px-2 py-0.5 font-mono',
    md: 'text-sm px-2.5 py-1 font-mono font-semibold',
    lg: 'text-base px-3 py-1.5 font-mono font-bold',
  };

  return (
    <div className={cn('inline-flex items-center gap-1.5 rounded border', bg, sizes[size], className)}>
      <span className={cn('font-bold', color)}>{score}</span>
      <span className="text-[10px] text-slate-500 font-mono">/100</span>
      {showLabel && (
        <span className={cn('text-[10px] font-semibold tracking-wider ml-1', color)}>
          {label}
        </span>
      )}
    </div>
  );
};
