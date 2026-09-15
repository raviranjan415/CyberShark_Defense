import React from 'react';
import { Severity } from '../../types';
import { cn } from '../../utils/cn';
import { AlertOctagon, AlertTriangle, AlertCircle, Info, CheckCircle2 } from 'lucide-react';

export interface SeverityBadgeProps {
  severity: Severity | string;
  showIcon?: boolean;
  size?: 'xs' | 'sm' | 'md';
  className?: string;
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({
  severity,
  showIcon = true,
  size = 'xs',
  className,
}) => {
  const norm = (severity || 'info').toLowerCase() as Severity;

  const config = {
    critical: {
      bg: 'bg-red-950/70 border-red-800/80 text-red-300',
      dot: 'bg-red-500',
      icon: <AlertOctagon className="w-3 h-3 text-red-400" />,
      label: 'CRITICAL',
    },
    high: {
      bg: 'bg-orange-950/70 border-orange-800/80 text-orange-300',
      dot: 'bg-orange-500',
      icon: <AlertTriangle className="w-3 h-3 text-orange-400" />,
      label: 'HIGH',
    },
    medium: {
      bg: 'bg-amber-950/70 border-amber-800/80 text-amber-300',
      dot: 'bg-amber-500',
      icon: <AlertCircle className="w-3 h-3 text-amber-400" />,
      label: 'MEDIUM',
    },
    low: {
      bg: 'bg-emerald-950/70 border-emerald-800/80 text-emerald-300',
      dot: 'bg-emerald-500',
      icon: <CheckCircle2 className="w-3 h-3 text-emerald-400" />,
      label: 'LOW',
    },
    info: {
      bg: 'bg-cyan-950/70 border-cyan-800/80 text-cyan-300',
      dot: 'bg-cyan-500',
      icon: <Info className="w-3 h-3 text-cyan-400" />,
      label: 'INFO',
    },
  };

  const item = config[norm] || config.info;

  const sizes = {
    xs: 'text-[10px] px-2 py-0.5 gap-1 font-mono tracking-wider',
    sm: 'text-xs px-2.5 py-1 gap-1.5 font-mono tracking-wide',
    md: 'text-sm px-3 py-1.5 gap-2 font-mono',
  };

  return (
    <span
      className={cn(
        'inline-flex items-center font-semibold rounded border select-none',
        item.bg,
        sizes[size],
        className
      )}
    >
      {showIcon && item.icon}
      <span>{item.label}</span>
    </span>
  );
};
