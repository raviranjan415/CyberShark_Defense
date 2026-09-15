import React from 'react';
import { cn } from '../../utils/cn';
import { Check, ShieldAlert, Clock, Ban, ShieldCheck, Activity } from 'lucide-react';

export interface StatusBadgeProps {
  status: string;
  size?: 'xs' | 'sm';
  className?: string;
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({
  status,
  size = 'xs',
  className,
}) => {
  const norm = (status || '').toUpperCase();

  const getStyle = () => {
    switch (norm) {
      case 'ACTIVE':
        return {
          bg: 'bg-red-950/60 text-red-300 border-red-800/80',
          icon: <Activity className="w-2.5 h-2.5 text-red-400 animate-pulse" />,
        };
      case 'TRIAGE':
        return {
          bg: 'bg-amber-950/60 text-amber-300 border-amber-800/80',
          icon: <Clock className="w-2.5 h-2.5 text-amber-400" />,
        };
      case 'CONTAINMENT':
        return {
          bg: 'bg-orange-950/60 text-orange-300 border-orange-800/80',
          icon: <ShieldAlert className="w-2.5 h-2.5 text-orange-400" />,
        };
      case 'ERADICATION':
        return {
          bg: 'bg-indigo-950/60 text-indigo-300 border-indigo-800/80',
          icon: <ShieldCheck className="w-2.5 h-2.5 text-indigo-400" />,
        };
      case 'CLOSED':
      case 'PATCHED':
      case 'VERIFIED':
      case 'CONNECTED':
      case 'ONLINE':
        return {
          bg: 'bg-emerald-950/60 text-emerald-300 border-emerald-800/80',
          icon: <Check className="w-2.5 h-2.5 text-emerald-400" />,
        };
      case 'WARNING':
      case 'DELAYED':
      case 'IN_REMEDIATION':
      case 'PENDING_APPROVAL':
        return {
          bg: 'bg-amber-950/60 text-amber-300 border-amber-800/80',
          icon: <Clock className="w-2.5 h-2.5 text-amber-400" />,
        };
      case 'OFFLINE':
      case 'ISOLATED':
      case 'REJECTED':
      case 'UNPATCHED':
        return {
          bg: 'bg-red-950/60 text-red-300 border-red-800/80',
          icon: <Ban className="w-2.5 h-2.5 text-red-400" />,
        };
      default:
        return {
          bg: 'bg-[#182235] text-slate-300 border-[#23334d]',
          icon: null,
        };
    }
  };

  const style = getStyle();

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 font-mono font-medium rounded border tracking-wider select-none uppercase',
        style.bg,
        size === 'xs' ? 'text-[10px] px-2 py-0.5' : 'text-xs px-2.5 py-1',
        className
      )}
    >
      {style.icon}
      <span>{status.replace(/_/g, ' ')}</span>
    </span>
  );
};
