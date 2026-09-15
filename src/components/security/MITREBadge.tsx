import React from 'react';
import { cn } from '../../utils/cn';
import { Crosshair } from 'lucide-react';

export interface MITREBadgeProps {
  techniqueId: string;
  name?: string;
  className?: string;
  onClick?: () => void;
}

export const MITREBadge: React.FC<MITREBadgeProps> = ({
  techniqueId,
  name,
  className,
  onClick,
}) => {
  return (
    <span
      onClick={onClick}
      className={cn(
        'inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono select-none',
        'bg-indigo-950/60 border border-indigo-800/80 text-indigo-300',
        onClick && 'cursor-pointer hover:bg-indigo-900/60 hover:border-indigo-600 active:scale-95 transition-all',
        className
      )}
      title={name ? `${techniqueId}: ${name}` : techniqueId}
    >
      <Crosshair className="w-2.5 h-2.5 text-indigo-400" />
      <span className="font-semibold">{techniqueId}</span>
      {name && <span className="text-slate-400 font-sans text-[10px] hidden sm:inline max-w-[120px] truncate">{name}</span>}
    </span>
  );
};
