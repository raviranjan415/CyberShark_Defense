import React from 'react';
import { Link } from 'react-router-dom';
import { cn } from '../../utils/cn';
import { FileText } from 'lucide-react';

export interface AICitationBadgeProps {
  evidenceId: string;
  className?: string;
  sourceType?: string;
}

export const AICitationBadge: React.FC<AICitationBadgeProps> = ({
  evidenceId,
  className,
  sourceType,
}) => {
  return (
    <Link
      to={`/evidence/${evidenceId}`}
      className={cn(
        'inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono font-medium',
        'bg-cyan-950/60 border border-cyan-800/80 text-cyan-300 hover:bg-cyan-900/70 hover:border-cyan-500',
        'transition-all duration-150 active:scale-95 shadow-sm',
        className
      )}
      title={`Inspect Evidence Artifact ${evidenceId}`}
    >
      <FileText className="w-3 h-3 text-cyan-400" />
      <span>{evidenceId}</span>
      {sourceType && (
        <span className="text-[10px] text-slate-400 font-sans border-l border-cyan-800/80 pl-1 ml-0.5">
          {sourceType}
        </span>
      )}
    </Link>
  );
};
