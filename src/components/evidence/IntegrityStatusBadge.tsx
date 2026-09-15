import React from 'react';
import { cn } from '../../utils/cn';
import { ShieldCheck, ShieldAlert } from 'lucide-react';

export interface IntegrityStatusBadgeProps {
  verified: boolean;
  className?: string;
  showHash?: boolean;
  hash?: string;
}

export const IntegrityStatusBadge: React.FC<IntegrityStatusBadgeProps> = ({
  verified,
  className,
  showHash = false,
  hash,
}) => {
  return (
    <div className={cn('inline-flex items-center gap-1.5 font-mono select-none', className)}>
      <span
        className={cn(
          'inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded border font-semibold',
          verified
            ? 'bg-emerald-950/60 text-emerald-300 border-emerald-800/80'
            : 'bg-red-950/60 text-red-300 border-red-800/80'
        )}
      >
        {verified ? (
          <>
            <ShieldCheck className="w-3 h-3 text-emerald-400" />
            <span>✓ SHA-256 VERIFIED</span>
          </>
        ) : (
          <>
            <ShieldAlert className="w-3 h-3 text-red-400" />
            <span>TAMPER DETECTED</span>
          </>
        )}
      </span>
      {showHash && hash && (
        <span className="text-[10px] text-slate-500">
          {hash.slice(0, 10)}...{hash.slice(-4)}
        </span>
      )}
    </div>
  );
};
