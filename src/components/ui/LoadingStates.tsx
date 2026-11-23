import React from 'react';
import { cn } from '../../utils/cn';
import { Loader2, AlertTriangle, Inbox, RefreshCw } from 'lucide-react';
import { Button } from './Button';

export const LoadingSpinner: React.FC<{ size?: 'sm' | 'md' | 'lg'; text?: string }> = ({
  size = 'md',
  text,
}) => {
  const sizes = {
    sm: 'w-4 h-4',
    md: 'w-6 h-6',
    lg: 'w-8 h-8',
  };
  return (
    <div className="flex flex-col items-center justify-center p-8 gap-3 text-slate-400">
      <Loader2 className={cn('animate-spin text-cyan-500', sizes[size])} />
      {text && <p className="text-xs font-mono tracking-wide">{text}</p>}
    </div>
  );
};

export const SkeletonTable: React.FC<{ rows?: number; cols?: number }> = ({
  rows = 5,
  cols = 6,
}) => {
  return (
    <div className="w-full animate-pulse">
      <div className="h-9 bg-[#121b2f] border-b border-[#1f2d47] rounded-t mb-1 flex items-center px-4 gap-4">
        {Array.from({ length: cols }).map((_, i) => (
          <div key={i} className="h-3 bg-[#1e2d47] rounded flex-1" />
        ))}
      </div>
      {Array.from({ length: rows }).map((_, r) => (
        <div
          key={r}
          className="h-10 bg-[#0c1220] border-b border-[#182235]/60 flex items-center px-4 gap-4"
        >
          {Array.from({ length: cols }).map((_, c) => (
            <div
              key={c}
              className="h-3 bg-[#16223b] rounded"
              style={{ width: `${Math.max(40, (c * 17) % 90 + 30)}%` }}
            />
          ))}
        </div>
      ))}
    </div>
  );
};

export const SkeletonCard: React.FC<{ height?: string }> = ({ height = 'h-36' }) => {
  return (
    <div className={cn('bg-[#0e1526] border border-[#1f2d47] rounded-lg animate-pulse p-4 flex flex-col gap-3', height)}>
      <div className="h-3 bg-[#1e2d47] rounded w-1/3" />
      <div className="h-6 bg-[#16223b] rounded w-1/2 mt-1" />
      <div className="h-2 bg-[#141d33] rounded w-3/4 mt-auto" />
    </div>
  );
};

export interface EmptyStateProps {
  title?: string;
  description?: string;
  icon?: React.ReactNode;
  action?: React.ReactNode;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  title = 'No Records Found',
  description = 'No data available matching the current search parameters or operational filter criteria.',
  icon = <Inbox className="w-8 h-8 text-slate-500" />,
  action,
}) => {
  return (
    <div className="flex flex-col items-center justify-center p-12 text-center border border-dashed border-[#1f2d47] rounded-lg bg-[#0a0f1d]/50 my-4">
      <div className="p-3 bg-[#121b2f] border border-[#1e2d47] rounded-full mb-3 text-slate-400">
        {icon}
      </div>
      <h4 className="text-sm font-semibold text-slate-200">{title}</h4>
      <p className="text-xs text-slate-400 max-w-sm mt-1 mb-4">{description}</p>
      {action}
    </div>
  );
};

export interface ErrorStateProps {
  title?: string;
  message?: string;
  onRetry?: () => void;
}

export const ErrorState: React.FC<ErrorStateProps> = ({
  title = 'Operational Telemetry Error',
  message = 'Failed to retrieve telemetry data from the security pipeline or API endpoint.',
  onRetry,
}) => {
  return (
    <div className="flex flex-col items-center justify-center p-8 text-center border border-red-900/40 rounded-lg bg-red-950/20 my-4">
      <div className="p-2.5 bg-red-950/60 border border-red-800/80 rounded-full mb-3 text-red-400">
        <AlertTriangle className="w-6 h-6" />
      </div>
      <h4 className="text-sm font-semibold text-red-300">{title}</h4>
      <p className="text-xs text-slate-400 max-w-md mt-1 mb-4">{message}</p>
      {onRetry && (
        <Button
          variant="secondary"
          size="sm"
          onClick={onRetry}
          leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
        >
          Retry Connection
        </Button>
      )}
    </div>
  );
};
