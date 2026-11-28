import React from 'react';
import { cn } from '../../utils/cn';

export interface CardProps extends Omit<React.HTMLAttributes<HTMLDivElement>, 'title'> {
  title?: string | React.ReactNode;
  subtitle?: string;
  action?: React.ReactNode;
  noPadding?: boolean;
}

export const Card: React.FC<CardProps> = ({
  className,
  title,
  subtitle,
  action,
  noPadding = false,
  children,
  ...props
}) => {
  return (
    <div
      className={cn(
        'bg-[#0e1526] border border-[#1f2d47] rounded-lg shadow-sm flex flex-col overflow-hidden',
        className
      )}
      {...props}
    >
      {(title || action) && (
        <div className="flex items-center justify-between px-4 py-3 border-b border-[#182235] bg-[#090e18]/40">
          <div>
            {typeof title === 'string' ? (
              <h3 className="text-xs font-semibold text-slate-200 tracking-wider uppercase">
                {title}
              </h3>
            ) : (
              title
            )}
            {subtitle && <p className="text-[11px] text-slate-400 mt-0.5">{subtitle}</p>}
          </div>
          {action && <div className="flex items-center gap-2">{action}</div>}
        </div>
      )}
      <div className={cn(!noPadding && 'p-4', 'flex-1')}>{children}</div>
    </div>
  );
};
