import React from 'react';
import { cn } from '../../utils/cn';

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: 'default' | 'success' | 'warning' | 'danger' | 'info' | 'purple' | 'outline';
  size?: 'xs' | 'sm';
  dot?: boolean;
}

export const Badge: React.FC<BadgeProps> = ({
  className,
  children,
  variant = 'default',
  size = 'xs',
  dot = false,
  ...props
}) => {
  const variants = {
    default: 'bg-[#182235] text-slate-300 border border-[#23334d]',
    success: 'bg-emerald-950/60 text-emerald-300 border border-emerald-800/80',
    warning: 'bg-amber-950/60 text-amber-300 border border-amber-800/80',
    danger: 'bg-red-950/60 text-red-300 border border-red-800/80',
    info: 'bg-cyan-950/60 text-cyan-300 border border-cyan-800/80',
    purple: 'bg-indigo-950/60 text-indigo-300 border border-indigo-800/80',
    outline: 'bg-transparent text-slate-400 border border-[#23334d]',
  };

  const dots = {
    default: 'bg-slate-400',
    success: 'bg-emerald-400',
    warning: 'bg-amber-400',
    danger: 'bg-red-400',
    info: 'bg-cyan-400',
    purple: 'bg-indigo-400',
    outline: 'bg-slate-500',
  };

  const sizes = {
    xs: 'text-[10px] px-2 py-0.5 font-medium tracking-wide uppercase',
    sm: 'text-xs px-2.5 py-1 font-medium',
  };

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded font-mono select-none',
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    >
      {dot && <span className={cn('w-1.5 h-1.5 rounded-full', dots[variant])} />}
      <span>{children}</span>
    </span>
  );
};
