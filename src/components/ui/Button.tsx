import React from 'react';
import { cn } from '../../utils/cn';
import { Loader2 } from 'lucide-react';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost' | 'outline' | 'accent';
  size?: 'xs' | 'sm' | 'md' | 'lg';
  isLoading?: boolean;
  leftIcon?: React.ReactNode;
  rightIcon?: React.ReactNode;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      className,
      children,
      variant = 'primary',
      size = 'sm',
      isLoading = false,
      leftIcon,
      rightIcon,
      disabled,
      ...props
    },
    ref
  ) => {
    const baseStyles =
      'inline-flex items-center justify-center font-medium rounded transition-all focus:outline-none focus:ring-1 focus:ring-cyan-500/50 disabled:opacity-50 disabled:cursor-not-allowed select-none active:scale-[0.98]';

    const variants = {
      primary:
        'bg-cyan-600 hover:bg-cyan-500 text-white shadow-sm hover:shadow-cyan-500/20 border border-cyan-500/30',
      secondary:
        'bg-[#16223b] hover:bg-[#1e2d4f] text-slate-200 border border-[#23334d] hover:border-slate-600',
      danger:
        'bg-red-600/90 hover:bg-red-500 text-white shadow-sm hover:shadow-red-500/20 border border-red-500/40',
      ghost:
        'bg-transparent hover:bg-[#16223b] text-slate-300 hover:text-white',
      outline:
        'bg-transparent border border-[#23334d] hover:border-cyan-500/50 text-slate-300 hover:text-cyan-400',
      accent:
        'bg-indigo-600 hover:bg-indigo-500 text-white shadow-sm hover:shadow-indigo-500/20 border border-indigo-500/40',
    };

    const sizes = {
      xs: 'text-xs px-2 py-1 gap-1 h-7',
      sm: 'text-xs px-3 py-1.5 gap-1.5 h-8 font-semibold tracking-wide',
      md: 'text-sm px-4 py-2 gap-2 h-9',
      lg: 'text-base px-5 py-2.5 gap-2.5 h-11',
    };

    return (
      <button
        ref={ref}
        disabled={disabled || isLoading}
        className={cn(baseStyles, variants[variant], sizes[size], className)}
        {...props}
      >
        {isLoading ? (
          <Loader2 className="w-3.5 h-3.5 animate-spin" />
        ) : (
          leftIcon
        )}
        <span>{children}</span>
        {!isLoading && rightIcon}
      </button>
    );
  }
);

Button.displayName = 'Button';
