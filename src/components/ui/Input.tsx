import React from 'react';
import { cn } from '../../utils/cn';
import { Search, X } from 'lucide-react';

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  error?: string;
  leftIcon?: React.ReactNode;
  rightIcon?: React.ReactNode;
  onClear?: () => void;
}

export const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ className, label, error, leftIcon, rightIcon, onClear, value, type = 'text', ...props }, ref) => {
    return (
      <div className="w-full flex flex-col gap-1">
        {label && (
          <label className="text-xs font-medium text-slate-300 tracking-wide uppercase">
            {label}
          </label>
        )}
        <div className="relative flex items-center w-full">
          {leftIcon && (
            <div className="absolute left-2.5 text-slate-400 pointer-events-none flex items-center">
              {leftIcon}
            </div>
          )}
          <input
            ref={ref}
            type={type}
            value={value}
            className={cn(
              'w-full bg-[#0b101d] border border-[#1e2d47] text-slate-100 placeholder-slate-500 text-xs rounded px-3 py-2 transition-colors duration-150',
              'focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/30',
              'hover:border-[#2d4166]',
              'disabled:bg-[#070a12] disabled:cursor-not-allowed disabled:text-slate-600',
              leftIcon && 'pl-8',
              (rightIcon || onClear) && 'pr-8',
              error && 'border-red-500/80 focus:border-red-500 focus:ring-red-500/30',
              className
            )}
            {...props}
          />
          {onClear && value && (
            <button
              type="button"
              onClick={onClear}
              className="absolute right-2.5 text-slate-400 hover:text-slate-200 transition-colors"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
          {!onClear && rightIcon && (
            <div className="absolute right-2.5 text-slate-400 flex items-center">
              {rightIcon}
            </div>
          )}
        </div>
        {error && <span className="text-[11px] text-red-400 mt-0.5">{error}</span>}
      </div>
    );
  }
);

Input.displayName = 'Input';

export interface SearchInputProps extends Omit<InputProps, 'leftIcon'> {
  onSearchChange?: (val: string) => void;
}

export const SearchInput: React.FC<SearchInputProps> = ({
  placeholder = 'Search telemetry, IPs, CVEs, users...',
  value,
  onChange,
  onSearchChange,
  ...props
}) => {
  return (
    <Input
      leftIcon={<Search className="w-3.5 h-3.5" />}
      placeholder={placeholder}
      value={value}
      onChange={(e) => {
        onChange?.(e);
        onSearchChange?.(e.target.value);
      }}
      {...props}
    />
  );
};
