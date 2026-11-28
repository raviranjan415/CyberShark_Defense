import React, { useState } from 'react';
import { cn } from '../../utils/cn';
import { Copy, Check } from 'lucide-react';

export interface TechnicalIdProps {
  value: string;
  truncate?: boolean;
  prefix?: string;
  className?: string;
  copyable?: boolean;
}

export const TechnicalId: React.FC<TechnicalIdProps> = ({
  value,
  truncate = false,
  prefix,
  className,
  copyable = true,
}) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const displayText = truncate && value.length > 18
    ? `${value.slice(0, 8)}...${value.slice(-6)}`
    : value;

  return (
    <span
      className={cn(
        'group inline-flex items-center gap-1.5 font-mono text-xs text-slate-300 select-all',
        className
      )}
    >
      {prefix && <span className="text-slate-500 font-sans text-[11px]">{prefix}:</span>}
      <span className="bg-[#121b2f] border border-[#1f2d47] px-1.5 py-0.5 rounded text-cyan-300">
        {displayText}
      </span>
      {copyable && (
        <button
          type="button"
          onClick={handleCopy}
          className="text-slate-500 hover:text-slate-200 transition-colors p-0.5"
          title="Copy to clipboard"
        >
          {copied ? (
            <Check className="w-3 h-3 text-emerald-400" />
          ) : (
            <Copy className="w-3 h-3 opacity-0 group-hover:opacity-100 transition-opacity" />
          )}
        </button>
      )}
    </span>
  );
};
