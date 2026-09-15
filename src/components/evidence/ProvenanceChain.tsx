import React from 'react';
import { cn } from '../../utils/cn';
import { Key, ShieldCheck, Database, FileCode } from 'lucide-react';
import { formatTimestamp } from '../../utils/formatters';

export interface ProvenanceStep {
  step: string;
  actor: string;
  timestamp: string;
  signature: string;
}

export interface ProvenanceChainProps {
  steps: ProvenanceStep[];
  contentHash: string;
  className?: string;
}

export const ProvenanceChain: React.FC<ProvenanceChainProps> = ({
  steps,
  contentHash,
  className,
}) => {
  const getIcon = (index: number) => {
    switch (index) {
      case 0:
        return <Database className="w-3.5 h-3.5 text-cyan-400" />;
      case 1:
        return <FileCode className="w-3.5 h-3.5 text-indigo-400" />;
      default:
        return <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />;
    }
  };

  return (
    <div className={cn('bg-[#0a0f1d] border border-[#1f2d47] rounded-lg p-4', className)}>
      <div className="flex items-center justify-between border-b border-[#182235] pb-3 mb-4">
        <div>
          <h4 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
            IMMUTABLE PROVENANCE & CUSTODY CHAIN
          </h4>
          <p className="text-[11px] text-slate-400 mt-0.5">
            Cryptographic SHA-256 signatures logged at each ingestion boundary.
          </p>
        </div>
        <div className="flex items-center gap-1.5 bg-[#121b2f] border border-[#1f2d47] px-2.5 py-1 rounded text-xs font-mono text-cyan-300">
          <Key className="w-3 h-3 text-cyan-400" />
          <span>{contentHash.slice(0, 14)}...{contentHash.slice(-6)}</span>
        </div>
      </div>

      <div className="relative pl-6 space-y-4">
        {/* Vertical line connecting steps */}
        <div className="absolute left-2.5 top-2 bottom-2 w-0.5 bg-[#1f2d47]" />

        {steps.map((step, idx) => (
          <div key={idx} className="relative flex items-start gap-3">
            {/* Step Node Dot */}
            <div className="absolute -left-6 top-0.5 p-1 bg-[#121b2f] border border-[#23334d] rounded-full z-10">
              {getIcon(idx)}
            </div>

            <div className="bg-[#0e1526] border border-[#182235] rounded p-3 flex-1">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                <span className="text-xs font-semibold text-slate-200">{step.step}</span>
                <span className="text-[11px] font-mono text-slate-400">
                  {formatTimestamp(step.timestamp)}
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-between text-xs text-slate-400 gap-2 mt-1">
                <span className="text-[11px]">Actor: <strong className="text-slate-300">{step.actor}</strong></span>
                <span className="font-mono text-[10px] bg-[#121b2f] border border-[#1e2d47] px-1.5 py-0.5 rounded text-indigo-300">
                  {step.signature}
                </span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
