import React from 'react';
import { TrustDimensions } from '../../types';
import { cn } from '../../utils/cn';
import { ShieldCheck, CheckCircle2 } from 'lucide-react';

export interface TrustScoreCardProps {
  overallScore: number;
  dimensions: TrustDimensions;
  verified?: boolean;
  className?: string;
}

export const TrustScoreCard: React.FC<TrustScoreCardProps> = ({
  overallScore,
  dimensions,
  verified = true,
  className,
}) => {
  const dimensionList = [
    { label: 'Source Authenticity', value: dimensions.sourceAuthenticity },
    { label: 'Cryptographic Integrity', value: dimensions.cryptographicIntegrity },
    { label: 'Freshness', value: dimensions.freshness },
    { label: 'Completeness', value: dimensions.completeness },
    { label: 'Spatial Relevance', value: dimensions.spatialRelevance },
    { label: 'Temporal Relevance', value: dimensions.temporalRelevance },
    { label: 'Cross-source Agreement', value: dimensions.crossSourceAgreement },
    { label: 'Collection Reliability', value: dimensions.collectionReliability },
    { label: 'Human Verification', value: dimensions.humanVerification },
  ];

  const getScoreColor = (val: number) => {
    if (val >= 90) return 'text-cyan-400 bg-cyan-500';
    if (val >= 75) return 'text-emerald-400 bg-emerald-500';
    if (val >= 60) return 'text-amber-400 bg-amber-500';
    return 'text-red-400 bg-red-500';
  };

  return (
    <div className={cn('bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col gap-4', className)}>
      {/* Top Banner */}
      <div className="flex items-center justify-between border-b border-[#182235] pb-3">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyan-950/60 border border-cyan-800/80 rounded-lg text-cyan-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <span className="text-[11px] font-mono text-slate-400 uppercase tracking-wider block">
              EVIDENCE TRUST SCORE
            </span>
            <div className="flex items-baseline gap-1.5 mt-0.5">
              <span className="text-2xl font-bold font-mono text-cyan-400">{overallScore}</span>
              <span className="text-xs font-mono text-slate-500">/100</span>
              <span className="text-[11px] font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2 py-0.5 rounded ml-2">
                HIGH TRUST
              </span>
            </div>
          </div>
        </div>

        {verified && (
          <div className="flex items-center gap-1.5 bg-emerald-950/40 border border-emerald-800/80 text-emerald-300 px-2.5 py-1 rounded text-xs font-mono">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            <span className="font-semibold">INTEGRITY ✓ VERIFIED</span>
          </div>
        )}
      </div>

      {/* 9 Dimensions Breakdown */}
      <div>
        <div className="flex items-center justify-between mb-2">
          <span className="text-[11px] font-semibold text-slate-300 uppercase tracking-wider">
            9-DIMENSIONAL TRUST EVALUATION
          </span>
          <span className="text-[10px] text-slate-500 font-mono">CYBERSHARK TRUST ENGINE v4.2</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
          {dimensionList.map((dim) => {
            const colors = getScoreColor(dim.value);
            return (
              <div
                key={dim.label}
                className="bg-[#0a0f1d] border border-[#182235] rounded p-2.5 flex flex-col justify-between"
              >
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <span className="text-slate-300 text-[11px] truncate pr-1">{dim.label}</span>
                  <span className={cn('font-mono font-bold text-xs', colors.split(' ')[0])}>
                    {dim.value}%
                  </span>
                </div>
                {/* Progress bar */}
                <div className="w-full h-1 bg-[#16223b] rounded-full overflow-hidden">
                  <div
                    className={cn('h-full rounded-full transition-all duration-500', colors.split(' ')[1])}
                    style={{ width: `${dim.value}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
