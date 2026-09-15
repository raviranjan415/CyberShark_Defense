import React from 'react';
import { AIInvestigationReport } from '../../types';
import { cn } from '../../utils/cn';
import { AICitationBadge } from './AICitationBadge';
import { MITREBadge } from '../security/MITREBadge';
import { ShieldAlert, CheckCircle, ArrowRight } from 'lucide-react';
import { Link } from 'react-router-dom';

export interface AIInvestigationCardProps {
  report: AIInvestigationReport;
  className?: string;
}

export const AIInvestigationCard: React.FC<AIInvestigationCardProps> = ({
  report,
  className,
}) => {
  const getVerdictStyle = (verdict: AIInvestigationReport['verdict']) => {
    switch (verdict) {
      case 'CRITICAL_THREAT':
        return {
          label: 'CRITICAL THREAT CONFIRMED',
          bg: 'bg-red-950/60 border-red-800/80 text-red-300',
          badge: 'bg-red-600 text-white',
        };
      case 'HIGH_RISK':
        return {
          label: 'HIGH RISK DETECTED',
          bg: 'bg-orange-950/60 border-orange-800/80 text-orange-300',
          badge: 'bg-orange-600 text-white',
        };
      case 'SUSPICIOUS_ANOMALY':
        return {
          label: 'SUSPICIOUS ANOMALY',
          bg: 'bg-amber-950/60 border-amber-800/80 text-amber-300',
          badge: 'bg-amber-600 text-white',
        };
      case 'BENIGN':
        return {
          label: 'BENIGN ACTIVITY',
          bg: 'bg-emerald-950/60 border-emerald-800/80 text-emerald-300',
          badge: 'bg-emerald-600 text-white',
        };
      default:
        return {
          label: 'INSUFFICIENT EVIDENCE',
          bg: 'bg-slate-900 border-slate-700 text-slate-300',
          badge: 'bg-slate-600 text-white',
        };
    }
  };

  const verdictStyle = getVerdictStyle(report.verdict);

  return (
    <div
      className={cn(
        'bg-[#0e1526] border border-[#1f2d47] rounded-lg overflow-hidden flex flex-col shadow-lg',
        className
      )}
    >
      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 bg-[#090e18] border-b border-[#182235]">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded-lg text-indigo-400">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[10px] font-mono tracking-widest text-slate-400 uppercase">
                CYBERSHARK AI INVESTIGATION REPORT
              </span>
              <span className="text-[9px] font-mono px-1.5 py-0.2 bg-cyan-950/60 border border-cyan-800/80 text-cyan-300 rounded">
                MOCK GROUNDED
              </span>
            </div>
            <h3 className="text-sm font-semibold text-slate-100 mt-0.5">{report.query}</h3>
          </div>
        </div>

        {/* Verdict Badge & Confidence */}
        <div className="flex items-center gap-3">
          <div className="flex flex-col items-end">
            <span className="text-[10px] font-mono text-slate-400">REASONING CONFIDENCE</span>
            <span className="text-sm font-mono font-bold text-cyan-400">{report.confidence}%</span>
          </div>
          <div
            className={cn(
              'px-3 py-1.5 rounded border text-xs font-mono font-bold tracking-wider select-none uppercase',
              verdictStyle.bg
            )}
          >
            {verdictStyle.label}
          </div>
        </div>
      </div>

      {/* Body Content */}
      <div className="p-5 space-y-5">
        {/* Executive Summary */}
        <div>
          <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5 flex items-center gap-1.5">
            <span>Summary & Contextual Assessment</span>
          </h4>
          <p className="text-xs text-slate-300 leading-relaxed bg-[#0a0f1d] border border-[#182235] rounded p-3">
            {report.summary}
          </p>
        </div>

        {/* Evidence Grounding */}
        <div>
          <div className="flex items-center justify-between mb-2">
            <h4 className="text-xs font-semibold text-cyan-400 uppercase tracking-wider">
              Supporting Evidence Citations
            </h4>
            <span className="text-[11px] font-mono text-slate-400">
              Coverage: <strong className="text-slate-200">{report.evidenceCoverage}%</strong> • Source Reliability: <strong className="text-slate-200">{report.sourceReliability}%</strong>
            </span>
          </div>
          <div className="flex flex-wrap gap-2">
            {report.evidenceIds.map((evId) => (
              <AICitationBadge key={evId} evidenceId={evId} />
            ))}
          </div>
        </div>

        {/* Key Findings List */}
        <div>
          <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">
            Correlated Forensic Findings
          </h4>
          <ul className="space-y-2">
            {report.findings.map((finding, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2.5 text-xs text-slate-300 bg-[#0a0f1d] border border-[#182235] rounded p-2.5"
              >
                <span className="text-cyan-400 font-mono font-bold text-[11px] mt-0.5">
                  [{idx + 1}]
                </span>
                <span className="flex-1">{finding}</span>
              </li>
            ))}
          </ul>
        </div>

        {/* MITRE ATT&CK Mapping & Associated Assets */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">
              Mapped MITRE ATT&CK Techniques
            </h4>
            <div className="flex flex-wrap gap-1.5">
              {report.mitreTechniques.map((tech) => (
                <MITREBadge key={tech} techniqueId={tech} />
              ))}
            </div>
          </div>

          <div>
            <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">
              Target & Pivoted Assets
            </h4>
            <div className="flex flex-wrap gap-2">
              {report.relatedAssetIds.map((assetId) => (
                <Link
                  key={assetId}
                  to={`/assets/${assetId}`}
                  className="text-xs font-mono bg-[#121b2f] border border-[#1e2d47] text-slate-300 hover:text-cyan-300 hover:border-cyan-500/50 px-2.5 py-1 rounded transition-colors"
                >
                  {assetId}
                </Link>
              ))}
            </div>
          </div>
        </div>

        {/* Recommended Actions */}
        {report.recommendations && report.recommendations.length > 0 && (
          <div className="border-t border-[#182235] pt-4">
            <h4 className="text-xs font-semibold text-slate-200 uppercase tracking-wider mb-3">
              Defensive Recommendations & SOAR Playbooks
            </h4>
            <div className="space-y-2.5">
              {report.recommendations.map((rec) => (
                <div
                  key={rec.id}
                  className="bg-[#0a0f1d] border border-[#1f2d47] rounded p-3 flex flex-col md:flex-row md:items-center justify-between gap-3"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span
                        className={cn(
                          'text-[10px] font-mono font-bold px-2 py-0.5 rounded uppercase',
                          rec.priority === 'IMMEDIATE'
                            ? 'bg-red-950 text-red-300 border border-red-800'
                            : 'bg-orange-950 text-orange-300 border border-orange-800'
                        )}
                      >
                        {rec.priority}
                      </span>
                      <h5 className="text-xs font-semibold text-slate-200">{rec.title}</h5>
                    </div>
                    <p className="text-xs text-slate-400 mt-1">{rec.description}</p>
                    <span className="text-[11px] text-slate-500 block mt-1">
                      Blast Radius: <strong className="text-slate-300">{rec.blastRadius}</strong>
                    </span>
                  </div>

                  {rec.actionablePlaybookId && (
                    <Link
                      to="/ai-soar"
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-semibold whitespace-nowrap transition-colors"
                    >
                      <span>Stage SOAR Response</span>
                      <ArrowRight className="w-3 h-3" />
                    </Link>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
