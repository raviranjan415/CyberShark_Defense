import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { soarApi } from '../../services/api/soar';
import { Playbook } from '../../types';
import { StatusBadge } from '../../components/security/StatusBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner } from '../../components/ui/LoadingStates';
import { BookOpen, ShieldCheck, PlayCircle, RotateCcw, Lock, CheckCircle2, ChevronDown, ChevronUp } from 'lucide-react';
import { cn } from '../../utils/cn';

export const PlaybooksPage: React.FC = () => {
  const [expandedId, setExpandedId] = useState<string | null>('PB-002');

  const { data: playbooks, isLoading } = useQuery({
    queryKey: ['playbooks-list'],
    queryFn: soarApi.getPlaybooks,
  });

  const toggleExpand = (id: string) => {
    setExpandedId(expandedId === id ? null : id);
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded text-indigo-400">
            <BookOpen className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              BOUNDED DEFENSIVE RESPONSE PLAYBOOKS
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Deterministic, audit-traceable containment workflows with rollback specifications and human approval role gates.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 font-mono text-xs text-slate-400">
          <span>Active Playbooks: <strong className="text-cyan-300">{playbooks?.length || 5}</strong></span>
        </div>
      </div>

      {/* Playbooks List */}
      <div className="space-y-3">
        {isLoading ? (
          <LoadingSpinner size="lg" text="Loading defensive playbooks..." />
        ) : (
          (playbooks || []).map((pb) => {
            const isExpanded = expandedId === pb.id;

            return (
              <div
                key={pb.id}
                className="bg-[#0e1526] border border-[#1f2d47] rounded-lg overflow-hidden transition-all shadow-sm"
              >
                {/* Accordion Header */}
                <div
                  onClick={() => toggleExpand(pb.id)}
                  className="p-4 bg-[#090e18]/80 hover:bg-[#121b2f] cursor-pointer flex flex-col md:flex-row md:items-center justify-between gap-3 transition-colors"
                >
                  <div className="flex items-center gap-3">
                    <div className="p-1.5 bg-[#121b2f] border border-[#1e2d47] rounded text-cyan-400 font-mono text-xs font-bold">
                      {pb.id}
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="text-xs font-bold text-slate-100">{pb.name}</h3>
                        <span className="text-[10px] font-mono px-1.5 py-0.2 bg-[#182235] text-slate-300 rounded">
                          {pb.category}
                        </span>
                      </div>
                      <p className="text-xs text-slate-400 mt-0.5 font-sans">{pb.description}</p>
                    </div>
                  </div>

                  <div className="flex items-center gap-4 font-mono text-xs">
                    <span className="text-slate-400 hidden sm:inline">
                      Executed: <strong className="text-cyan-300">{pb.executionCount}x</strong>
                    </span>
                    <span className="text-slate-400 hidden sm:inline">
                      Avg Time: <strong className="text-slate-200">{pb.avgDurationMinutes}m</strong>
                    </span>
                    {isExpanded ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
                  </div>
                </div>

                {/* Expanded Content */}
                {isExpanded && (
                  <div className="p-5 border-t border-[#182235] space-y-4 font-mono text-xs bg-[#0a0f1d]">
                    {/* Trigger Condition */}
                    <div className="bg-[#080d17] border border-[#182235] rounded p-3">
                      <span className="text-slate-500 text-[10px] uppercase block mb-1">Trigger Condition</span>
                      <span className="text-amber-300 font-bold">{pb.triggerCondition}</span>
                    </div>

                    {/* 2-Column Grid: Investigation Steps & Actions */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      {/* Investigation Steps */}
                      <div className="space-y-2">
                        <span className="text-slate-300 text-xs font-bold uppercase tracking-wider block">
                          Automated Investigation Tasks
                        </span>
                        <ul className="space-y-1.5">
                          {pb.investigationSteps.map((step, idx) => (
                            <li key={idx} className="p-2 bg-[#080d17] border border-[#182235] rounded text-slate-300 flex items-start gap-2">
                              <span className="text-cyan-400 font-bold">[{idx + 1}]</span>
                              <span>{step}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      {/* Containment Actions */}
                      <div className="space-y-2">
                        <span className="text-slate-300 text-xs font-bold uppercase tracking-wider block">
                          Staged Containment Actions
                        </span>
                        <ul className="space-y-1.5">
                          {pb.actions.map((act, idx) => (
                            <li key={idx} className="p-2 bg-[#080d17] border border-[#182235] rounded text-slate-300 flex items-start gap-2">
                              <span className="text-red-400 font-bold">[{idx + 1}]</span>
                              <span>{act}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>

                    {/* Verification & Rollback */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-[#182235]">
                      <div className="bg-[#080d17] p-3 rounded border border-emerald-900/40 space-y-1">
                        <div className="flex items-center gap-1.5 text-emerald-400 font-bold text-[10px] uppercase">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Outcome Verification Check</span>
                        </div>
                        <p className="text-slate-300 text-[11px]">{pb.verificationCheck}</p>
                      </div>

                      <div className="bg-[#080d17] p-3 rounded border border-indigo-900/40 space-y-1">
                        <div className="flex items-center gap-1.5 text-indigo-400 font-bold text-[10px] uppercase">
                          <RotateCcw className="w-3.5 h-3.5" />
                          <span>Rollback Mechanism</span>
                        </div>
                        <p className="text-slate-300 text-[11px]">{pb.rollbackMechanism}</p>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
