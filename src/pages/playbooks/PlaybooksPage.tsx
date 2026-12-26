import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { soarApi, SoarDryRunPreview } from '../../services/api/soar';
import { incidentsApi } from '../../services/api/incidents';
import { useAuthStore } from '../../store/authStore';
import { SoarPlaybookDesignerPanel } from '../../components/phase2/SoarPlaybookDesignerPanel';
import { PlaybookExecutionWorkbench } from '../../components/soar/PlaybookExecutionWorkbench';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner } from '../../components/ui/LoadingStates';
import { BookOpen, PlayCircle, RotateCcw, CheckCircle2, ChevronDown, ChevronUp, Terminal, Zap } from 'lucide-react';
import { cn } from '../../utils/cn';

const SUPPORTED_ACTIVE_RESPONSES = [
  { id: 'BLOCK_IP', label: 'Block Attacker IP (firewall-drop + TTL)', defaultTarget: '198.51.100.24', targetType: 'NETWORK' },
  { id: 'ISOLATE_ENDPOINT', label: 'Isolate Endpoint Host', defaultTarget: 'AST-001', targetType: 'ENDPOINT' },
  { id: 'RESTART_AGENT', label: 'Restart CyberShark Agent', defaultTarget: '001', targetType: 'ENDPOINT' },
  { id: 'RUN_FIM_SCAN', label: 'Trigger Live FIM Scan', defaultTarget: '001', targetType: 'ENDPOINT' },
] as const;

export const PlaybooksPage: React.FC = () => {
  const queryClient = useQueryClient();
  const { hasPermission } = useAuthStore();
  const [expandedId, setExpandedId] = useState<string | null>('PB-002');
  const [actionType, setActionType] = useState<string>('BLOCK_IP');
  const [targetEntity, setTargetEntity] = useState<string>('198.51.100.24');
  const [agentId, setAgentId] = useState<string>('001');
  const [incidentId, setIncidentId] = useState<string>('');
  const [ttlSeconds, setTtlSeconds] = useState<number>(600);
  const [dryRunResult, setDryRunResult] = useState<SoarDryRunPreview | null>(null);
  const [queuedMessage, setQueuedMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyMode, setBusyMode] = useState<'dry' | 'queue' | null>(null);

  const { data: playbooks, isLoading } = useQuery({
    queryKey: ['playbooks-list'],
    queryFn: soarApi.getPlaybooks,
  });

  const { data: incidentsList } = useQuery({
    queryKey: ['incidents-for-playbooks'],
    queryFn: incidentsApi.getIncidents,
    retry: false,
  });

  const handleDispatch = async (dryRun: boolean) => {
    setBusyMode(dryRun ? 'dry' : 'queue');
    setActionError(null);
    setQueuedMessage(null);
    try {
      const selected = SUPPORTED_ACTIVE_RESPONSES.find((r) => r.id === actionType);
      const res = await soarApi.createAction({
        incidentId: incidentId || incidentsList?.[0]?.id || 'INC-LIVE-PLAYBOOK',
        actionType,
        targetEntity: targetEntity.trim() || selected?.defaultTarget || '198.51.100.24',
        targetType: selected?.targetType || 'ENDPOINT',
        agentId: agentId.trim() || undefined,
        ttlSeconds: actionType === 'BLOCK_IP' ? ttlSeconds : undefined,
        dryRun,
      });
      if ('dryRun' in res && res.dryRun) {
        setDryRunResult(res);
      } else {
        setDryRunResult(null);
        setQueuedMessage(
          `Queued approval request ${(res as any).id || ''} for ${actionType}. Open AI-SOAR to approve & dispatch.`
        );
        queryClient.invalidateQueries({ queryKey: ['soar-actions'] });
      }
    } catch (err: any) {
      setActionError(
        String(err?.response?.data?.detail || err?.message || 'SOAR playbook dispatch failed')
      );
    } finally {
      setBusyMode(null);
    }
  };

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

      {/* Interactive Active Response Simulator & Queuer */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-4 space-y-3 font-mono text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
          <div className="flex items-center gap-2 text-cyan-300 font-bold">
            <Zap className="w-4 h-4 text-amber-400" />
            <span>ACTIVE RESPONSE EXECUTION & DRY-RUN SIMULATOR</span>
          </div>
          <Link to="/ai-soar" className="text-cyan-400 hover:underline text-[11px]">
            Open Approval Queue →
          </Link>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-5 gap-2.5">
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">Response Action</label>
            <select
              value={actionType}
              onChange={(e) => {
                setActionType(e.target.value);
                const found = SUPPORTED_ACTIVE_RESPONSES.find((r) => r.id === e.target.value);
                if (found) setTargetEntity(found.defaultTarget);
              }}
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            >
              {SUPPORTED_ACTIVE_RESPONSES.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">Target IP / Host</label>
            <input
              value={targetEntity}
              onChange={(e) => setTargetEntity(e.target.value)}
              placeholder="e.g. 198.51.100.24"
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            />
          </div>
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">Agent ID</label>
            <input
              value={agentId}
              onChange={(e) => setAgentId(e.target.value)}
              placeholder="e.g. 001"
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            />
          </div>
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">Incident Context</label>
            <select
              value={incidentId}
              onChange={(e) => setIncidentId(e.target.value)}
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            >
              <option value="">Default Incident Scope</option>
              {(incidentsList || []).map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.id} — {inc.title.slice(0, 26)}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="text-[10px] text-slate-400 block mb-1 uppercase">
              {actionType === 'BLOCK_IP' ? 'Block TTL (sec)' : 'Action Controls'}
            </label>
            <input
              type="number"
              disabled={actionType !== 'BLOCK_IP'}
              value={ttlSeconds}
              onChange={(e) => setTtlSeconds(Number(e.target.value) || 600)}
              className="w-full bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200 disabled:opacity-40"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 pt-1">
          <Button
            variant="secondary"
            size="xs"
            isLoading={busyMode === 'dry'}
            onClick={() => handleDispatch(true)}
            leftIcon={<Terminal className="w-3.5 h-3.5" />}
          >
            Preview Dry-Run Command
          </Button>
          <Button
            variant="primary"
            size="xs"
            isLoading={busyMode === 'queue'}
            onClick={() => handleDispatch(false)}
            leftIcon={<PlayCircle className="w-3.5 h-3.5" />}
          >
            Queue Response for L3 Approval
          </Button>
        </div>

        {actionError && (
          <div className="p-2.5 bg-red-950/60 border border-red-800 rounded text-red-200 text-[11px]">
            {actionError}
          </div>
        )}

        {queuedMessage && (
          <div className="p-2.5 bg-emerald-950/40 border border-emerald-800/70 rounded text-emerald-200 text-[11px] flex items-center justify-between gap-2">
            <span>{queuedMessage}</span>
            <Link to="/ai-soar" className="text-cyan-300 hover:underline font-bold">
              Approve in AI-SOAR →
            </Link>
          </div>
        )}

        {dryRunResult && (
          <div className="p-3 bg-[#080d17] border border-cyan-800/70 rounded space-y-1 text-[11px]">
            <div className="text-cyan-300 font-bold">
              DRY-RUN PREVIEW (executed=false): {dryRunResult.command} {dryRunResult.arguments.join(' ')}
            </div>
            <div className="text-slate-300">
              Target Agent IDs: <strong>{dryRunResult.targetAgentIds.join(', ') || 'None matched'}</strong> · Mode:{' '}
              <strong>{dryRunResult.dispatchMode}</strong>
            </div>
            <div className="text-indigo-300">Expected Rollback: {dryRunResult.expectedRollback}</div>
          </div>
        )}
      </div>

      {/* Interactive Manual / AI-Assisted / Auto Playbook Workbench (B13-B15) */}
      <PlaybookExecutionWorkbench defaultIncidentId={incidentsList?.[0]?.id || 'INC-LIVE-SOAR'} />

      {/* Phase 2 SOAR Emergency Kill-Switch, Visual DAG Designer & Outcome Verifier */}
      <SoarPlaybookDesignerPanel
        canApprove={hasPermission('SOAR_APPROVE_ACTION')}
        canManagePolicies={hasPermission('MANAGE_POLICIES')}
      />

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
