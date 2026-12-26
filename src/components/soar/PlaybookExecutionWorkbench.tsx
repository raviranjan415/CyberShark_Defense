import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { soarApi } from '../../services/api/soar';
import { Button } from '../ui/Button';
import {
  Play,
  Pause,
  RotateCcw,
  StopCircle,
  Sparkles,
  UserCheck,
  FastForward,
  RefreshCw,
  SkipForward,
  Wrench,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';

export const PlaybookExecutionWorkbench: React.FC<{ defaultIncidentId?: string }> = ({
  defaultIncidentId = 'INC-LIVE-SOAR',
}) => {
  const qc = useQueryClient();
  const [selectedMode, setSelectedMode] = useState<'MANUAL' | 'AI_ASSISTED' | 'AUTO_EXECUTE'>('AI_ASSISTED');
  const [incidentId, setIncidentId] = useState(defaultIncidentId);
  const [targetEntity, setTargetEntity] = useState('WIN-BETA-EP01');
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [skipReason, setSkipReason] = useState('Benign maintenance confirmed');
  const [editNote, setEditNote] = useState('');
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const runsQ = useQuery({
    queryKey: ['soar-playbook-runs'],
    queryFn: soarApi.listRuns,
    retry: false,
  });

  const activeRun = (runsQ.data || []).find((r) => r.id === selectedRunId) || (runsQ.data || [])[0] || null;

  const execMut = useMutation({
    mutationFn: (fn: () => Promise<any>) => fn(),
    onSuccess: (res) => {
      if (res?.id) setSelectedRunId(res.id);
      setErrMsg(null);
      setStatusMsg(`Run ${res?.id || activeRun?.id}: status=${res?.status}, owner=${res?.ownerType}`);
      qc.invalidateQueries({ queryKey: ['soar-playbook-runs'] });
      qc.invalidateQueries({ queryKey: ['soar-actions'] });
    },
    onError: (e: any) => setErrMsg(String(e?.response?.data?.detail || e?.message || 'SOAR run operation failed')),
  });

  return (
    <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-4 space-y-4 font-mono text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#182235] pb-2">
        <div>
          <h2 className="text-sm font-bold text-cyan-300 uppercase tracking-wide">
            INTERACTIVE SOAR EXECUTION &amp; MANUAL TAKEOVER WORKBENCH
          </h2>
          <p className="text-[11px] text-slate-400">
            Supports Manual, AI-Assisted, and Automatic modes with pause, mid-flight takeover, step skip/retry, and safe rollback.
          </p>
        </div>
        <div className="flex items-center gap-1.5">
          {(['MANUAL', 'AI_ASSISTED', 'AUTO_EXECUTE'] as const).map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => setSelectedMode(m)}
              className={
                selectedMode === m
                  ? 'px-2.5 py-1 rounded bg-cyan-600 text-white font-bold'
                  : 'px-2.5 py-1 rounded bg-[#080d17] border border-[#1f2d47] text-slate-300 hover:text-white'
              }
            >
              {m.replace('_', ' ')}
            </button>
          ))}
        </div>
      </div>

      {/* Start New Run Controls */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-2 bg-[#080d17] border border-[#182235] p-3 rounded">
        <input
          aria-label="Run Incident ID"
          value={incidentId}
          onChange={(e) => setIncidentId(e.target.value)}
          placeholder="Incident ID"
          className="bg-[#0e1526] border border-[#1f2d47] rounded px-2.5 py-1.5 text-slate-200"
        />
        <input
          aria-label="Run Target Entity"
          value={targetEntity}
          onChange={(e) => setTargetEntity(e.target.value)}
          placeholder="Target Host / IP"
          className="bg-[#0e1526] border border-[#1f2d47] rounded px-2.5 py-1.5 text-slate-200"
        />
        <input
          aria-label="Manual / Skip Reason"
          value={skipReason}
          onChange={(e) => setSkipReason(e.target.value)}
          placeholder="Skip / takeover reason"
          className="bg-[#0e1526] border border-[#1f2d47] rounded px-2.5 py-1.5 text-slate-200"
        />
        <Button
          variant="primary"
          size="xs"
          isLoading={execMut.isPending}
          onClick={() =>
            execMut.mutate(() =>
              soarApi.startRun({
                playbookId: 'PB-DEFAULT',
                incidentId: incidentId.trim() || 'INC-LIVE-SOAR',
                targetEntity: targetEntity.trim() || 'WIN-BETA-EP01',
                mode: selectedMode,
              }),
            )
          }
          leftIcon={<Play className="w-3.5 h-3.5" />}
        >
          Run Playbook ({selectedMode.replace('_', ' ')})
        </Button>
      </div>

      {statusMsg && (
        <div className="p-2.5 bg-emerald-950/40 border border-emerald-800/70 rounded text-emerald-200 flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5" /> {statusMsg}
          </span>
          <button onClick={() => setStatusMsg(null)}>×</button>
        </div>
      )}
      {errMsg && (
        <div className="p-2.5 bg-rose-950/60 border border-rose-800 rounded text-rose-200 flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5">
            <AlertTriangle className="w-3.5 h-3.5" /> {errMsg}
          </span>
          <button onClick={() => setErrMsg(null)}>×</button>
        </div>
      )}

      {/* Active Run Selector & Global Run Controls (12 Required Controls) */}
      {(runsQ.data || []).length > 0 && activeRun && (
        <div className="space-y-3 border border-[#182235] bg-[#080d17] rounded p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Select Playbook Run"
                value={activeRun.id}
                onChange={(e) => setSelectedRunId(e.target.value)}
                className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
              >
                {(runsQ.data || []).map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.id} · {r.mode} · {r.status}
                  </option>
                ))}
              </select>
              <span className="px-2 py-0.5 rounded bg-indigo-950/70 border border-indigo-800 text-indigo-200">
                Status: {activeRun.status}
              </span>
              <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300">
                Owner: {activeRun.ownerType} ({activeRun.ownerActor})
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <Button size="xs" variant="secondary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.investigateManually(activeRun.id, skipReason))} leftIcon={<Wrench className="w-3 h-3" />}>
                Investigate Manually
              </Button>
              <Button size="xs" variant="secondary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.askAiOnRun(activeRun.id, activeRun.currentStepIndex))} leftIcon={<Sparkles className="w-3 h-3" />}>
                Ask AI
              </Button>
              <Button size="xs" variant="secondary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.pauseRun(activeRun.id, skipReason))} leftIcon={<Pause className="w-3 h-3" />}>
                Pause
              </Button>
              <Button size="xs" variant="secondary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.takeManualControl(activeRun.id, skipReason))} leftIcon={<UserCheck className="w-3 h-3" />}>
                Take Manual Control
              </Button>
              <Button size="xs" variant="secondary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.resumeRun(activeRun.id, 'Resume automation'))} leftIcon={<FastForward className="w-3 h-3" />}>
                Resume
              </Button>
              <Button size="xs" variant="primary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.resumeRun(activeRun.id, 'Automate remaining steps'))} leftIcon={<FastForward className="w-3 h-3" />}>
                Automate Remaining Steps
              </Button>
              <Button size="xs" variant="secondary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.rollbackRun(activeRun.id))} leftIcon={<RotateCcw className="w-3 h-3" />}>
                Rollback
              </Button>
              <Button size="xs" variant="danger" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.stopRun(activeRun.id, skipReason))} leftIcon={<StopCircle className="w-3 h-3" />}>
                Stop
              </Button>
            </div>
          </div>

          {/* Step Pipeline */}
          <div className="space-y-2">
            {(activeRun.steps || []).map((st: any) => {
              const aiSug = activeRun.aiSuggestions?.[String(st.stepIndex)];
              return (
                <div key={st.id} className="p-2.5 bg-[#0c121e] border border-[#1f2d47] rounded space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="text-cyan-400 font-bold mr-2">[{st.stepIndex + 1}]</span>
                      <span className="text-slate-100 font-semibold">{st.title}</span>
                      <span className="ml-2 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] text-amber-300">
                        {st.status}
                      </span>
                      {st.compensationStatus && st.compensationStatus !== 'NONE' && (
                        <span className="ml-1.5 px-1.5 py-0.5 rounded bg-purple-950/60 border border-purple-700 text-[10px] text-purple-200">
                          Compensation: {st.compensationStatus}
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button size="xs" variant="secondary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.runStep(activeRun.id, st.stepIndex, editNote || undefined))} leftIcon={<Play className="w-3 h-3" />}>
                        Run This Step
                      </Button>
                      <Button size="xs" variant="secondary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.skipStep(activeRun.id, st.stepIndex, skipReason || 'Skipped by analyst'))} leftIcon={<SkipForward className="w-3 h-3" />}>
                        Skip with Reason
                      </Button>
                      {st.status === 'FAILED' && (
                        <Button size="xs" variant="secondary" isLoading={execMut.isPending} onClick={() => execMut.mutate(() => soarApi.retryStep(activeRun.id, st.stepIndex))} leftIcon={<RefreshCw className="w-3 h-3" />}>
                          Retry
                        </Button>
                      )}
                    </div>
                  </div>

                  {aiSug && (
                    <div className="p-2 bg-indigo-950/30 border border-indigo-800/60 rounded text-[11px] space-y-1.5">
                      <div className="text-indigo-200">
                        <strong>AI Proposal:</strong> {aiSug.recommendedAction} ({aiSug.rationale})
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <input
                          value={editNote}
                          onChange={(e) => setEditNote(e.target.value)}
                          placeholder="Optional edited guidance..."
                          className="bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1 text-slate-200 text-[11px]"
                        />
                        <Button size="xs" variant="primary" onClick={() => execMut.mutate(() => soarApi.aiDecisionOnStep(activeRun.id, st.stepIndex, 'accept'))}>
                          Accept AI
                        </Button>
                        <Button size="xs" variant="secondary" onClick={() => execMut.mutate(() => soarApi.aiDecisionOnStep(activeRun.id, st.stepIndex, 'edit', '', editNote))}>
                          Edit &amp; Apply
                        </Button>
                        <Button size="xs" variant="secondary" onClick={() => execMut.mutate(() => soarApi.aiDecisionOnStep(activeRun.id, st.stepIndex, 'reject', skipReason))}>
                          Reject AI
                        </Button>
                        <Button size="xs" variant="secondary" onClick={() => execMut.mutate(() => soarApi.aiDecisionOnStep(activeRun.id, st.stepIndex, 'skip', skipReason))}>
                          Skip Step
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {/* Ownership Transition History */}
          {activeRun.ownershipHistory?.length > 0 && (
            <div className="text-[11px] text-slate-400 border-t border-[#182235] pt-2">
              <strong className="text-slate-300">Ownership Handoff History:</strong>{' '}
              {activeRun.ownershipHistory.map((o: any, idx: number) => `${idx + 1}. ${o.ownerType}:${o.actor} (${o.reason})`).join(' → ')}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
