import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { incidentsApi } from '../../services/api/incidents';
import { Incident } from '../../types';
import { Button } from '../ui/Button';
import { CheckCircle2, GitMerge, MessageSquare, RotateCcw, ListChecks, Shield } from 'lucide-react';

const NINE_STATES = [
  'NEW',
  'ASSIGNED',
  'TRIAGED',
  'INVESTIGATING',
  'CONTAINED',
  'PENDING_APPROVAL',
  'RESOLVED',
  'REOPENED',
  'CLOSED',
] as const;

export const IncidentLifecyclePanel: React.FC<{
  incident: Incident & Record<string, any>;
  allIncidents?: Incident[];
  onUpdated: () => void;
}> = ({ incident, allIncidents, onUpdated }) => {
  const qc = useQueryClient();
  const listQ = useQuery({
    queryKey: ['incidents-list-lifecycle'],
    queryFn: incidentsApi.getIncidents,
    enabled: !allIncidents || allIncidents.length === 0,
    retry: false,
  });
  const effectiveAllIncidents = (allIncidents && allIncidents.length > 0 ? allIncidents : listQ.data) || [];
  const [priority, setPriority] = useState(incident.priority || 'P2');
  const [reopenReason, setReopenReason] = useState('');
  const [mergeTarget, setMergeTarget] = useState('');
  const [mergeReason, setMergeReason] = useState('Merged related correlated alert cluster');
  const [commentText, setCommentText] = useState('');
  const [checklistTitle, setChecklistTitle] = useState('');
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const commentsQ = useQuery({
    queryKey: ['incident-comments', incident.id],
    queryFn: () => incidentsApi.getComments(incident.id),
    retry: false,
  });

  const checklistQ = useQuery({
    queryKey: ['incident-checklist', incident.id],
    queryFn: () => incidentsApi.getChecklist(incident.id),
    retry: false,
  });

  const transitionMut = useMutation({
    mutationFn: (st: string) =>
      incidentsApi.updateIncidentStatus(
        incident.id,
        st as any,
        st === 'CLOSED' ? (incident.closureClassification || 'True Positive') : undefined
      ),
    onSuccess: () => {
      setFeedback('Workflow status updated.');
      setErrMsg(null);
      onUpdated();
    },
    onError: (e: any) => setErrMsg(String(e?.response?.data?.detail || e?.message || 'Transition failed')),
  });

  const priorityMut = useMutation({
    mutationFn: () => incidentsApi.updatePriority(incident.id, priority, 'Analyst priority update'),
    onSuccess: () => {
      setFeedback(`Priority updated to ${priority}.`);
      setErrMsg(null);
      onUpdated();
    },
    onError: (e: any) => setErrMsg(String(e?.response?.data?.detail || e?.message || 'Priority update failed')),
  });

  const reopenMut = useMutation({
    mutationFn: () => incidentsApi.reopenIncident(incident.id, reopenReason),
    onSuccess: () => {
      setReopenReason('');
      setFeedback('Incident reopened for further investigation.');
      setErrMsg(null);
      onUpdated();
    },
    onError: (e: any) => setErrMsg(String(e?.response?.data?.detail || e?.message || 'Reopen failed')),
  });

  const mergeMut = useMutation({
    mutationFn: () => incidentsApi.mergeIncidents(incident.id, [mergeTarget], mergeReason),
    onSuccess: () => {
      setMergeTarget('');
      setFeedback(`Merged ${mergeTarget} into ${incident.id}.`);
      setErrMsg(null);
      onUpdated();
    },
    onError: (e: any) => setErrMsg(String(e?.response?.data?.detail || e?.message || 'Merge failed')),
  });

  const addCommentMut = useMutation({
    mutationFn: () => incidentsApi.addComment(incident.id, commentText),
    onSuccess: () => {
      setCommentText('');
      qc.invalidateQueries({ queryKey: ['incident-comments', incident.id] });
    },
    onError: (e: any) => setErrMsg(String(e?.response?.data?.detail || e?.message || 'Comment failed')),
  });

  const checklistMut = useMutation({
    mutationFn: ({ title, completed }: { title: string; completed: boolean }) =>
      incidentsApi.updateChecklistItem(incident.id, title, completed),
    onSuccess: () => {
      setChecklistTitle('');
      qc.invalidateQueries({ queryKey: ['incident-checklist', incident.id] });
    },
    onError: (e: any) => setErrMsg(String(e?.response?.data?.detail || e?.message || 'Checklist update failed')),
  });

  const mergeable = effectiveAllIncidents.filter((i) => i.id !== incident.id && String(i.status) !== 'MERGED');
  const ownershipHistory: Array<Record<string, any>> = Array.isArray(incident.ownershipHistory)
    ? incident.ownershipHistory
    : [];

  return (
    <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-4 space-y-4 font-mono text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
        <span className="font-bold text-slate-100 uppercase tracking-wider flex items-center gap-1.5">
          <Shield className="w-4 h-4 text-cyan-400" />
          9-STATE ENTERPRISE INCIDENT LIFECYCLE, CHECKLIST & CASE MERGE
        </span>
        <span className="text-[11px] text-cyan-300">Current State: {incident.status}</span>
      </div>

      {feedback && (
        <div className="p-2 bg-emerald-950/40 border border-emerald-800/70 rounded text-emerald-200 flex justify-between">
          <span className="inline-flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5" /> {feedback}</span>
          <button onClick={() => setFeedback(null)}>×</button>
        </div>
      )}
      {errMsg && (
        <div className="p-2 bg-red-950/60 border border-red-800 rounded text-red-200 flex justify-between">
          <span>{errMsg}</span>
          <button onClick={() => setErrMsg(null)}>×</button>
        </div>
      )}

      {/* 9-State Workflow Bar */}
      <div className="flex flex-wrap gap-1.5">
        {NINE_STATES.map((st) => (
          <button
            key={st}
            onClick={() => transitionMut.mutate(st)}
            disabled={transitionMut.isPending}
            className={`px-2 py-1 rounded border text-[10px] font-bold transition-colors ${
              incident.status === st
                ? 'bg-cyan-600/30 border-cyan-500 text-cyan-200'
                : 'bg-[#080d17] border-[#1f2d47] text-slate-400 hover:text-slate-200'
            }`}
          >
            {st}
          </button>
        ))}
      </div>

      {/* Priority, Reopen, Merge Controls */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
          <div className="text-[10px] text-slate-400 uppercase font-bold">Priority Classification</div>
          <div className="flex gap-2">
            <select
              value={priority}
              onChange={(e) => setPriority(e.target.value)}
              className="flex-1 bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
            >
              {['P1', 'P2', 'P3', 'P4'].map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </select>
            <Button variant="secondary" size="xs" isLoading={priorityMut.isPending} onClick={() => priorityMut.mutate()}>
              Set
            </Button>
          </div>
        </div>

        <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
          <div className="text-[10px] text-slate-400 uppercase font-bold flex items-center gap-1">
            <RotateCcw className="w-3 h-3 text-amber-400" /> Reopen Incident
          </div>
          <div className="flex gap-2">
            <input
              value={reopenReason}
              onChange={(e) => setReopenReason(e.target.value)}
              placeholder="Reopen justification (min 4 chars)..."
              className="flex-1 bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
            />
            <Button
              variant="secondary"
              size="xs"
              disabled={reopenReason.trim().length < 4}
              isLoading={reopenMut.isPending}
              onClick={() => reopenMut.mutate()}
            >
              Reopen
            </Button>
          </div>
        </div>

        <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
          <div className="text-[10px] text-slate-400 uppercase font-bold flex items-center gap-1">
            <GitMerge className="w-3 h-3 text-indigo-400" /> Merge Duplicate Case Into This
          </div>
          <div className="flex gap-2">
            <select
              value={mergeTarget}
              onChange={(e) => setMergeTarget(e.target.value)}
              className="flex-1 bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
            >
              <option value="">Select incident...</option>
              {mergeable.map((m) => (
                <option key={m.id} value={m.id}>{m.id} — {m.title.slice(0, 24)}</option>
              ))}
            </select>
            <Button
              variant="secondary"
              size="xs"
              disabled={!mergeTarget}
              isLoading={mergeMut.isPending}
              onClick={() => mergeMut.mutate()}
            >
              Merge
            </Button>
          </div>
        </div>
      </div>

      {/* Checklist & Analyst Comments */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
          <div className="flex items-center justify-between text-slate-200 font-bold">
            <span className="flex items-center gap-1.5"><ListChecks className="w-3.5 h-3.5 text-cyan-400" /> Investigation Checklist</span>
            <span className="text-[10px] text-slate-400">
              {checklistQ.data?.completedCount ?? 0} / {checklistQ.data?.totalCount ?? 0} done
            </span>
          </div>
          <div className="space-y-1 max-h-36 overflow-auto">
            {(checklistQ.data?.items || []).map((item) => (
              <label key={item.id} className="flex items-center gap-2 text-slate-300 cursor-pointer p-1 hover:bg-[#0e1526] rounded">
                <input
                  type="checkbox"
                  checked={item.completed}
                  onChange={() => checklistMut.mutate({ title: item.title, completed: !item.completed })}
                />
                <span className={item.completed ? 'line-through text-slate-500' : ''}>{item.title}</span>
              </label>
            ))}
          </div>
          <div className="flex gap-2 pt-1">
            <input
              value={checklistTitle}
              onChange={(e) => setChecklistTitle(e.target.value)}
              placeholder="Add triage / containment checklist step..."
              className="flex-1 bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
            />
            <Button
              variant="primary"
              size="xs"
              disabled={!checklistTitle.trim()}
              onClick={() => checklistMut.mutate({ title: checklistTitle.trim(), completed: false })}
            >
              Add Step
            </Button>
          </div>
        </div>

        <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
          <div className="flex items-center justify-between text-slate-200 font-bold">
            <span className="flex items-center gap-1.5"><MessageSquare className="w-3.5 h-3.5 text-indigo-400" /> Analyst Investigation Comments</span>
            <span className="text-[10px] text-slate-400">{(commentsQ.data || []).length} entries</span>
          </div>
          <div className="space-y-1.5 max-h-36 overflow-auto">
            {(commentsQ.data || []).map((c) => (
              <div key={c.id} className="p-2 bg-[#0e1526] border border-[#182235] rounded text-[11px]">
                <div className="text-cyan-300 font-bold">{c.author} <span className="text-slate-500 font-normal">({c.authorRole || 'SOC'})</span></div>
                <div className="text-slate-200 mt-0.5">{c.body}</div>
              </div>
            ))}
          </div>
          <div className="flex gap-2 pt-1">
            <input
              value={commentText}
              onChange={(e) => setCommentText(e.target.value)}
              placeholder="Add forensic finding or handoff note..."
              className="flex-1 bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
            />
            <Button
              variant="primary"
              size="xs"
              disabled={!commentText.trim()}
              isLoading={addCommentMut.isPending}
              onClick={() => addCommentMut.mutate()}
            >
              Post
            </Button>
          </div>
        </div>
      </div>

      {ownershipHistory.length > 0 && (
        <div className="bg-[#080d17] border border-[#182235] rounded p-2.5 text-[11px] text-slate-300">
          <span className="text-slate-400 font-bold">Ownership Handoff History: </span>
          {ownershipHistory.map((h, i) => `${h.previousOwner || 'Unassigned'} → ${h.newOwner}`).join(' | ')}
        </div>
      )}
    </div>
  );
};
