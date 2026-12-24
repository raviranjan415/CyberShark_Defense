import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { soarApi } from '../../services/api/soar';
import { Button } from '../ui/Button';
import { GitBranch, ShieldAlert, Plus, Play, CheckCircle2, RefreshCw } from 'lucide-react';

export const SoarPlaybookDesignerPanel: React.FC<{ canApprove: boolean; canManagePolicies: boolean }> = ({
  canApprove,
  canManagePolicies,
}) => {
  const qc = useQueryClient();
  const [stopReason, setStopReason] = useState('SOC operator manual halt');
  const [pbName, setPbName] = useState('');
  const [pbAction, setPbAction] = useState('RUN_FIM_SCAN');
  const [pbDualApproval, setPbDualApproval] = useState(false);
  const [execIncidentId, setExecIncidentId] = useState('');
  const [execTarget, setExecTarget] = useState('DESKTOP-001');
  const [verifyActionId, setVerifyActionId] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const stopQ = useQuery({
    queryKey: ['soar-emergency-stop'],
    queryFn: soarApi.getEmergencyStop,
    retry: false,
  });

  const defsQ = useQuery({
    queryKey: ['soar-playbook-definitions'],
    queryFn: soarApi.getPlaybookDefinitions,
    retry: false,
  });

  const toggleStopMut = useMutation({
    mutationFn: (active: boolean) => soarApi.setEmergencyStop(active, stopReason),
    onSuccess: (res) => {
      setMsg(res.active ? 'SOAR EMERGENCY STOP ACTIVATED — all live containment halted.' : 'Emergency Stop cleared.');
      setErr(null);
      qc.invalidateQueries({ queryKey: ['soar-emergency-stop'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Emergency stop toggle failed')),
  });

  const createDefMut = useMutation({
    mutationFn: () =>
      soarApi.createPlaybookDefinition({
        name: pbName.trim(),
        category: 'RESPONSE',
        description: `Visual DAG workflow dispatching ${pbAction}`,
        nodes: [
          { id: 'n1', type: 'TRIGGER', label: 'Alert Trigger' },
          { id: 'n2', type: 'EVIDENCE_CAPTURE', label: 'Preserve Evidence' },
          { id: 'n3', type: 'APPROVAL_GATE', label: pbDualApproval ? 'Dual Supervisor Gate' : 'L3 Approval Gate' },
          { id: 'n4', type: 'RESPONSE_ACTION', actionType: pbAction, label: pbAction.replace(/_/g, ' ') },
          { id: 'n5', type: 'VERIFY_OUTCOME', label: 'Verify Containment' },
        ],
        edges: [
          { id: 'e1', source: 'n1', target: 'n2' },
          { id: 'e2', source: 'n2', target: 'n3' },
          { id: 'e3', source: 'n3', target: 'n4' },
          { id: 'e4', source: 'n4', target: 'n5' },
        ],
        requireSupervisorApproval: pbDualApproval,
      }),
    onSuccess: (res) => {
      setPbName('');
      setMsg(`Created DAG playbook ${res.id} (v${res.version}).`);
      setErr(null);
      qc.invalidateQueries({ queryKey: ['soar-playbook-definitions'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Playbook creation failed')),
  });

  const execDefMut = useMutation({
    mutationFn: (id: string) => soarApi.executePlaybookDefinition(id, { incidentId: execIncidentId || 'INC-MANUAL', targetEntity: execTarget }),
    onSuccess: (res) => {
      setMsg(`Queued ${res.queuedActions?.length ?? 0} approval-gated action(s) from DAG playbook ${res.playbookId}.`);
      setErr(null);
      qc.invalidateQueries({ queryKey: ['soar-actions'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Playbook execution blocked')),
  });

  const verifyMut = useMutation({
    mutationFn: () => soarApi.verifyOutcome(verifyActionId.trim()),
    onSuccess: (res) => {
      setMsg(`Outcome check for ${verifyActionId}: ${res.verificationStatus} (engine_connected=${String(res.engine_connected)})`);
      setErr(null);
      qc.invalidateQueries({ queryKey: ['soar-actions'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Verification failed')),
  });

  const isStopped = Boolean(stopQ.data?.active);

  return (
    <div className="space-y-4 font-mono text-xs">
      {/* Emergency Stop Kill Switch Banner */}
      <div className={`p-4 rounded-lg border flex flex-wrap items-center justify-between gap-3 ${
        isStopped ? 'bg-red-950/50 border-red-700 text-red-200' : 'bg-[#0c121e] border-[#1f2d47] text-slate-200'
      }`}>
        <div className="flex items-center gap-2.5">
          <ShieldAlert className={`w-5 h-5 ${isStopped ? 'text-red-400' : 'text-emerald-400'}`} />
          <div>
            <div className="font-bold uppercase">
              SOAR GLOBAL EMERGENCY KILL-SWITCH: {isStopped ? 'HALTED (LOCKED)' : 'ARMED & GOVERNED'}
            </div>
            <div className="text-[11px] text-slate-400">
              {isStopped
                ? `Halted by ${stopQ.data?.toggledBy || 'Operator'} (${stopQ.data?.reason || ''})`
                : 'Immediately freeze all live SOAR containment requests & Active Response execution across tenant.'}
            </div>
          </div>
        </div>
        {canApprove && (
          <div className="flex items-center gap-2">
            <input
              value={stopReason}
              onChange={(e) => setStopReason(e.target.value)}
              placeholder="Kill-switch reason..."
              className="bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1 text-slate-200 w-48"
            />
            <Button
              variant={isStopped ? 'secondary' : 'danger'}
              size="xs"
              isLoading={toggleStopMut.isPending}
              onClick={() => toggleStopMut.mutate(!isStopped)}
            >
              {isStopped ? 'Resume SOAR' : 'Emergency Stop'}
            </Button>
          </div>
        )}
      </div>

      {msg && (
        <div className="p-2.5 bg-emerald-950/40 border border-emerald-800/70 rounded text-emerald-200 flex justify-between">
          <span className="inline-flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5" /> {msg}</span>
          <button onClick={() => setMsg(null)}>×</button>
        </div>
      )}
      {err && (
        <div className="p-2.5 bg-red-950/60 border border-red-800 rounded text-red-200 flex justify-between">
          <span>{err}</span>
          <button onClick={() => setErr(null)}>×</button>
        </div>
      )}

      {/* Visual DAG Playbook Builder & Independent Outcome Verifier */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-bold text-slate-100 uppercase flex items-center gap-2">
            <GitBranch className="w-4 h-4 text-cyan-400" />
            VISUAL DAG WORKFLOW PLAYBOOKS ({defsQ.data?.length ?? 0})
          </div>
          <div className="flex items-center gap-2">
            <input
              value={verifyActionId}
              onChange={(e) => setVerifyActionId(e.target.value)}
              placeholder="SOAR Action ID (ACT-...)"
              className="bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1 text-slate-200 w-44"
            />
            <Button variant="secondary" size="xs" disabled={!verifyActionId.trim()} isLoading={verifyMut.isPending} onClick={() => verifyMut.mutate()} leftIcon={<RefreshCw className="w-3 h-3" />}>
              Verify Outcome
            </Button>
          </div>
        </div>

        {canManagePolicies && (
          <div className="flex flex-wrap items-center gap-2 bg-[#080d17] border border-[#182235] rounded p-3">
            <input
              value={pbName}
              onChange={(e) => setPbName(e.target.value)}
              placeholder="New DAG Playbook Name..."
              className="flex-1 min-w-[200px] bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
            />
            <select value={pbAction} onChange={(e) => setPbAction(e.target.value)} className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200">
              <option value="RUN_FIM_SCAN">RUN_FIM_SCAN</option>
              <option value="BLOCK_IP">BLOCK_IP</option>
              <option value="ISOLATE_ENDPOINT">ISOLATE_ENDPOINT</option>
              <option value="RESTART_AGENT">RESTART_AGENT</option>
            </select>
            <label className="flex items-center gap-1.5 text-slate-300">
              <input type="checkbox" checked={pbDualApproval} onChange={(e) => setPbDualApproval(e.target.checked)} />
              Dual Supervisor Approval
            </label>
            <Button variant="primary" size="xs" disabled={!pbName.trim()} isLoading={createDefMut.isPending} onClick={() => createDefMut.mutate()} leftIcon={<Plus className="w-3 h-3" />}>
              Create DAG Playbook
            </Button>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <span className="text-slate-400">Execution Context:</span>
          <input value={execIncidentId} onChange={(e) => setExecIncidentId(e.target.value)} placeholder="Incident ID (e.g. INC-...)" className="bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1 text-slate-200 w-44" />
          <input value={execTarget} onChange={(e) => setExecTarget(e.target.value)} placeholder="Target Host / IP" className="bg-[#080d17] border border-[#1f2d47] rounded px-2 py-1 text-slate-200 w-44" />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-h-96 overflow-auto">
          {(defsQ.data || []).map((pb: any) => (
            <div key={pb.id} className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-bold text-slate-100">{pb.name} <span className="text-cyan-400">v{pb.version}</span></div>
                  <div className="text-[10px] text-slate-400">{pb.category} · Gate: {pb.approvalRoleRequired}{pb.requireSupervisorApproval ? ' + Dual Supervisor' : ''}</div>
                </div>
                <Button variant="secondary" size="xs" disabled={isStopped} isLoading={execDefMut.isPending} onClick={() => execDefMut.mutate(pb.id)} leftIcon={<Play className="w-3 h-3" />}>
                  Run DAG
                </Button>
              </div>
              <div className="flex flex-wrap items-center gap-1 pt-1">
                {(pb.nodes || []).map((n: any, i: number) => (
                  <React.Fragment key={n.id || i}>
                    <span className="px-1.5 py-0.5 rounded bg-[#0e1526] border border-[#1f2d47] text-[10px] text-cyan-200">
                      {n.label || n.type}
                    </span>
                    {i < (pb.nodes?.length || 0) - 1 && <span className="text-slate-500">→</span>}
                  </React.Fragment>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
