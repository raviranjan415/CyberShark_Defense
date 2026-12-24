import CollectionHealth from './CollectionHealth';
import React, { useState, useEffect } from 'react';
import { apiClient } from '../../services/api/client';
import { useAuthStore } from '../../store/authStore';
import {
  engineApi,
  EngineOverviewResponse,
  OnboardingCommandsResponse,
} from '../../services/api/engine';
import {
  Radio,
  Plus,
  RefreshCw,
  Copy,
  Check,
  Terminal,
  KeyRound,
  Activity,
  Server,
  AlertTriangle,
  RotateCw,
  Trash2,
  Tags,
} from 'lucide-react';

interface ForwarderSummary {
  totalForwarders: number;
  authenticatedDevices: number;
  connectedDevices: number;
  telemetryActiveDevices: number;
  disconnectedDevices: number;
  unhealthyDevices: number;
  authFailedDevices: number;
  revokedDevices: number;
  averageBufferUtilization: number;
  historicalEventsDelivered: number;
  liveEps: number;
}

const STATUS_BADGE_STYLES: Record<string, string> = {
  TELEMETRY_ACTIVE: 'bg-emerald-950 text-emerald-300 border border-emerald-700',
  CONNECTED: 'bg-emerald-950 text-emerald-300 border border-emerald-800',
  ACTIVE: 'bg-emerald-950 text-emerald-300 border border-emerald-800',
  ENROLLED: 'bg-cyan-950 text-cyan-300 border border-cyan-800',
  CONNECTING: 'bg-sky-950 text-sky-300 border border-sky-800',
  PENDING_ENROLLMENT: 'bg-slate-900 text-slate-300 border border-slate-700',
  DISCONNECTED: 'bg-amber-950 text-amber-300 border border-amber-800',
  SUSPENDED: 'bg-yellow-950 text-yellow-300 border border-yellow-800',
  UNHEALTHY: 'bg-orange-950 text-orange-300 border border-orange-800',
  AUTHENTICATION_FAILED: 'bg-rose-950 text-rose-300 border border-rose-800',
  REVOKED: 'bg-red-950 text-red-300 border border-red-800',
};

export const ForwardersManagementPage: React.FC = () => {
  const [rotated,setRotated] = useState<{id:string; secret:string} | null>(null);
  useEffect(()=>{
    if (!rotated) return;
    const timer=window.setTimeout(()=>setRotated(null),90000);
    return ()=>window.clearTimeout(timer);
  },[rotated]);
  const { hasPermission } = useAuthStore();
  const [diagnosticId,setDiagnosticId] = useState('');
  const [reconcileData, setReconcileData] = useState<any | null>(null);
  const [reconcileError, setReconcileError] = useState('');
  useEffect(() => {
    if (!diagnosticId) {
      setReconcileData(null);
      setReconcileError('');
      return;
    }
    let cancelled = false;
    engineApi
      .reconcileForwarder(diagnosticId)
      .then((res) => {
        if (!cancelled) {
          setReconcileData(res);
          setReconcileError('');
        }
      })
      .catch((err: any) => {
        if (!cancelled) {
          setReconcileData(null);
          setReconcileError(String(err?.response?.data?.detail || err?.message || 'Reconciliation unavailable'));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [diagnosticId]);
  const [quarantine,setQuarantine] = useState<any[] | null>(null);
  const [quarantineError,setQuarantineError] = useState('');
  const [forwarders, setForwarders] = useState<any[]>([]);
  const [summary, setSummary] = useState<ForwarderSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [enrollModalOpen, setEnrollModalOpen] = useState(false);
  const [enrollData, setEnrollData] = useState<any>(null);
  const [copiedBash, setCopiedBash] = useState(false);
  const [copiedPs, setCopiedPs] = useState(false);
  const [copiedFw, setCopiedFw] = useState(false);
  const [copiedEnginePs, setCopiedEnginePs] = useState(false);
  const [copiedEngineBash, setCopiedEngineBash] = useState(false);
  const [targetScope, setTargetScope] = useState<'lan' | 'local'>('lan');
  const [selectedServerUrl, setSelectedServerUrl] = useState<string>('');
  const [showTroubleshooting, setShowTroubleshooting] = useState(false);

  // CyberShark Engine Agent Overview & Onboarding state
  const [engineOverview, setEngineOverview] = useState<EngineOverviewResponse | null>(null);
  const [engineLoading, setEngineLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [groupFilter, setGroupFilter] = useState<string>('all');
  const [agentSearch, setAgentSearch] = useState<string>('');
  const [enrollTab, setEnrollTab] = useState<'GATEWAY' | 'AGENT'>('GATEWAY');
  const [onboardingCmds, setOnboardingCmds] = useState<OnboardingCommandsResponse | null>(null);
  const [onboardGroup, setOnboardGroup] = useState<string>('default');
  const [onboardAgentName, setOnboardAgentName] = useState<string>('');

  const fetchEngineOverview = async (
    stOverride?: string,
    grpOverride?: string,
    qOverride?: string
  ) => {
    setEngineLoading(true);
    try {
      const st = stOverride ?? statusFilter;
      const grp = grpOverride ?? groupFilter;
      const q = qOverride ?? agentSearch;
      const data = await engineApi.getOverview({
        status_filter: st !== 'all' ? st : undefined,
        group: grp !== 'all' ? grp : undefined,
        search: q.trim() || undefined,
      });
      setEngineOverview(data);
    } catch (e: any) {
      setEngineOverview({
        orgId: 'default-org',
        engine_connected: false,
        engine_error: String(e?.response?.data?.detail || e?.message || 'CyberShark Engine overview unavailable'),
        summary: { active: 0, disconnected: 0, pending: 0, never_connected: 0, total: 0 },
        agents: [],
        groups: [],
      });
    } finally {
      setEngineLoading(false);
    }
  };

  const fetchOnboardingCommands = async (grp?: string, agName?: string) => {
    try {
      const cmds = await engineApi.getOnboardingCommands({
        group: (grp ?? onboardGroup) || 'default',
        agentName: (agName ?? onboardAgentName).trim() || undefined,
      });
      setOnboardingCmds(cmds);
    } catch {
      // Non-fatal if token modal only is used
    }
  };

  const fetchForwarders = async (silent: boolean | React.MouseEvent = false) => {
    if(silent!==true) setLoading(true);
    try {
      const [listRes, summaryRes] = await Promise.all([
        apiClient.get('/forwarders'),
        apiClient.get('/forwarders/summary'),
      ]);
      setForwarders(Array.isArray(listRes.data) ? listRes.data : []);
      setSummary(summaryRes.data || null);
      setErrorMsg(null);
    } catch (e: any) {
      const detail = e?.response?.data?.detail || e?.message || 'Failed to load forwarders from gateway';
      setErrorMsg(String(detail));
    } finally {
      setLoading(false);
    }
    fetchEngineOverview();
  };

  useEffect(() => {
    fetchForwarders();
    const timer=window.setInterval(()=>{if(!document.hidden) fetchForwarders(true);},30000);
    return ()=>window.clearInterval(timer);
  }, []);

  const handleEngineRestart = async (agentId: string) => {
    try {
      const res = await engineApi.restartAgent(agentId);
      setActionMsg(
        res.restarted
          ? `Restart signal dispatched to CyberShark Forwarder ${agentId}.`
          : `Restart failed for ${agentId}: ${res.engine_error || 'CyberShark Engine offline'}`
      );
      await fetchEngineOverview();
    } catch (e: any) {
      setActionMsg(`Failed to restart forwarder ${agentId}: ${e?.response?.data?.detail || e?.message}`);
    }
  };

  const handleEngineDelete = async (agentId: string) => {
    if (!confirm(`Remove CyberShark Engine agent ${agentId}?`)) return;
    try {
      const res = await engineApi.deleteAgent(agentId);
      setActionMsg(
        res.deleted
          ? `Removed CyberShark Engine agent ${agentId}.`
          : `Delete failed for ${agentId}: ${res.engine_error || 'Error'}`
      );
      await fetchForwarders();
    } catch (e: any) {
      setActionMsg(`Failed to remove agent ${agentId}: ${e?.response?.data?.detail || e?.message}`);
    }
  };

  const handleAssignGroup = async (agentId: string) => {
    const grp = window.prompt(`Assign group name to agent ${agentId}:`, 'default');
    if (!grp || !grp.trim()) return;
    try {
      const res = await engineApi.assignGroup(agentId, grp.trim());
      setActionMsg(
        res.assigned
          ? `Assigned agent ${agentId} to group '${grp.trim()}'.`
          : `Group assignment failed: ${res.engine_error || 'CyberShark Engine offline'}`
      );
      await fetchEngineOverview();
    } catch (e: any) {
      setActionMsg(`Group assign failed: ${e?.response?.data?.detail || e?.message}`);
    }
  };

  const handleRemoveGroup = async (agentId: string, grp: string) => {
    try {
      const res = await engineApi.removeGroup(agentId, grp);
      setActionMsg(
        res.removed
          ? `Removed agent ${agentId} from group '${grp}'.`
          : `Group removal failed: ${res.engine_error || 'CyberShark Engine offline'}`
      );
      await fetchEngineOverview();
    } catch (e: any) {
      setActionMsg(`Group remove failed: ${e?.response?.data?.detail || e?.message}`);
    }
  };

  const handleGenerateToken = async (scopeOverride?: 'lan' | 'local', serverUrlOverride?: string) => {
    const scopeToUse = scopeOverride ?? targetScope;
    const payload: Record<string, string> = { targetScope: scopeToUse };
    if (serverUrlOverride) {
      payload.serverUrl = serverUrlOverride;
    }
    try {
      const res = await apiClient.post('/forwarders/generate-token', payload);
      setEnrollData(res.data);
      setTargetScope((res.data?.targetScope === 'local' ? 'local' : 'lan'));
      setSelectedServerUrl(res.data?.serverUrl || '');
      setEnrollModalOpen(true);
    } catch (e) {
      setActionMsg('Failed to generate enrollment token');
    }
  };

  const handleRevoke = async (fwdId: string) => {
    if (!confirm(`Are you sure you want to permanently revoke forwarder credentials for ${fwdId}?`)) return;
    try {
      await apiClient.post(`/forwarders/${fwdId}/revoke`);
      setActionMsg(`Revoked forwarder ${fwdId} and invalidated its credentials.`);
      await fetchForwarders();
    } catch (e) {
      setActionMsg(`Failed to revoke forwarder ${fwdId}`);
    }
  };

  const handlePause = async (id: string, paused: boolean) => {
    const action=paused?'Resume':'Suspend';
    if (!window.confirm(action+' log delivery for '+id+'? Existing records will be preserved.')) return;
    try {
      await apiClient.post('/forwarders/'+id+(paused?'/unsuspend':'/suspend'));
      setActionMsg(paused?'Access restored. Waiting for the next heartbeat.':'Delivery suspended. Existing records retained.');
      await fetchForwarders();
    } catch {
      setActionMsg('Could not change delivery status for '+id+'. Refresh to check current access.');
    }
  };

  const handleRotateToken = async (fwdId: string) => {
    if (!window.confirm('Rotate credentials for '+fwdId+'? The existing credential will stop working immediately. Be ready to update the device.')) return;
    try {
      const res = await apiClient.post(`/forwarders/${fwdId}/rotate-token`);
      setRotated({id:fwdId,secret:res.data.secretToken});
      await fetchForwarders();
    } catch (e) {
      setActionMsg(`Failed to rotate token for ${fwdId}`);
    }
  };

  const handleTestConnection = async (fwdId: string) => {
    try {
      const res = await apiClient.post(`/forwarders/${fwdId}/test-connection`);
      const st = res.data?.status || 'UNKNOWN';
      setActionMsg(`Connection check for ${fwdId}: ${st} (connected=${Boolean(res.data?.connected)})`);
      await fetchForwarders();
    } catch (e) {
      setActionMsg(`Connection check failed for ${fwdId}`);
    }
  };

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono text-xs">
      {rotated && <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
        <section role="dialog" aria-modal="true" className="max-w-lg rounded-lg p-5 bg-[#0c1422] border border-slate-700 space-y-4">
          <h2 className="font-bold">New device credential · {rotated.id}</h2>
          <p>Save this credential securely. This window closes in 90 seconds. Stop the agent, replace secret_token in its protected forwarder_state.json and restart it.</p>
          <input readOnly aria-label="New device secret" className="p-2 w-full bg-slate-900" value={rotated.secret} onFocus={e=>e.target.select()}/>
          <button className="text-cyan-300" onClick={()=>setRotated(null)}>Close and clear</button>
        </section></div>}
      {diagnosticId && (() => {
        const f = forwarders.find(x=>x.id===diagnosticId);
        if (!f) return null;
        return <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
          <section className="bg-[#0c1422] border border-slate-700 rounded-xl p-5 w-full max-w-3xl max-h-[85vh] overflow-auto space-y-4">
            <div className="flex justify-between items-center"><h2 className="text-lg font-bold">{f.hostname} · Source diagnostics</h2><button className="text-cyan-300" onClick={()=>setDiagnosticId('')}>Close</button></div>
            <p>Server-confirmed {f.eventsDelivered ?? 0} · queued {f.pendingEvents ?? 0} · failure/quarantine {f.eventsFailed ?? 0}</p>
            <h3 className="font-bold text-slate-300">Sources observed since agent start</h3>
            {Object.entries(f.collectorStatus?.sourceStats || {}).map(([name,stat]:[string,any]) => <div key={name} className="flex justify-between border-b border-slate-800 py-2 gap-2"><span>{name}</span><span>{stat.count} collected · {stat.last ? new Date(stat.last).toLocaleString() : '—'}</span></div>)}
            {!Object.keys(f.collectorStatus?.sourceStats || {}).length && <p className="text-amber-300">No source events reported yet. Verify collector access and source configuration.</p>}
            <details><summary className="cursor-pointer text-cyan-300">Detailed collector health</summary><pre className="whitespace-pre-wrap break-all text-slate-400 max-h-64 overflow-auto">{JSON.stringify(f.collectorStatus || {},null,2)}</pre></details>
            {hasPermission('MANAGE_FORWARDERS') && hasPermission('VIEW_EVENTS') && <button className="rounded border border-cyan-800 px-3 py-2 text-cyan-200" onClick={async()=>{
              try {setQuarantineError(''); setQuarantine((await apiClient.get('/forwarders/'+diagnosticId+'/delivery-quarantine')).data)}
              catch {setQuarantineError('Could not load quarantine. Check access and server.')}
            }}>Load durable quarantine</button>}
            {quarantineError && <p className="text-amber-300">{quarantineError}</p>}
            {quarantine && <div className="space-y-2">{quarantine.length===0 && <p>No quarantined v2 events.</p>}{quarantine.map(r=><details key={r.eventId} className="border border-slate-800 rounded p-2"><summary className="cursor-pointer">{r.sourceId} · {r.reason}</summary><pre className="whitespace-pre-wrap break-all max-h-48 overflow-auto">{JSON.stringify(r.payload,null,2)}</pre></details>)}</div>}
            <div className="border-t border-slate-800 pt-3 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="font-bold text-slate-200">Pipeline Timestamps &amp; Counter Reconciliation</h3>
                {reconcileData?.healthState && (
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-950 border border-cyan-800 text-cyan-300">
                    State: {reconcileData.healthState}
                  </span>
                )}
              </div>
              {reconcileError && <p className="text-amber-300 text-[11px]">{reconcileError}</p>}
              {reconcileData && (
                <div className="space-y-2">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[10px]">
                    {Object.entries(reconcileData.timestamps || {}).map(([k, v]) => (
                      <div key={k} className="p-2 bg-[#070b14] border border-[#16223b] rounded">
                        <span className="text-slate-500 block truncate">{k}</span>
                        <span className="text-slate-200 font-bold">
                          {v ? new Date(String(v)).toLocaleString() : 'Never'}
                        </span>
                      </div>
                    ))}
                  </div>
                  <div className="grid grid-cols-3 sm:grid-cols-6 gap-2 text-[10px]">
                    {Object.entries(reconcileData.counters || {}).map(([ck, cv]) => (
                      <div key={ck} className="p-2 bg-[#070b14] border border-[#16223b] rounded">
                        <span className="text-slate-500 block truncate">{ck}</span>
                        <span className={`font-bold ${ck === 'missingEvents' && Number(cv) > 0 ? 'text-red-400' : 'text-emerald-300'}`}>
                          {String(cv ?? 0)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </section>
        </div>
      })()}
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <Radio className="w-5 h-5 text-cyan-400" />
              FORWARDER MANAGEMENT CENTER
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 border border-cyan-800 text-cyan-300">
              FLEET TELEMETRY
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Check log coverage, delivery queues and device access.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchForwarders}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-[#0c1220] hover:bg-[#121b2f] border border-[#1e2d47] rounded text-slate-300 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading || engineLoading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh Fleet</span>
          </button>
          <button
            onClick={() => {
              setEnrollTab('AGENT');
              setEnrollModalOpen(true);
              fetchOnboardingCommands();
            }}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-[#0c1220] hover:bg-[#16223b] border border-cyan-800/80 text-cyan-300 rounded font-bold transition-colors"
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>CyberShark Forwarder CLI</span>
          </button>
          <button
            onClick={() => {
              setEnrollTab('GATEWAY');
              handleGenerateToken();
            }}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold shadow-sm transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Generate Enrollment Token</span>
          </button>
        </div>
      </div>

      {engineOverview && !engineOverview.engine_connected && (
        <div className="px-3 py-2 bg-amber-950/40 border border-amber-800/70 rounded text-amber-200 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              <strong>External engine offline.</strong> {engineOverview.engine_error?.includes('not configured') ? 'Configure the optional integration to manage external agents.' : engineOverview.engine_error} The gateway can still receive logs.
            </span>
          </div>
          <button onClick={() => fetchEngineOverview()} className="underline text-amber-300 hover:text-white shrink-0">
            Retry
          </button>
        </div>
      )}

      {errorMsg && (
        <div className="px-3 py-2 bg-red-950/60 border border-red-800 rounded text-red-200 flex items-center justify-between">
          <span>API Error: {errorMsg}</span>
          <button onClick={fetchForwarders} className="underline text-red-300 hover:text-white ml-4">Retry</button>
        </div>
      )}

      {actionMsg && (
        <div className="px-3 py-2 bg-[#0c1220] border border-cyan-800/70 rounded text-cyan-200 flex items-center justify-between">
          <span>{actionMsg}</span>
          <button onClick={() => setActionMsg(null)} className="text-slate-400 hover:text-white ml-4">✕</button>
        </div>
      )}

      {/* Fleet Overview Cards (Authoritative Backend Summary) */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">TOTAL FORWARDERS</span>
          <span className="text-2xl font-bold text-white mt-1 block">
            {summary?.totalForwarders ?? forwarders.length}
          </span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">CONNECTED DEVICES</span>
          <span className="text-2xl font-bold text-cyan-300 mt-1 block">
            {summary?.connectedDevices ?? 0}
          </span>
          <span className="text-[10px] text-slate-500 mt-0.5 block">
            Recent delivery incl. snapshots · {summary?.telemetryActiveDevices ?? 0}
          </span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">AVG BUFFER UTILIZATION</span>
          <span className="text-2xl font-bold text-cyan-400 mt-1 block">
            {(summary?.averageBufferUtilization ?? 0).toFixed(1)}%
          </span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">HISTORICAL EVENTS DELIVERED</span>
          <span className="text-2xl font-bold text-indigo-300 mt-1 block">
            {(summary?.historicalEventsDelivered ?? 0).toLocaleString()}
          </span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">LIVE EPS</span>
          <span className="text-2xl font-bold text-cyan-300 mt-1 block">
            {(summary?.liveEps ?? 0).toFixed(2)}
          </span>
        </div>
      </div>

      {hasPermission('MANAGE_FORWARDERS') && <CollectionHealth />}
      {/* Fleet Table */}
      <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
        <div className="p-3 border-b border-[#182235] flex items-center justify-between">
          <span className="font-bold text-slate-100">REGISTERED ENDPOINT FORWARDERS</span>
          <span className="text-[10px] text-slate-400">
            Authenticated: {summary?.authenticatedDevices ?? 0} • Revoked: {summary?.revokedDevices ?? 0}
          </span>
        </div>

        <div className="overflow-x-auto">
          {forwarders.length === 0 ? (
            <div className="p-8 text-center text-slate-400">
              No endpoint forwarders are currently enrolled. Generate an enrollment token to register a genuine device.
            </div>
          ) : (
            <table className="w-full text-left">
              <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                <tr>
                  <th className="py-2.5 px-3">Hostname & ID</th>
                  <th className="py-2.5 px-3">Operating System</th>
                  <th className="py-2.5 px-3">IP Address</th>
                  <th className="py-2.5 px-3">Version</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Buffer Queue</th>
                  <th className="py-2.5 px-3">Historical Delivered</th>
                  <th className="py-2.5 px-3">Last Heartbeat</th>
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]">
                {forwarders.map((f) => {
                  const statusStr = String(f.status || 'UNKNOWN').toUpperCase();
                  const isRevoked = statusStr === 'REVOKED';
                  const badgeStyle = STATUS_BADGE_STYLES[statusStr] || 'bg-slate-900 text-slate-300 border border-slate-700';
                  return (
                    <tr key={f.id} className="hover:bg-[#121b2f] transition-colors">
                      <td className="py-2.5 px-3">
                        <div className="font-bold text-slate-200">{f.hostname}</div>
                        <div className="text-[10px] text-cyan-400">{f.id}</div>
                        <button className="text-[11px] text-cyan-300 underline" onClick={()=>{setDiagnosticId(f.id);setQuarantine(null);setQuarantineError('')}}>Source diagnostics</button>
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{f.osType}</td>
                      <td className="py-2.5 px-3 text-slate-400">{f.ipAddress}</td>
                      <td className="py-2.5 px-3 text-slate-400">v{f.version}</td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${badgeStyle}`}>
                          {statusStr}
                        </span>
                        {f.lastError && (
                          <div
                            className={`text-[10px] mt-0.5 max-w-[240px] truncate ${
                              statusStr === 'TELEMETRY_ACTIVE' || statusStr === 'CONNECTED'
                                ? 'text-amber-400'
                                : 'text-rose-400'
                            }`}
                            title={f.lastError}
                          >
                            {f.lastError}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-3">
                        <span className="text-cyan-400 font-bold">{(f.bufferUtilization ?? 0).toFixed(1)}%</span>
                        <div className="text-[10px] text-slate-500">
                          Buffered: {(f.pendingEvents ?? f.eventsBuffered ?? 0).toLocaleString()}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-200 font-bold">
                        <div>{(f.eventsDelivered ?? 0).toLocaleString()}</div>
                        <div className="text-[10px] text-slate-500 font-normal">
                          Collected: {(f.eventsCollected ?? 0).toLocaleString()} • {f.lastEventIndexedAt ? `Last: ${new Date(f.lastEventIndexedAt).toLocaleString()}` : 'No indexed events'}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-400">
                        {f.lastHeartbeat ? new Date(f.lastHeartbeat).toLocaleString() : 'Never'}
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        {!f.id.startsWith('FWD-') ? <span>External agent</span> : !isRevoked ? (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              onClick={() => handleTestConnection(f.id)}
                              title="Verify connection health"
                              className="px-2 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-300 transition-colors inline-flex items-center gap-1"
                            >
                              <Activity className="w-3 h-3 text-cyan-400" />
                              <span>Test</span>
                            </button>
                            <button
                              disabled={statusStr==='SUSPENDED'}
                              onClick={() => handleRotateToken(f.id)}
                              title="Rotate secret token"
                              className="px-2 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-300 transition-colors inline-flex items-center gap-1"
                            >
                              <KeyRound className="w-3 h-3 text-amber-400" />
                              <span>Rotate</span>
                            </button>
                            <button className="px-2 py-1 rounded border border-slate-700 text-cyan-200"
                              onClick={()=>handlePause(f.id,statusStr==='SUSPENDED')}>
                              {statusStr==='SUSPENDED'?'Resume':'Suspend'}
                            </button>
                            <button
                              onClick={() => handleRevoke(f.id)}
                              className="px-2.5 py-1 bg-red-950/60 hover:bg-red-900 border border-red-800/80 rounded text-red-300 transition-colors"
                            >
                              Revoke
                            </button>
                          </div>
                        ) : (
                          <span
                            className="text-slate-500"
                            title={f.revokedAt ? `Revoked at ${f.revokedAt}` : 'Revoked'}
                          >
                            Revoked
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* CyberShark Engine Agent Lifecycle & Group Operations */}
      <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
        <div className="p-3 border-b border-[#182235] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-cyan-400" />
            <span className="font-bold text-slate-100">CYBERSHARK ENGINE ENDPOINT AGENTS</span>
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                engineOverview?.engine_connected
                  ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                  : 'bg-amber-950 text-amber-300 border-amber-800'
              }`}
            >
              {engineOverview?.engine_connected ? 'ENGINE CONNECTED' : 'ENGINE OFFLINE'}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span className="px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/70 text-emerald-300">
              Active: {engineOverview?.summary?.active ?? 0}
            </span>
            <span className="px-2 py-0.5 rounded bg-amber-950/60 border border-amber-800/70 text-amber-300">
              Disconnected: {engineOverview?.summary?.disconnected ?? 0}
            </span>
            <span className="px-2 py-0.5 rounded bg-sky-950/60 border border-sky-800/70 text-sky-300">
              Pending: {engineOverview?.summary?.pending ?? 0}
            </span>
            <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300">
              Never Connected: {engineOverview?.summary?.never_connected ?? 0}
            </span>
          </div>
        </div>

        {/* Agent Filter Bar */}
        <div className="p-2.5 bg-[#080d17] border-b border-[#182235] flex flex-wrap items-center gap-2">
          <input
            value={agentSearch}
            onChange={(e) => setAgentSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && fetchEngineOverview(statusFilter, groupFilter, e.currentTarget.value)}
            placeholder="Filter agents by hostname, ID, or IP..."
            className="bg-[#0c1220] border border-[#1e2d47] rounded px-2.5 py-1 text-slate-200 min-w-[220px]"
          />
          <select
            value={statusFilter}
            onChange={(e) => {
              const v = e.target.value;
              setStatusFilter(v);
              fetchEngineOverview(v, groupFilter, agentSearch);
            }}
            className="bg-[#0c1220] border border-[#1e2d47] rounded px-2 py-1 text-slate-200"
          >
            <option value="all">All Statuses</option>
            <option value="active">Active</option>
            <option value="disconnected">Disconnected</option>
            <option value="pending">Pending</option>
            <option value="never_connected">Never Connected</option>
          </select>
          <select
            value={groupFilter}
            onChange={(e) => {
              const v = e.target.value;
              setGroupFilter(v);
              fetchEngineOverview(statusFilter, v, agentSearch);
            }}
            className="bg-[#0c1220] border border-[#1e2d47] rounded px-2 py-1 text-slate-200"
          >
            <option value="all">All Groups</option>
            {(engineOverview?.groups || []).map((g) => (
              <option key={g.name} value={g.name}>
                {g.name} ({g.count ?? 0})
              </option>
            ))}
          </select>
          <button
            onClick={() => fetchEngineOverview()}
            className="px-2.5 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-cyan-300"
          >
            Apply Filters
          </button>
        </div>

        <div className="overflow-x-auto">
          {!engineOverview?.agents || engineOverview.agents.length === 0 ? (
            <div className="p-6 text-center text-slate-500">
              {engineOverview?.engine_connected
                ? '0 CyberShark Engine agents match the selected filter.'
                : 'No live CyberShark Engine agents loaded while the engine control plane is offline.'}
            </div>
          ) : (
            <table className="w-full text-left">
              <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                <tr>
                  <th className="py-2 px-3">Agent Hostname / ID</th>
                  <th className="py-2 px-3">OS / Version</th>
                  <th className="py-2 px-3">IP Address</th>
                  <th className="py-2 px-3">Status</th>
                  <th className="py-2 px-3">Groups</th>
                  <th className="py-2 px-3">Last KeepAlive</th>
                  <th className="py-2 px-3 text-right">Engine Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]">
                {engineOverview.agents.map((ag) => {
                  const stUpper = String(ag.status || 'UNKNOWN').toUpperCase();
                  const badgeCls = STATUS_BADGE_STYLES[stUpper] || 'bg-slate-900 text-slate-300 border border-slate-700';
                  return (
                    <tr key={ag.id} className="hover:bg-[#121b2f] transition-colors">
                      <td className="py-2 px-3">
                        <div className="font-bold text-slate-200">{ag.hostname}</div>
                        <div className="text-[10px] text-cyan-400">Agent {ag.id}</div>
                      </td>
                      <td className="py-2 px-3 text-slate-300">
                        {ag.osType || 'Unknown OS'} {ag.version ? `• ${ag.version}` : ''}
                      </td>
                      <td className="py-2 px-3 text-slate-400">{ag.ipAddress || '—'}</td>
                      <td className="py-2 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${badgeCls}`}>
                          {stUpper}
                        </span>
                      </td>
                      <td className="py-2 px-3">
                        <div className="flex flex-wrap items-center gap-1">
                          {(ag.groups || []).map((grp) => (
                            <span
                              key={grp}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 bg-[#121b2f] border border-[#1e2d47] rounded text-[10px] text-cyan-300"
                            >
                              {grp}
                              <button
                                onClick={() => handleRemoveGroup(ag.id, grp)}
                                title={`Remove from ${grp}`}
                                className="text-slate-400 hover:text-red-400"
                              >
                                ×
                              </button>
                            </span>
                          ))}
                          <button
                            onClick={() => handleAssignGroup(ag.id)}
                            title="Assign group"
                            className="inline-flex items-center gap-0.5 px-1.5 py-0.5 bg-[#080d17] hover:bg-[#16223b] border border-[#1e2d47] rounded text-[10px] text-slate-300"
                          >
                            <Tags className="w-2.5 h-2.5" />+
                          </button>
                        </div>
                      </td>
                      <td className="py-2 px-3 text-slate-400">
                        {ag.lastHeartbeat ? new Date(ag.lastHeartbeat).toLocaleString() : 'Never'}
                      </td>
                      <td className="py-2 px-3 text-right space-x-1 whitespace-nowrap">
                        <button
                          onClick={() => handleEngineRestart(ag.id)}
                          className="px-2 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-cyan-300 inline-flex items-center gap-1"
                        >
                          <RotateCw className="w-3 h-3" />
                          <span>Restart</span>
                        </button>
                        <button
                          onClick={() => handleEngineDelete(ag.id)}
                          className="px-2 py-1 bg-red-950/60 hover:bg-red-900 border border-red-800/80 rounded text-red-300 inline-flex items-center gap-1"
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>Delete</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Enrollment Token Modal */}
      {enrollModalOpen && (enrollTab === 'AGENT' || enrollData) && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-2xl w-full p-4 space-y-3 font-mono text-xs shadow-2xl my-8">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
              <span className="font-bold text-white flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                FORWARDER ENROLLMENT &amp; INSTALLER CENTER
              </span>
              <div className="flex items-center gap-2">
                <div className="flex items-center bg-[#070b14] border border-[#182235] rounded p-0.5 text-[10px]">
                  <button
                    type="button"
                    onClick={() => {
                      setEnrollTab('GATEWAY');
                      if (!enrollData) handleGenerateToken();
                    }}
                    className={`px-2 py-1 rounded ${
                      enrollTab === 'GATEWAY' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    Gateway Forwarder
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setEnrollTab('AGENT');
                      fetchOnboardingCommands();
                    }}
                    className={`px-2 py-1 rounded ${
                      enrollTab === 'AGENT' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    CyberShark Endpoint Forwarder
                  </button>
                </div>
                <button onClick={() => setEnrollModalOpen(false)} className="text-slate-400 hover:text-white">✕</button>
              </div>
            </div>

            {enrollTab === 'AGENT' && (
              <div className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 p-2.5 bg-[#070b14] border border-[#16223b] rounded">
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">Agent Group</label>
                    <input
                      value={onboardGroup}
                      onChange={(e) => setOnboardGroup(e.target.value)}
                      className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-1.5 text-slate-200"
                    />
                  </div>
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">Agent Name (optional)</label>
                    <input
                      value={onboardAgentName}
                      onChange={(e) => setOnboardAgentName(e.target.value)}
                      placeholder="e.g. WIN-WORKSTATION-01"
                      className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-1.5 text-slate-200"
                    />
                  </div>
                  <div className="flex items-end">
                    <button
                      type="button"
                      onClick={() => fetchOnboardingCommands(onboardGroup, onboardAgentName)}
                      className="w-full py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
                    >
                      Refresh Commands
                    </button>
                  </div>
                </div>

                {onboardingCmds ? (
                  <>
                    <div className="text-[11px] text-slate-400">
                      Brand: <strong className="text-cyan-300">{onboardingCmds.brand}</strong> • Manager Host:{' '}
                      <strong className="text-slate-200">{onboardingCmds.managerHost}</strong> • Group:{' '}
                      <strong className="text-slate-200">{onboardingCmds.group}</strong>
                    </div>

                    <div className="space-y-1">
                      <span className="text-[10px] text-slate-400 uppercase font-bold block">
                        Windows PowerShell (CyberShark Forwarder):
                      </span>
                      <div className="relative">
                        <pre className="p-2.5 pr-9 bg-[#060a12] border border-[#182235] rounded text-slate-200 text-[10px] overflow-x-auto whitespace-pre-wrap break-all">
                          {onboardingCmds.windowsPowershell}
                        </pre>
                        <button
                          type="button"
                          onClick={() => {
                            navigator.clipboard.writeText(onboardingCmds.windowsPowershell || '');
                            setCopiedEnginePs(true);
                            setTimeout(() => setCopiedEnginePs(false), 2000);
                          }}
                          className="absolute right-2 top-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                        >
                          {copiedEnginePs ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                        </button>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <span className="text-[10px] text-slate-400 uppercase font-bold block">
                        Linux Bash (CyberShark Forwarder):
                      </span>
                      <div className="relative">
                        <pre className="p-2.5 pr-9 bg-[#060a12] border border-[#182235] rounded text-slate-200 text-[10px] overflow-x-auto whitespace-pre-wrap break-all">
                          {onboardingCmds.linuxBash}
                        </pre>
                        <button
                          type="button"
                          onClick={() => {
                            navigator.clipboard.writeText(onboardingCmds.linuxBash || '');
                            setCopiedEngineBash(true);
                            setTimeout(() => setCopiedEngineBash(false), 2000);
                          }}
                          className="absolute right-2 top-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                        >
                          {copiedEngineBash ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                        </button>
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="p-4 bg-[#070b14] border border-[#16223b] rounded text-slate-400">
                    Loading CyberShark Forwarder onboarding commands...
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
                  <button
                    onClick={() => fetchEngineOverview()}
                    className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#1a2742] text-slate-200 rounded border border-[#1e2d47]"
                  >
                    Verify Agent Check-In
                  </button>
                  <button
                    onClick={() => setEnrollModalOpen(false)}
                    className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
                  >
                    Done
                  </button>
                </div>
              </div>
            )}

            {enrollTab === 'GATEWAY' && enrollData && (
              <>
            <div className="flex items-center justify-end">
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                enrollData.installerStatus === 'INSTALLER_AVAILABLE'
                  ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                  : 'bg-red-950 text-red-300 border border-red-800'
              }`}>
                {enrollData.installerStatus || 'INSTALLER_UNAVAILABLE'}
              </span>
            </div>

            {/* Target Network Selector (Localhost vs LAN Multi-Laptop) */}
            <div className="p-2.5 bg-[#070b14] border border-[#16223b] rounded space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[10px] text-slate-400 uppercase font-bold">
                  Target Endpoint Reachability
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => handleGenerateToken('lan')}
                    className={`px-2.5 py-1 rounded text-[10px] font-bold border transition-colors ${
                      targetScope === 'lan'
                        ? 'bg-cyan-950 text-cyan-300 border-cyan-700'
                        : 'bg-[#0c1220] text-slate-400 border-[#1e2d47] hover:text-slate-200'
                    }`}
                  >
                    LAN / Remote Laptop {enrollData.primaryLanIp ? `(${enrollData.primaryLanIp})` : ''}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleGenerateToken('local')}
                    className={`px-2.5 py-1 rounded text-[10px] font-bold border transition-colors ${
                      targetScope === 'local'
                        ? 'bg-cyan-950 text-cyan-300 border-cyan-700'
                        : 'bg-[#0c1220] text-slate-400 border-[#1e2d47] hover:text-slate-200'
                    }`}
                  >
                    This PC (127.0.0.1)
                  </button>
                </div>
              </div>

              {Array.isArray(enrollData.lanCandidates) && enrollData.lanCandidates.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 text-[10px]">
                  <span className="text-slate-500">Detected Interfaces:</span>
                  <select
                    value={selectedServerUrl}
                    onChange={(e) => handleGenerateToken('lan', e.target.value)}
                    className="bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1 text-slate-200 text-[10px]"
                  >
                    {enrollData.localServerUrl && (
                      <option value={enrollData.localServerUrl}>
                        Loopback — {enrollData.localServerUrl}
                      </option>
                    )}
                    {enrollData.lanCandidates.map((c: any) => {
                      const candUrl = `http://${c.ip}:${enrollData.backendPort || 8080}`;
                      return (
                        <option key={c.ip} value={candUrl}>
                          {c.interface} ({c.isPrimary ? 'Primary LAN' : c.isVirtual ? 'Virtual Adapter' : 'LAN'}) — {candUrl}
                        </option>
                      );
                    })}
                  </select>
                </div>
              )}

              {Array.isArray(enrollData.lanGuidance) && enrollData.lanGuidance.length > 0 && (
                <div className="text-[10px] text-amber-300/90 space-y-0.5">
                  {enrollData.lanGuidance.map((g: string, idx: number) => (
                    <div key={idx}>• {g}</div>
                  ))}
                </div>
              )}

              {targetScope === 'lan' && enrollData.firewallRuleCommand && (
                <div className="relative pt-1">
                  <span className="text-[10px] text-slate-500 block mb-1">
                    Run once in elevated PowerShell on Server PC to allow friend&apos;s laptop inbound TCP {enrollData.backendPort || 8080}:
                  </span>
                  <pre className="p-2 pr-8 bg-[#060a12] border border-[#182235] rounded text-cyan-200 text-[10px] overflow-x-auto whitespace-pre-wrap break-all">
                    {enrollData.firewallRuleCommand}
                  </pre>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(enrollData.firewallRuleCommand || '');
                      setCopiedFw(true);
                      setTimeout(() => setCopiedFw(false), 2000);
                    }}
                    className="absolute right-2 bottom-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                  >
                    {copiedFw ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  </button>
                </div>
              )}
            </div>

            {/* Metadata Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 p-2.5 bg-[#070b14] border border-[#16223b] rounded text-[11px]">
              <div>
                <span className="text-[10px] text-slate-500 block">SERVER URL</span>
                <span className="text-slate-200 break-all">{enrollData.serverUrl || 'N/A'}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block">TARGET OS / ARCH</span>
                <span className="text-slate-200">Windows / Linux ({enrollData.architecture || 'x64'})</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block">VERSION</span>
                <span className="text-cyan-300">v{enrollData.version || '2.2.0'}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block">TOKEN EXPIRY</span>
                <span className="text-slate-300">{enrollData.expiresAt ? new Date(enrollData.expiresAt).toLocaleString() : 'N/A'}</span>
              </div>
            </div>

            <div className="p-2.5 bg-[#070b14] border border-[#16223b] rounded space-y-1">
              <span className="text-[10px] text-slate-400 block uppercase">Single-Use Enrollment Token (Org-Bound):</span>
              <code className="text-cyan-300 font-bold text-sm block">{enrollData.enrollmentToken}</code>
              {enrollData.packageSha256 && (
                <span className="text-[10px] text-slate-500 block break-all">
                  Package SHA-256: {enrollData.packageSha256}
                </span>
              )}
            </div>

            {enrollData.installerStatus !== 'INSTALLER_AVAILABLE' ? (
              <div className="p-3 bg-red-950/40 border border-red-800 rounded text-red-200 space-y-1">
                <div className="font-bold">Installer Unavailable ({enrollData.installerStatus})</div>
                <ul className="list-disc pl-4 text-[11px]">
                  {(enrollData.diagnostics || ['Configured installer URL is unreachable or invalid.']).map((d: string, i: number) => (
                    <li key={i}>{d}</li>
                  ))}
                </ul>
              </div>
            ) : (
              <>
                {/* Windows Installation */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] text-slate-400 uppercase font-bold">
                      Windows 10/11 / Server (Explicit Download + SHA-256 Verify + Enroll):
                    </span>
                    <a
                      href={enrollData.windowsInstallerUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="text-[10px] text-cyan-400 hover:underline"
                    >
                      Download install.ps1
                    </a>
                  </div>
                  <div className="relative">
                    <pre className="p-2.5 pr-9 bg-[#060a12] border border-[#182235] rounded text-slate-300 text-[10px] overflow-x-auto whitespace-pre-wrap break-all">
                      {enrollData.installCommandWindows}
                    </pre>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(enrollData.installCommandWindows || '');
                        setCopiedPs(true);
                        setTimeout(() => setCopiedPs(false), 2000);
                      }}
                      className="absolute right-2 top-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                    >
                      {copiedPs ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>

                {/* Linux Installation */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] text-slate-400 uppercase font-bold">
                      Linux (Ubuntu / Debian / RHEL):
                    </span>
                    <a
                      href={enrollData.linuxInstallerUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="text-[10px] text-cyan-400 hover:underline"
                    >
                      Download install.sh
                    </a>
                  </div>
                  <div className="relative">
                    <pre className="p-2.5 pr-9 bg-[#060a12] border border-[#182235] rounded text-slate-300 text-[10px] overflow-x-auto whitespace-pre-wrap break-all">
                      {enrollData.installCommandLinux}
                    </pre>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(enrollData.installCommandLinux || '');
                        setCopiedBash(true);
                        setTimeout(() => setCopiedBash(false), 2000);
                      }}
                      className="absolute right-2 top-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                    >
                      {copiedBash ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>

                <div className="p-2.5 bg-[#070b14] border border-[#16223b] rounded text-[11px] text-slate-300 space-y-1">
                  <div className="font-bold text-slate-200">Post-Install Verification Steps:</div>
                  <div>1. Confirm the script prints <code className="text-emerald-300">SHA-256 package integrity verified</code> and <code className="text-emerald-300">SUCCEEDED</code>.</div>
                  <div>2. Click <strong className="text-cyan-300">Refresh Fleet</strong> below and verify the device transitions to <code className="text-emerald-300">CONNECTED</code>.</div>
                  {enrollData.packageUrl && (
                    <div>
                      3. Direct package archive:{' '}
                      <a href={enrollData.packageUrl} target="_blank" rel="noreferrer" className="text-cyan-400 hover:underline">
                        cybershark-forwarder.zip
                      </a>
                    </div>
                  )}
                </div>
              </>
            )}

            {/* Troubleshooting Accordion */}
            <div className="border-t border-[#182235] pt-2">
              <button
                onClick={() => setShowTroubleshooting((v) => !v)}
                className="text-[11px] text-cyan-400 hover:underline font-bold"
              >
                {showTroubleshooting ? '▾ Hide Installation Troubleshooting Guide' : '▸ Show Installation Troubleshooting Guide (11 Checks)'}
              </button>
              {showTroubleshooting && (
                <div className="mt-2 p-2.5 bg-[#070b14] border border-[#16223b] rounded text-[10px] text-slate-300 space-y-1 max-h-44 overflow-y-auto">
                  <div><strong>DNS Resolution Failure:</strong> Verify <code>CYBERSHARK_PUBLIC_SERVER_URL</code> resolves via <code>Resolve-DnsName</code> / <code>nslookup</code>.</div>
                  <div><strong>Server Unreachable:</strong> Confirm firewall allows TCP 8000/443 from the endpoint to the CyberShark gateway.</div>
                  <div><strong>TLS Certificate Failure:</strong> Install your internal CA root certificate into the OS trust store; never bypass TLS in production.</div>
                  <div><strong>Expired / Invalid Token:</strong> Tokens are single-use and expire in 24h; generate a fresh token above.</div>
                  <div><strong>Insufficient Permissions:</strong> Run an elevated PowerShell / <code>sudo</code> shell to register system services.</div>
                  <div><strong>Package Verification Failure:</strong> Re-download <code>cybershark-forwarder.zip</code> and compare against <code>.sha256</code>.</div>
                  <div><strong>Service Install / Start Failure:</strong> Check Python 3.10+ is on system PATH and inspect <code>Get-ScheduledTask CyberSharkForwarder</code> / <code>journalctl -u cybershark-forwarder</code>.</div>
                  <div><strong>Heartbeat / No Telemetry:</strong> Ensure Windows Event Log permissions or Linux <code>/var/log</code> read permissions and check device status is not <code>REVOKED</code>.</div>
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
              <button
                onClick={() => fetchForwarders()}
                className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#1a2742] text-slate-200 rounded border border-[#1e2d47]"
              >
                Verify Enrollment
              </button>
              <button
                onClick={() => setEnrollModalOpen(false)}
                className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
              >
                Done
              </button>
            </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
