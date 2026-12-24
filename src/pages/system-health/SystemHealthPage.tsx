import React, { useState, useEffect } from 'react';
import { systemHealthApi } from '../../services/api/engine';
import {
  Activity,
  AlertTriangle,
  RefreshCw,
  Cpu,
  Database,
  Radio,
  Server,
  Shield,
  HardDrive,
  Download,
  CheckCircle2,
} from 'lucide-react';

export const SystemHealthPage: React.FC = () => {
  const [health, setHealth] = useState<any>(null);
  const [pipeline, setPipeline] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [backups, setBackups] = useState<any[]>([]);
  const [drLoading, setDrLoading] = useState(false);
  const [rehearsalResult, setRehearsalResult] = useState<any>(null);
  const [drMsg, setDrMsg] = useState<string | null>(null);

  const fetchBackups = async () => {
    try {
      const b = await systemHealthApi.listBackups();
      setBackups(b?.backups || []);
    } catch {
      // Authorized admin/auditor only; omit noisy popup for non-admin sessions
    }
  };

  const handleCreateBackup = async () => {
    setDrLoading(true);
    setDrMsg(null);
    try {
      const created = await systemHealthApi.createBackup();
      setDrMsg(`Created snapshot ${created.backupId}`);
      await fetchBackups();
    } catch (e: any) {
      setDrMsg(`Backup failed: ${e?.response?.data?.detail || e?.message || 'Error'}`);
    } finally {
      setDrLoading(false);
    }
  };

  const handleVerifyRehearsal = async (backupId: string) => {
    setDrLoading(true);
    setDrMsg(null);
    try {
      const res = await systemHealthApi.verifyRestoreStaging(backupId);
      setRehearsalResult(res);
      setDrMsg(res.rehearsalPassed ? `DR Rehearsal PASSED (${res.rtoMs} ms)` : 'DR Rehearsal FAILED');
    } catch (e: any) {
      setDrMsg(`Rehearsal failed: ${e?.response?.data?.detail || e?.message || 'Error'}`);
    } finally {
      setDrLoading(false);
    }
  };

  const handleDownloadDiagnosticBundle = async () => {
    try {
      const bundle = await systemHealthApi.getDiagnosticBundle();
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `cybershark-diagnostics-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e: any) {
      setDrMsg(`Diagnostic export failed: ${e?.response?.data?.detail || e?.message || 'Error'}`);
    }
  };

  const fetchHealth = async () => {
    setLoading(true);
    try {
      const [hData, pData] = await Promise.all([
        systemHealthApi.getSystemHealth(),
        systemHealthApi.getPipeline(),
      ]);
      setHealth(hData);
      setPipeline(pData);
      setErrorMsg(null);
    } catch (e: any) {
      const detail = e?.response?.data?.detail || e?.message || 'Failed to load system health diagnostics';
      setErrorMsg(String(detail));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHealth();
    fetchBackups();
    const interval = setInterval(fetchHealth, 10000);
    return () => clearInterval(interval);
  }, []);

  const pData = health?.pipeline || {};
  const comps = health?.components || {};
  const fleet = health?.fleet || {};
  const host = health?.hostSystem || {};

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <Activity className="w-5 h-5 text-cyan-400" />
              SYSTEM HEALTH & PIPELINE PERFORMANCE
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950 border border-emerald-800 text-emerald-300 font-bold flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              {health?.status || 'HEALTHY'}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time ingestion pipeline throughput, forwarder queue lags, worker thread utilization, and component diagnostics.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchHealth}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-[#0c1220] hover:bg-[#121b2f] border border-[#1e2d47] rounded text-slate-300 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Poll Diagnostics</span>
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg text-red-200 flex items-center justify-between">
          <span>API Error: {errorMsg}</span>
          <button onClick={fetchHealth} className="underline text-red-300 hover:text-white ml-4">Retry</button>
        </div>
      )}

      {/* Row 1: Pipeline Key Gauges */}
      <div className="grid grid-cols-2 sm:grid-cols-6 gap-3">
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">CURRENT INGESTION RATE</span>
          <span className="text-2xl font-bold text-cyan-400 mt-1 block">{pData.ingestionEps ?? 0} EPS</span>
          <span className="text-[10px] text-slate-500">Peak Capacity: {(pData.peakEpsCapacity ?? 0).toLocaleString()} EPS</span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">TOTAL INDEXED TELEMETRY</span>
          <span className="text-2xl font-bold text-indigo-300 mt-1 block">
            {(pData.totalEventsIndexed ?? 0).toLocaleString()}
          </span>
          <span className="text-[10px] text-slate-500">OpenSearch / Store docs</span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">DEAD-LETTER QUEUE</span>
          <span className={`text-2xl font-bold mt-1 block ${(pData.deadLetterQueueCount ?? 0) > 0 ? 'text-amber-400' : 'text-emerald-400'}`}>
            {pData.deadLetterQueueCount ?? 0}
          </span>
          <span className="text-[10px] text-slate-500">cybershark-dlq-* failures</span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">DETECTION LATENCY</span>
          <span className="text-2xl font-bold text-cyan-300 mt-1 block">{pData.detectionLatencyMs ?? 0} ms</span>
          <span className="text-[10px] text-slate-500">Rule engine evaluation</span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">FORWARDER FLEET</span>
          <span className="text-2xl font-bold text-emerald-400 mt-1 block">
            {fleet.activeForwarders ?? 0}/{fleet.totalForwarders ?? 0}
          </span>
          <span className="text-[10px] text-slate-500">Offline: {fleet.offlineForwarders ?? 0}</span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">BUFFER UTILIZATION</span>
          <span className="text-2xl font-bold text-cyan-300 mt-1 block">{pData.bufferUtilizationPercent ?? 0}%</span>
          <span className="text-[10px] text-slate-500">Redis lag: {comps.redis?.queueLag ?? 0}</span>
        </div>
      </div>

      {/* Row 2: Subsystem Components Status Grid */}
      <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-3">
        <div className="flex items-center justify-between border-b border-[#182235] pb-2">
          <span className="font-bold text-slate-100 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            SUBSYSTEM COMPONENT DIAGNOSTICS
          </span>
          <span className="text-[10px] text-slate-400">All internal daemons and database workers</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
          {Object.entries(comps).map(([name, info]: [string, any]) => (
            <div key={name} className="p-3 bg-[#070b14] border border-[#16223b] rounded space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-bold text-slate-200">{name}</span>
                <span
                  className={`px-1.5 py-0.2 rounded text-[9px] border font-bold ${
                    String(info.status || '').toUpperCase().includes('OFFLINE') ||
                    String(info.status || '').toUpperCase().includes('ERROR') ||
                    String(info.status || '').toUpperCase().includes('DISCONNECTED')
                      ? 'bg-amber-950 text-amber-300 border-amber-800'
                      : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                  }`}
                >
                  {info.status}
                </span>
              </div>
              <div className="text-[10px] text-slate-400 truncate">
                {info.engine_error || info.driver || info.clusterName || info.version || `Items: ${info.inMemoryIndexedCount ?? 'Active'}`}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Row 2B: CyberShark Engine Daemons, Indexer Document Breakdown & Agent Fleet */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        {/* CyberShark Engine Daemons */}
        <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-2.5">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2">
            <span className="font-bold text-slate-100 flex items-center gap-1.5">
              <Shield className="w-4 h-4 text-cyan-400" />
              CYBERSHARK ENGINE DAEMONS
            </span>
            <span className="text-[10px] text-slate-400">
              {comps.cybersharkEngine?.engine_connected ? 'CONNECTED' : 'OFFLINE'}
            </span>
          </div>
          {!comps.cybersharkEngine?.engine_connected && comps.cybersharkEngine?.engine_error && (
            <div className="p-2 bg-amber-950/40 border border-amber-800/70 rounded text-amber-200 text-[10px] flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span>{comps.cybersharkEngine.engine_error}</span>
            </div>
          )}
          <div className="grid grid-cols-2 gap-1.5 max-h-48 overflow-y-auto">
            {comps.cybersharkEngine?.daemons && Object.keys(comps.cybersharkEngine.daemons).length > 0 ? (
              Object.entries(comps.cybersharkEngine.daemons).map(([dName, dStatus]: [string, any]) => (
                <div key={dName} className="p-2 bg-[#070b14] border border-[#16223b] rounded flex items-center justify-between gap-2">
                  <span className="text-slate-300 truncate">{dName}</span>
                  <span
                    className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${
                      String(dStatus).toLowerCase() === 'running'
                        ? 'bg-emerald-950 text-emerald-300'
                        : 'bg-amber-950 text-amber-300'
                    }`}
                  >
                    {String(dStatus)}
                  </span>
                </div>
              ))
            ) : (
              <div className="col-span-2 py-4 text-center text-slate-500">No daemon telemetry reported.</div>
            )}
          </div>
        </div>

        {/* CyberShark Indexer Doc Counts */}
        <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-2.5">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2">
            <span className="font-bold text-slate-100 flex items-center gap-1.5">
              <Database className="w-4 h-4 text-cyan-400" />
              CYBERSHARK INDEXER COUNTS
            </span>
            <span className="text-[10px] text-cyan-300">
              {comps.cybersharkIndexer?.indicesCount ?? 0} indices
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
              <span className="text-[10px] text-slate-500 block">LOG DOCS</span>
              <span className="font-bold text-slate-200">{(comps.cybersharkIndexer?.logDocs ?? 0).toLocaleString()}</span>
            </div>
            <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
              <span className="text-[10px] text-slate-500 block">ENGINE ALERTS</span>
              <span className="font-bold text-cyan-300">{(comps.cybersharkIndexer?.engineAlertDocs ?? 0).toLocaleString()}</span>
            </div>
            <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
              <span className="text-[10px] text-slate-500 block">VULNERABILITY DOCS</span>
              <span className="font-bold text-orange-300">{(comps.cybersharkIndexer?.vulnerabilityDocs ?? 0).toLocaleString()}</span>
            </div>
            <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
              <span className="text-[10px] text-slate-500 block">UPLOAD DOCS</span>
              <span className="font-bold text-emerald-300">{(comps.cybersharkIndexer?.uploadDocs ?? 0).toLocaleString()}</span>
            </div>
          </div>
        </div>

        {/* Agent Fleet Breakdown */}
        <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-2.5">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2">
            <span className="font-bold text-slate-100 flex items-center gap-1.5">
              <Server className="w-4 h-4 text-cyan-400" />
              ENGINE AGENT FLEET SUMMARY
            </span>
            <span className="text-[10px] text-slate-400">
              Total: {fleet.engineAgents?.total ?? 0}
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
              <span className="text-[10px] text-slate-500 block">ACTIVE AGENTS</span>
              <span className="font-bold text-emerald-400">{fleet.engineAgents?.active ?? 0}</span>
            </div>
            <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
              <span className="text-[10px] text-slate-500 block">DISCONNECTED</span>
              <span className="font-bold text-amber-400">{fleet.engineAgents?.disconnected ?? 0}</span>
            </div>
            <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
              <span className="text-[10px] text-slate-500 block">PENDING</span>
              <span className="font-bold text-sky-400">{fleet.engineAgents?.pending ?? 0}</span>
            </div>
            <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
              <span className="text-[10px] text-slate-500 block">NEVER CONNECTED</span>
              <span className="font-bold text-slate-300">{fleet.engineAgents?.never_connected ?? 0}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Row 3: Pipeline Ingestion Channels Breakdown */}
      <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
        <div className="p-3 border-b border-[#182235] flex items-center justify-between">
          <span className="font-bold text-slate-100 flex items-center gap-2">
            <Radio className="w-4 h-4 text-cyan-400" />
            INGESTION PIPELINE CHANNELS
          </span>
          <span className="text-[10px] text-slate-400">Throughput & packet integrity by stream</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
              <tr>
                <th className="py-2 px-3">Channel Name</th>
                <th className="py-2 px-3">Category</th>
                <th className="py-2 px-3">Throughput (EPS)</th>
                <th className="py-2 px-3">Lag</th>
                <th className="py-2 px-3">Events Processed</th>
                <th className="py-2 px-3">Failed / Dropped</th>
                <th className="py-2 px-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]">
              {!pipeline?.channels || pipeline.channels.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-5 text-center text-slate-500">
                    No active ingestion channels reported.
                  </td>
                </tr>
              ) : (
                pipeline.channels.map((ch: any) => (
                  <tr key={ch.id} className="hover:bg-[#121b2f] transition-colors">
                    <td className="py-2 px-3 font-bold text-slate-200">{ch.name}</td>
                    <td className="py-2 px-3 text-slate-400">{ch.category}</td>
                    <td className="py-2 px-3 text-cyan-400 font-bold">{ch.eps} EPS</td>
                    <td className="py-2 px-3 text-slate-300">{ch.lagSeconds}s</td>
                    <td className="py-2 px-3 text-slate-200">{ch.eventsProcessed?.toLocaleString()}</td>
                    <td className="py-2 px-3 text-emerald-400">{ch.eventsFailed ?? 0}</td>
                    <td className="py-2 px-3">
                      <span className="px-2 py-0.2 rounded text-[10px] bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">
                        {ch.status}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Row 4: Host Telemetry (No fabricated placeholders when metrics unavailable) */}
      <div className="bg-[#0c1220] border border-[#182235] p-3 rounded-lg flex flex-wrap items-center justify-between gap-2 text-slate-400 text-xs">
        <div className="flex flex-wrap items-center gap-4">
          <span>
            CPU Utilization:{' '}
            <strong className="text-white">
              {host.cpuUtilizationPercent !== undefined && host.cpuUtilizationPercent !== null ? `${host.cpuUtilizationPercent}%` : '—'}
            </strong>
          </span>
          <span>
            Memory RSS:{' '}
            <strong className="text-white">
              {host.memoryRssMb !== undefined && host.memoryRssMb !== null ? `${host.memoryRssMb} MB` : '—'}
            </strong>
          </span>
          <span>
            Worker Threads:{' '}
            <strong className="text-white">{host.threadsCount ?? '—'}</strong>
          </span>
        </div>
        <span className="text-[10px] text-slate-500">CyberShark Defense Gateway Process Telemetry</span>
      </div>

      {/* Row 5: Disaster Recovery Snapshots, Staging Rehearsal & Support Diagnostics */}
      <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
          <div className="flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-cyan-400" />
            <span className="font-bold text-slate-100">DISASTER RECOVERY & DIAGNOSTIC BUNDLE</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              disabled={drLoading}
              onClick={handleCreateBackup}
              className="px-2.5 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-cyan-300 font-bold disabled:opacity-50"
            >
              Create Snapshot Backup
            </button>
            <button
              disabled={drLoading || backups.length === 0}
              onClick={() => backups[0] && handleVerifyRehearsal(backups[0].backupId)}
              className="px-2.5 py-1 bg-emerald-950/60 hover:bg-emerald-900 border border-emerald-800 rounded text-emerald-300 font-bold disabled:opacity-50"
            >
              Verify Latest Staging Restore
            </button>
            <button
              onClick={handleDownloadDiagnosticBundle}
              className="px-2.5 py-1 bg-[#070b14] hover:bg-[#121b2f] border border-[#1e2d47] rounded text-slate-200 inline-flex items-center gap-1"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span>Export Redacted Diagnostics</span>
            </button>
          </div>
        </div>

        {drMsg && (
          <div className="p-2 rounded bg-[#070b14] border border-[#1e2d47] text-slate-200 text-[11px]">
            {drMsg}
          </div>
        )}

        {rehearsalResult && (
          <div className="p-2.5 rounded bg-emerald-950/25 border border-emerald-800/60 text-[11px] space-y-1">
            <div className="flex items-center gap-2 font-bold text-emerald-300">
              <CheckCircle2 className="w-4 h-4" />
              <span>
                Staging Rehearsal ({rehearsalResult.backupId}): {rehearsalResult.rehearsalPassed ? 'PASS' : 'FAIL'} — SQLite Integrity: {rehearsalResult.sqliteIntegrityCheck} — RTO: {rehearsalResult.rtoMs} ms
              </span>
            </div>
            <div className="text-slate-400 flex flex-wrap gap-3">
              {Object.entries(rehearsalResult.restoredRecordCounts || {}).map(([tbl, cnt]) => (
                <span key={tbl}>{tbl}: <strong className="text-slate-200">{String(cnt)}</strong></span>
              ))}
            </div>
          </div>
        )}

        {backups.length === 0 ? (
          <div className="text-[11px] text-slate-500">No backup snapshots found under ./backups/ yet. Click &quot;Create Snapshot Backup&quot; to generate a verified SHA-256 snapshot.</div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            {backups.slice(0, 3).map((b: any) => (
              <div key={b.backupId} className="p-2.5 bg-[#070b14] border border-[#16223b] rounded flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-bold text-slate-200 truncate">{b.backupId}</div>
                  <div className="text-[10px] text-slate-500">
                    {new Date(b.createdAt).toLocaleString()} • {((b.totalBytes ?? 0) / 1024).toFixed(1)} KB
                  </div>
                </div>
                <button
                  disabled={drLoading}
                  onClick={() => handleVerifyRehearsal(b.backupId)}
                  className="px-2 py-1 text-[10px] bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-cyan-300 shrink-0"
                >
                  Verify DR
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
