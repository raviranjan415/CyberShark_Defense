import React, { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { auditApi } from '../../services/api/audit';
import { AuditEntry } from '../../types';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimestamp, truncateHash } from '../../utils/formatters';
import {
  FileSpreadsheet,
  Search,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Download,
  X,
  Eye,
} from 'lucide-react';
import { cn } from '../../utils/cn';

function statusBadgeStyle(status: string, isTamperedRow: boolean) {
  if (isTamperedRow) {
    return {
      cls: 'bg-red-950/80 text-red-300 border-red-700',
      icon: 'alert' as const,
      label: 'TAMPERED',
    };
  }
  const s = (status || '').toUpperCase();
  if (s === 'FAILED' || s === 'REJECTED' || s === 'COMPROMISED' || s === 'ERROR') {
    return {
      cls: 'bg-rose-950/70 text-rose-300 border-rose-700/80',
      icon: 'alert' as const,
      label: s,
    };
  }
  if (s === 'PENDING' || s === 'WARNING' || s === 'SKIPPED') {
    return {
      cls: 'bg-amber-950/70 text-amber-300 border-amber-700/80',
      icon: 'alert' as const,
      label: s,
    };
  }
  return {
    cls: 'bg-emerald-950/60 text-emerald-300 border-emerald-800/80',
    icon: 'ok' as const,
    label: s || 'VERIFIED',
  };
}

export const AuditPage: React.FC = () => {
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [actionFilter, setActionFilter] = useState('ALL');
  const [selectedEntry, setSelectedEntry] = useState<AuditEntry | null>(null);
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [verifying, setVerifying] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const { data: auditLogs, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['audit-logs-list'],
    queryFn: auditApi.getAuditLogs,
    refetchInterval: 5000,
  });

  const handleVerifyIntegrity = async () => {
    setVerifying(true);
    try {
      const res = await auditApi.verifyAuditChain();
      setVerifyResult(res);
    } catch (e: any) {
      setVerifyResult({
        valid: false,
        status: 'ERROR',
        tamperedEntries: [{ id: 'API', reason: e?.response?.data?.detail || e?.message || 'Verification failed' }],
      });
    } finally {
      setVerifying(false);
    }
  };

  const uniqueActions = useMemo(() => {
    const set = new Set<string>();
    (auditLogs || []).forEach((l) => {
      if (l.action) set.add(l.action);
    });
    return Array.from(set).sort();
  }, [auditLogs]);

  const filtered = (auditLogs || []).filter((log) => {
    if (statusFilter !== 'ALL' && (log.status || '').toUpperCase() !== statusFilter) return false;
    if (actionFilter !== 'ALL' && log.action !== actionFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      const metaText = JSON.stringify(log.metadata || {}).toLowerCase();
      return (
        log.actor.toLowerCase().includes(q) ||
        log.action.toLowerCase().includes(q) ||
        log.entityId.toLowerCase().includes(q) ||
        log.evidenceId.toLowerCase().includes(q) ||
        (log.traceId || '').toLowerCase().includes(q) ||
        (log.reason || '').toLowerCase().includes(q) ||
        log.hashSha256.toLowerCase().includes(q) ||
        metaText.includes(q)
      );
    }
    return true;
  });

  const tamperedSet = new Set<string>(
    verifyResult
      ? verifyResult.tampered_entry_ids || verifyResult.invalidEntries || []
      : []
  );

  const handleExportAudit = async (format: 'json' | 'csv') => {
    setExportError(null);
    try {
      const blob = await auditApi.exportAuditLedger(format, {
        q: searchQuery.trim() || undefined,
        action: actionFilter !== 'ALL' ? actionFilter : undefined,
        status: statusFilter !== 'ALL' ? statusFilter : undefined,
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `cybershark-audit-ledger-${new Date().toISOString().slice(0, 10)}.${format}`;
      a.click();
      URL.revokeObjectURL(url);
      refetch();
    } catch (e: any) {
      setExportError(e?.response?.data?.detail || e?.message || 'Audit export failed');
    }
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-emerald-950/60 border border-emerald-800/80 rounded text-emerald-400">
            <FileSpreadsheet className="w-5 h-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                IMMUTABLE AUDIT TRAIL &amp; DECISION PROVENANCE
              </h1>
              <span
                className={cn(
                  'text-[10px] font-mono px-2 py-0.5 border rounded font-semibold',
                  verifyResult
                    ? verifyResult.valid
                      ? 'bg-emerald-950/80 border-emerald-800/80 text-emerald-300'
                      : 'bg-red-950/80 border-red-700 text-red-300'
                    : 'bg-emerald-950/80 border-emerald-800/80 text-emerald-300'
                )}
              >
                {verifyResult
                  ? verifyResult.valid
                    ? 'CHAIN VALID'
                    : 'TAMPER DETECTED'
                  : 'SHA-256 HASH CHAIN'}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Append-only cryptographic ledger tracking authentication, permissions, SOAR actions, exports, and forensic provenance.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="primary"
            size="xs"
            onClick={handleVerifyIntegrity}
            isLoading={verifying}
            leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
          >
            Verify Audit Chain Integrity
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => refetch()}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Sync Ledger
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => handleExportAudit('json')}
            leftIcon={<Download className="w-3.5 h-3.5" />}
          >
            Export JSON
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => handleExportAudit('csv')}
            leftIcon={<Download className="w-3.5 h-3.5" />}
          >
            Export CSV
          </Button>
        </div>
      </div>

      {exportError && (
        <div className="p-3 bg-rose-950/60 border border-rose-800 rounded-lg text-xs font-mono text-rose-200">
          {exportError}
        </div>
      )}

      {verifyResult && (
        <div
          className={cn(
            'p-3 rounded-lg border font-mono text-xs flex flex-wrap items-center justify-between gap-2',
            verifyResult.valid
              ? 'bg-emerald-950/50 border-emerald-700 text-emerald-200'
              : 'bg-red-950/60 border-red-700 text-red-200'
          )}
        >
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              {verifyResult.valid ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-red-400" />
              )}
              <strong>
                {verifyResult.valid ? 'CHAIN VALID' : 'TAMPER DETECTED'} — Status: {verifyResult.status}
              </strong>
              <span>
                ({verifyResult.checked_count ?? verifyResult.totalEntries ?? 0} entries checked
                {verifyResult.headHash ? `, head=${verifyResult.headHash.slice(0, 16)}...` : ''})
              </span>
            </div>
            {!verifyResult.valid && tamperedSet.size > 0 && (
              <div className="text-[11px] text-red-300">
                Tampered Entry IDs ({tamperedSet.size}): {Array.from(tamperedSet).join(', ')}
              </div>
            )}
          </div>
          <button onClick={() => setVerifyResult(null)} className="underline text-slate-300">
            Dismiss
          </button>
        </div>
      )}

      {isError && (
        <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg text-xs font-mono text-red-200">
          Failed to load audit records: {String((error as any)?.response?.data?.detail || (error as any)?.message || 'Error')}
        </div>
      )}

      {/* Filter Bar */}
      <div className="bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 flex-1 min-w-[240px] max-w-md bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search actor, action, hash, traceId, reason, metadata..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>
        <select
          aria-label="Filter by audit status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded text-slate-200"
        >
          <option value="ALL">All Statuses</option>
          <option value="SUCCESS">SUCCESS</option>
          <option value="VERIFIED">VERIFIED</option>
          <option value="FAILED">FAILED</option>
          <option value="REJECTED">REJECTED</option>
          <option value="TAMPERED">TAMPERED</option>
        </select>
        <select
          aria-label="Filter by audit action"
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
          className="bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded text-slate-200 max-w-xs"
        >
          <option value="ALL">All Actions ({uniqueActions.length})</option>
          {uniqueActions.map((act) => (
            <option key={act} value={act}>
              {act}
            </option>
          ))}
        </select>
      </div>

      {/* Audit Log Table */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
        {isLoading ? (
          <LoadingSpinner size="lg" text="Verifying immutable audit merkle tree..." />
        ) : filtered.length === 0 ? (
          <EmptyState title="No Audit Records Found" />
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Timestamp (UTC)</th>
                <th className="py-2.5 px-3">Actor / Agent</th>
                <th className="py-2.5 px-3">Action Type</th>
                <th className="py-2.5 px-3">Target Entity</th>
                <th className="py-2.5 px-3">Trace / Reason</th>
                <th className="py-2.5 px-3">Evidence ID</th>
                <th className="py-2.5 px-3">SHA-256 Hash</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {filtered.map((log) => {
                const isTamperedRow = tamperedSet.has(log.id) || log.status === 'TAMPERED' || log.chainValid === false;
                const badge = statusBadgeStyle(log.status, isTamperedRow);
                return (
                <tr
                  key={log.id}
                  onClick={() => setSelectedEntry(log)}
                  className={cn(
                    'soc-table-row transition-colors cursor-pointer hover:bg-[#111a2e]',
                    isTamperedRow && 'bg-red-950/40 border-l-4 border-l-red-500'
                  )}
                >
                  <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap text-[11px]">
                    {formatTimestamp(log.timestamp)}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="font-bold text-slate-200 block">{log.actor}</span>
                    <span className="text-[10px] text-slate-500">{log.actorRole}</span>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="px-2 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-cyan-300 rounded font-semibold text-[11px]">
                      {log.action.replace(/_/g, ' ')}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                    {log.entityType}: <strong className="text-slate-100">{log.entityId}</strong>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300 max-w-xs truncate">
                    {log.traceId && <span className="text-cyan-400 mr-1.5">{log.traceId}</span>}
                    <span className="text-slate-400">{log.reason || String((log.metadata as any)?.reason || '—')}</span>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    {log.evidenceId ? (
                      <AICitationBadge evidenceId={log.evidenceId} />
                    ) : (
                      <span className="text-slate-600">N/A</span>
                    )}
                  </td>
                  <td className="py-2.5 px-3 text-indigo-300 whitespace-nowrap text-[11px]">
                    {truncateHash(log.hashSha256)}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className={cn('inline-flex items-center gap-1 text-[10px] px-2 py-0.5 border rounded font-semibold', badge.cls)}>
                      {badge.icon === 'alert' ? (
                        <AlertTriangle className="w-3 h-3" />
                      ) : (
                        <CheckCircle2 className="w-3 h-3" />
                      )}
                      <span>{isTamperedRow ? `TAMPERED (${log.id})` : badge.label}</span>
                    </span>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedEntry(log);
                      }}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#121b2f] border border-[#1e2d47] text-cyan-300 hover:text-white text-[11px]"
                    >
                      <Eye className="w-3 h-3" /> Inspect
                    </button>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Audit Detail Drawer */}
      {selectedEntry && (
        <div role="dialog" aria-modal="true" className="fixed inset-0 z-50 bg-black/75 flex justify-end">
          <div className="w-full max-w-xl bg-[#0c121e] border-l border-[#1f2d47] p-5 overflow-y-auto space-y-4 font-mono text-xs text-slate-200">
            <div className="flex items-center justify-between border-b border-[#182235] pb-3">
              <div>
                <div className="text-[10px] text-cyan-400 uppercase tracking-widest">Audit Record Details</div>
                <h2 className="text-sm font-bold text-slate-100 mt-0.5">{selectedEntry.action} · {selectedEntry.id}</h2>
              </div>
              <button onClick={() => setSelectedEntry(null)} aria-label="Close audit drawer" className="p-1 rounded hover:bg-slate-800">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-2 bg-[#080d17] border border-[#182235] p-3 rounded">
              <div><span className="text-slate-500">Actor:</span> {selectedEntry.actor} ({selectedEntry.actorRole})</div>
              <div><span className="text-slate-500">Status:</span> {selectedEntry.status}</div>
              <div><span className="text-slate-500">Target:</span> {selectedEntry.entityType} / {selectedEntry.entityId}</div>
              <div><span className="text-slate-500">Chain Seq:</span> {selectedEntry.chainSeq ?? 'N/A'}</div>
              <div><span className="text-slate-500">Timestamp:</span> {formatTimestamp(selectedEntry.timestamp)}</div>
              <div><span className="text-slate-500">Trace ID:</span> {selectedEntry.traceId || 'N/A'}</div>
              <div className="col-span-2"><span className="text-slate-500">Reason:</span> {selectedEntry.reason || String((selectedEntry.metadata as any)?.reason || '—')}</div>
              <div className="col-span-2 break-all"><span className="text-slate-500">SHA-256:</span> {selectedEntry.hashSha256}</div>
            </div>
            {selectedEntry.before && (
              <div>
                <div className="text-[10px] uppercase text-amber-300 mb-1">Before (Sanitized)</div>
                <pre className="p-2.5 bg-[#080d17] border border-[#182235] rounded text-[11px] overflow-x-auto">
                  {JSON.stringify(selectedEntry.before, null, 2)}
                </pre>
              </div>
            )}
            {selectedEntry.after && (
              <div>
                <div className="text-[10px] uppercase text-emerald-300 mb-1">After (Sanitized)</div>
                <pre className="p-2.5 bg-[#080d17] border border-[#182235] rounded text-[11px] overflow-x-auto">
                  {JSON.stringify(selectedEntry.after, null, 2)}
                </pre>
              </div>
            )}
            <div>
              <div className="text-[10px] uppercase text-slate-400 mb-1">Metadata</div>
              <pre className="p-2.5 bg-[#080d17] border border-[#182235] rounded text-[11px] overflow-x-auto">
                {JSON.stringify(selectedEntry.metadata || {}, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
