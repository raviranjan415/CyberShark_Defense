import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { auditApi } from '../../services/api/audit';
import { AuditEntry } from '../../types';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimestamp, truncateHash } from '../../utils/formatters';
import { FileSpreadsheet, Search, ShieldCheck, CheckCircle2, AlertTriangle, RefreshCw, Download } from 'lucide-react';
import { cn } from '../../utils/cn';

export const AuditPage: React.FC = () => {
  const [searchQuery, setSearchQuery] = useState('');
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [verifying, setVerifying] = useState(false);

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

  const filtered = (auditLogs || []).filter((log) => {
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        log.actor.toLowerCase().includes(q) ||
        log.action.toLowerCase().includes(q) ||
        log.entityId.toLowerCase().includes(q) ||
        log.evidenceId.toLowerCase().includes(q) ||
        log.hashSha256.includes(q)
      );
    }
    return true;
  });

  const tamperedSet = new Set<string>(
    verifyResult
      ? verifyResult.tampered_entry_ids || verifyResult.invalidEntries || []
      : []
  );

  const handleExportAudit = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybershark-audit-ledger-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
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
                IMMUTABLE AUDIT TRAIL & DECISION PROVENANCE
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
              Append-only cryptographic ledger tracking all AI reasoning conclusions, analyst approvals, and SOAR response executions.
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
            onClick={handleExportAudit}
            leftIcon={<Download className="w-3.5 h-3.5" />}
          >
            Export JSON
          </Button>
        </div>
      </div>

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

      {/* Filter */}
      <div className="bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        <div className="flex items-center gap-2 max-w-md bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search actor, action, hash, evidence..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>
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
                <th className="py-2.5 px-3">Evidence ID</th>
                <th className="py-2.5 px-3">Cryptographic SHA-256 Hash</th>
                <th className="py-2.5 px-3">Ledger Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {filtered.map((log) => {
                const isTamperedRow = tamperedSet.has(log.id) || log.status === 'TAMPERED' || log.chainValid === false;
                return (
                <tr
                  key={log.id}
                  className={cn(
                    'soc-table-row transition-colors',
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
                    {isTamperedRow ? (
                      <span className="inline-flex items-center gap-1 text-[10px] px-2 py-0.5 bg-red-950/80 text-red-300 border border-red-700 rounded font-semibold">
                        <AlertTriangle className="w-3 h-3 text-red-400" />
                        <span>TAMPERED ({log.id})</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-[10px] px-2 py-0.5 bg-emerald-950/60 text-emerald-300 border border-emerald-800/80 rounded font-semibold">
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                        <span>{log.status}</span>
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
  );
};
