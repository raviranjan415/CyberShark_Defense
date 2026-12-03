import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { vulnerabilitiesApi, LiveVulnerability } from '../../services/api/vulnerabilities';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { Bug, Search, ExternalLink, AlertTriangle, RefreshCw } from 'lucide-react';
import { cn } from '../../utils/cn';
import { Severity } from '../../types';

export const VulnerabilitiesPage: React.FC = () => {
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [agentFilter, setAgentFilter] = useState<string>('');

  const {
    data: liveResponse,
    isLoading: liveLoading,
    refetch: refetchLive,
  } = useQuery({
    queryKey: ['vulnerabilities-live', severityFilter, agentFilter],
    queryFn: () =>
      vulnerabilitiesApi.getLiveVulnerabilities({
        severity: severityFilter !== 'all' ? severityFilter : undefined,
        agentId: agentFilter.trim() || undefined,
        page: 1,
        size: 100,
      }),
  });

  const { data: dbVulnerabilities, isLoading: dbLoading } = useQuery({
    queryKey: ['vulnerabilities-list'],
    queryFn: vulnerabilitiesApi.getVulnerabilities,
  });

  const liveList: LiveVulnerability[] = liveResponse?.vulnerabilities || [];
  const usingLive = liveList.length > 0 || Boolean(liveResponse?.indexer_connected);

  const filteredLive = liveList.filter((v) => {
    if (severityFilter !== 'all' && String(v.severity).toLowerCase() !== severityFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        v.cveId.toLowerCase().includes(q) ||
        v.title.toLowerCase().includes(q) ||
        String(v.packageName || '').toLowerCase().includes(q) ||
        String(v.affectedAssetName || '').toLowerCase().includes(q) ||
        String(v.affectedAgentId || '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  const filteredDb = (dbVulnerabilities || []).filter((v) => {
    if (severityFilter !== 'all' && v.severity !== severityFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        v.cveId.toLowerCase().includes(q) ||
        v.title.toLowerCase().includes(q) ||
        v.affectedAssetNames.some((a) => a.toLowerCase().includes(q))
      );
    }
    return true;
  });

  const showLiveTable = liveList.length > 0;
  const activeCount = showLiveTable ? filteredLive.length : filteredDb.length;
  const isLoading = liveLoading && dbLoading;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-orange-950/60 border border-orange-800/80 rounded text-orange-400">
            <Bug className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              VULNERABILITY MANAGEMENT & CVE INTELLIGENCE
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Continuous CVSS severity prioritization, vulnerable package inspection, and remediation tracking.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 font-mono text-xs text-slate-400">
          <span>
            Active CVEs:{' '}
            <strong className="text-cyan-300">
              {showLiveTable ? liveResponse?.total ?? liveList.length : dbVulnerabilities?.length ?? 0}
            </strong>
          </span>
          <button
            onClick={() => refetchLive()}
            className="flex items-center gap-1.5 px-2.5 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-200"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${liveLoading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Sync Indexer</span>
          </button>
        </div>
      </div>

      {/* Diagnostic Banner when CyberShark Indexer is Offline */}
      {liveResponse && !liveResponse.indexer_connected && (
        <div className="p-3 bg-amber-950/40 border border-amber-800/70 rounded-lg font-mono text-xs text-amber-200 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              <strong>CyberShark Indexer Vulnerability Store Offline:</strong>{' '}
              {liveResponse.indexer_error || 'Live vulnerability detector index unreachable.'}
            </span>
          </div>
          <button onClick={() => refetchLive()} className="underline text-amber-300 hover:text-white shrink-0">
            Retry
          </button>
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        <div className="flex flex-wrap items-center gap-2 flex-1">
          <div className="flex items-center gap-2 flex-1 min-w-[220px] max-w-sm bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
            <Search className="w-3.5 h-3.5 text-slate-500" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search CVE ID, package, title, host..."
              className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
            />
          </div>
          <input
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            placeholder="Filter Agent ID (e.g. 001)"
            className="bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded text-xs text-slate-200 w-44 focus:outline-none placeholder-slate-500"
          />
        </div>

        <div className="flex items-center gap-2">
          <span className="text-slate-500">Severity:</span>
          {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={cn(
                'px-2.5 py-1 rounded text-xs transition-colors capitalize',
                severityFilter === sev
                  ? 'bg-cyan-600 text-white font-semibold'
                  : 'bg-[#121b2f] text-slate-400 hover:text-slate-200'
              )}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {/* Vulnerabilities Table */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
        {isLoading ? (
          <LoadingSpinner size="lg" text="Correlating CVE feeds with CyberShark Indexer..." />
        ) : activeCount === 0 ? (
          <EmptyState
            title={usingLive ? '0 Live Vulnerabilities Match Filter' : 'No Vulnerabilities Indexed'}
            description={
              liveResponse && !liveResponse.indexer_connected
                ? 'Connect CyberShark Indexer or enroll an endpoint agent to stream live CVE detections.'
                : 'Adjust filters or refresh to inspect vulnerability findings.'
            }
          />
        ) : showLiveTable ? (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">CVE Identifier</th>
                <th className="py-2.5 px-3">CVSS Score</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Vulnerable Package</th>
                <th className="py-2.5 px-3">Fix Version</th>
                <th className="py-2.5 px-3">Affected Endpoint</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Reference</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {filteredLive.map((vuln) => {
                const sevNorm = (['critical', 'high', 'medium', 'low', 'info'].includes(
                  String(vuln.severity).toLowerCase()
                )
                  ? String(vuln.severity).toLowerCase()
                  : 'medium') as Severity;
                return (
                  <tr key={vuln.id} className="soc-table-row transition-colors">
                    <td className="py-2.5 px-3">
                      <div className="font-bold text-cyan-300">{vuln.cveId}</div>
                      <div className="text-[10px] text-slate-400 max-w-xs truncate">{vuln.title}</div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span
                        className={cn(
                          'px-2 py-0.5 rounded font-bold',
                          vuln.cvssScore >= 9.0
                            ? 'bg-red-950/60 text-red-300 border border-red-800/80'
                            : 'bg-orange-950/60 text-orange-300 border border-orange-800/80'
                        )}
                      >
                        {vuln.cvssScore}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <SeverityBadge severity={sevNorm} size="xs" />
                    </td>
                    <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap">
                      {vuln.packageName ? `${vuln.packageName} ${vuln.packageVersion || ''}` : '—'}
                    </td>
                    <td className="py-2.5 px-3 text-emerald-300 whitespace-nowrap">
                      {vuln.fixVersion || 'See advisory'}
                    </td>
                    <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap">
                      {vuln.affectedAssetName || vuln.affectedAgentId || 'Unmapped'}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <StatusBadge status={vuln.status || 'Active'} size="xs" />
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      {vuln.referenceUrl ? (
                        <a
                          href={vuln.referenceUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="px-2.5 py-1 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] rounded text-[11px] font-mono text-slate-300 inline-flex items-center gap-1"
                        >
                          <span>Advisory</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">CVE Identifier</th>
                <th className="py-2.5 px-3">CVSS v3.1</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Exploit in Wild</th>
                <th className="py-2.5 px-3">Affected Hosts</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {filteredDb.map((vuln) => (
                <tr key={vuln.id} className="soc-table-row transition-colors">
                  <td className="py-2.5 px-3 font-bold text-cyan-300 whitespace-nowrap">
                    <Link to={`/vulnerabilities/${vuln.id}`} className="hover:underline">
                      {vuln.cveId}
                    </Link>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span
                      className={cn(
                        'px-2 py-0.5 rounded font-bold',
                        vuln.cvssScore >= 9.0
                          ? 'bg-red-950/60 text-red-300 border border-red-800/80'
                          : 'bg-orange-950/60 text-orange-300 border border-orange-800/80'
                      )}
                    >
                      {vuln.cvssScore}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <SeverityBadge severity={vuln.severity} size="xs" />
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    {vuln.exploitAvailable ? (
                      <span className="text-[10px] px-2 py-0.5 bg-red-950/60 text-red-300 border border-red-800/80 rounded font-bold">
                        PUBLIC POC AVAILABLE
                      </span>
                    ) : (
                      <span className="text-[10px] px-2 py-0.5 bg-[#121b2f] text-slate-400 rounded">
                        NO PUBLIC EXPLOIT
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap">
                    {vuln.affectedAssetNames.join(', ')}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <StatusBadge status={vuln.status} size="xs" />
                  </td>
                  <td className="py-2.5 px-3 text-right whitespace-nowrap">
                    <Link
                      to={`/vulnerabilities/${vuln.id}`}
                      className="px-2.5 py-1 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-[11px] font-mono text-slate-300 transition-colors inline-flex items-center gap-1"
                    >
                      <span>AI Assessment</span>
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
