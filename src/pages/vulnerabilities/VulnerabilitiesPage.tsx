import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { vulnerabilitiesApi } from '../../services/api/vulnerabilities';
import { Vulnerability, Severity } from '../../types';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { Bug, Search, ExternalLink, ShieldAlert, AlertTriangle } from 'lucide-react';
import { cn } from '../../utils/cn';

export const VulnerabilitiesPage: React.FC = () => {
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');

  const { data: vulnerabilities, isLoading } = useQuery({
    queryKey: ['vulnerabilities-list'],
    queryFn: vulnerabilitiesApi.getVulnerabilities,
  });

  const filtered = (vulnerabilities || []).filter((v) => {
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
              Continuous CVSS severity prioritization, active weaponization tracking, and AI remediation guidance.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 font-mono text-xs text-slate-400">
          <span>Active CVEs: <strong className="text-cyan-300">{vulnerabilities?.length || 0}</strong></span>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        <div className="flex items-center gap-2 flex-1 max-w-sm bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search CVE ID, title, affected host..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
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
          <LoadingSpinner size="lg" text="Correlating CVE feeds with asset registry..." />
        ) : filtered.length === 0 ? (
          <EmptyState title="No Vulnerabilities Match Filter" />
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
              {filtered.map((vuln) => (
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
