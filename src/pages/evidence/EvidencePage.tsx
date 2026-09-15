import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { evidenceApi } from '../../services/api/evidence';
import { EvidenceItem } from '../../types';
import { IntegrityStatusBadge } from '../../components/evidence/IntegrityStatusBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimestamp, truncateHash } from '../../utils/formatters';
import { FileCheck2, Search, ExternalLink, ShieldCheck, Key, Shield } from 'lucide-react';
import { cn } from '../../utils/cn';

export const EvidencePage: React.FC = () => {
  const [searchQuery, setSearchQuery] = useState('');

  const { data: evidenceList, isLoading } = useQuery({
    queryKey: ['evidence-inventory'],
    queryFn: evidenceApi.getEvidenceList,
  });

  const filtered = (evidenceList || []).filter((ev) => {
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        ev.id.toLowerCase().includes(q) ||
        ev.sourceIdentity.toLowerCase().includes(q) ||
        ev.sourceType.toLowerCase().includes(q) ||
        ev.summary.toLowerCase().includes(q) ||
        ev.contentHashSha256.includes(q)
      );
    }
    return true;
  });

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyan-950/60 border border-cyan-800/80 rounded text-cyan-400">
            <FileCheck2 className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              EVIDENCE INTELLIGENCE & 9-DIMENSIONAL TRUST LEDGER
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Cryptographically verified, immutable evidentiary artifacts grounding all AI triage, risk assessments, and SOAR decisions.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Link
            to="/evidence-graph"
            className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono font-medium transition-all text-slate-200"
          >
            Launch Evidence Graph →
          </Link>
        </div>
      </div>

      {/* Search Bar */}
      <div className="bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        <div className="flex items-center gap-2 max-w-md bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search evidence ID, source, hash, summary..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>
      </div>

      {/* Evidence Table */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
        {isLoading ? (
          <LoadingSpinner size="lg" text="Validating cryptographic SHA-256 signatures..." />
        ) : filtered.length === 0 ? (
          <EmptyState title="No Evidence Records Found" />
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Evidence ID</th>
                <th className="py-2.5 px-3">Source Identity</th>
                <th className="py-2.5 px-3">Source Type</th>
                <th className="py-2.5 px-3">Trust Score</th>
                <th className="py-2.5 px-3">Integrity Seal</th>
                <th className="py-2.5 px-3">Spatial Scope</th>
                <th className="py-2.5 px-3">SHA-256 Hash</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {filtered.map((ev) => (
                <tr key={ev.id} className="soc-table-row transition-colors">
                  <td className="py-2.5 px-3 font-bold text-cyan-300 whitespace-nowrap">
                    <Link to={`/evidence/${ev.id}`} className="hover:underline">
                      {ev.id}
                    </Link>
                  </td>
                  <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap font-sans max-w-[200px] truncate">
                    {ev.sourceIdentity}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="text-[10px] px-1.5 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded font-semibold">
                      {ev.sourceType}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="flex items-baseline gap-1">
                      <span className="font-bold text-cyan-400">{ev.trustScore}</span>
                      <span className="text-[10px] text-slate-500">/100</span>
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <IntegrityStatusBadge verified={ev.integrityVerified} />
                  </td>
                  <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap font-sans text-xs max-w-[180px] truncate">
                    {ev.spatialScope}
                  </td>
                  <td className="py-2.5 px-3 text-slate-500 whitespace-nowrap text-[11px]">
                    {truncateHash(ev.contentHashSha256)}
                  </td>
                  <td className="py-2.5 px-3 text-right whitespace-nowrap">
                    <Link
                      to={`/evidence/${ev.id}`}
                      className="px-2.5 py-1 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-[11px] font-mono text-slate-300 transition-colors inline-flex items-center gap-1"
                    >
                      <span>Inspect Provenance</span>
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
