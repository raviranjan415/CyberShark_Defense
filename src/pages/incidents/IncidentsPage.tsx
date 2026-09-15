import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { incidentsApi } from '../../services/api/incidents';
import { Incident, IncidentStatus, Severity } from '../../types';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimestamp } from '../../utils/formatters';
import { Flame, Search, ExternalLink, ShieldAlert, Sparkles, Filter, Plus } from 'lucide-react';
import { cn } from '../../utils/cn';

export const IncidentsPage: React.FC = () => {
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const { data: incidents, isLoading } = useQuery({
    queryKey: ['incidents-list'],
    queryFn: incidentsApi.getIncidents,
  });

  const filteredIncidents = (incidents || []).filter((inc) => {
    if (statusFilter !== 'all' && inc.status !== statusFilter) return false;
    if (severityFilter !== 'all' && inc.severity !== severityFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        inc.id.toLowerCase().includes(q) ||
        inc.title.toLowerCase().includes(q) ||
        inc.assignedAnalyst.toLowerCase().includes(q) ||
        inc.affectedAssetNames.some((a) => a.toLowerCase().includes(q))
      );
    }
    return true;
  });

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-red-950/60 border border-red-800/80 rounded text-red-400">
            <Flame className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              INCIDENT RESPONSE & INVESTIGATION WORKSPACE
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Correlated security incidents with multi-stage timeline reconstruction, evidence integrity, and SOAR response.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button variant="secondary" size="xs" leftIcon={<Filter className="w-3.5 h-3.5" />}>
            Export Cases
          </Button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        <div className="flex items-center gap-2 flex-1 max-w-sm bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search incident ID, title, analyst, asset..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>

        <div className="flex items-center gap-2">
          <span className="text-slate-500">Status:</span>
          {(['all', 'ACTIVE', 'TRIAGE', 'CONTAINMENT', 'CLOSED'] as const).map((st) => (
            <button
              key={st}
              onClick={() => setStatusFilter(st)}
              className={cn(
                'px-2.5 py-1 rounded text-xs transition-colors',
                statusFilter === st
                  ? 'bg-cyan-600 text-white font-semibold'
                  : 'bg-[#121b2f] text-slate-400 hover:text-slate-200'
              )}
            >
              {st}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <span className="text-slate-500">Severity:</span>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-[#121b2f] border border-[#1f2d47] text-xs text-slate-200 px-2 py-1 rounded focus:outline-none cursor-pointer"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>

      {/* Incident Cards / Table */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-hidden shadow-inner">
        {isLoading ? (
          <LoadingSpinner size="lg" text="Loading incident investigations..." />
        ) : filteredIncidents.length === 0 ? (
          <EmptyState
            title="No Incidents Match Filter"
            description="Clear search or adjust status / severity filters to view active security cases."
          />
        ) : (
          <div className="divide-y divide-[#182235]">
            {filteredIncidents.map((inc) => (
              <div
                key={inc.id}
                className="p-4 hover:bg-[#121b2f] transition-colors flex flex-col lg:flex-row lg:items-center justify-between gap-4 group"
              >
                <div className="space-y-1.5 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-bold font-mono text-cyan-400 bg-cyan-950/60 border border-cyan-800/80 px-2 py-0.5 rounded">
                      {inc.id}
                    </span>
                    <SeverityBadge severity={inc.severity} size="xs" />
                    <StatusBadge status={inc.status} size="xs" />
                    <div className="flex items-center gap-1 text-[11px] font-mono text-slate-400">
                      <Sparkles className="w-3 h-3 text-cyan-400" />
                      <span>AI Confidence: <strong className="text-slate-200">{inc.confidence}%</strong></span>
                    </div>
                  </div>

                  <h3 className="text-sm font-semibold text-slate-100 group-hover:text-cyan-300 transition-colors">
                    {inc.title}
                  </h3>

                  <p className="text-xs text-slate-400 line-clamp-2">{inc.summary}</p>

                  <div className="flex flex-wrap items-center gap-4 text-xs font-mono text-slate-400 pt-1">
                    <span>
                      Assets: <strong className="text-slate-200">{inc.affectedAssetNames.join(', ')}</strong>
                    </span>
                    <span>
                      Attacker IPs: <strong className="text-red-400">{inc.attackerIps.join(', ') || 'N/A'}</strong>
                    </span>
                    <span>
                      Analyst: <strong className="text-slate-300">{inc.assignedAnalyst}</strong>
                    </span>
                    <span>Created: {formatTimestamp(inc.createdAt)}</span>
                  </div>
                </div>

                <div className="flex items-center gap-2 flex-shrink-0">
                  <Link
                    to={`/incidents/${inc.id}`}
                    className="px-3.5 py-2 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono font-semibold transition-all inline-flex items-center gap-1.5 text-slate-200 shadow-sm"
                  >
                    <span>Open Investigation</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </Link>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
