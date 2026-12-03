import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { incidentsApi } from '../../services/api/incidents';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { RiskScoreBadge } from '../../components/security/RiskScoreBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimestamp } from '../../utils/formatters';
import {
  Flame,
  Search,
  ExternalLink,
  Sparkles,
  Download,
  RefreshCw,
  Share2,
  WifiOff,
  CheckCircle2,
} from 'lucide-react';
import { cn } from '../../utils/cn';

const matchesStatusFilter = (status: string, filter: string): boolean => {
  if (filter === 'all') return true;
  if (status === filter) return true;
  if (filter === 'IN_PROGRESS' && status === 'ACTIVE') return true;
  if (filter === 'TRIAGING' && status === 'TRIAGE') return true;
  if (filter === 'CONTAINED' && status === 'CONTAINMENT') return true;
  return false;
};

export const IncidentsPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [correlationBanner, setCorrelationBanner] = useState<{
    synced: boolean;
    indexer_connected: boolean;
    indexer_error?: string | null;
    alertsScanned: number;
    qualifiedAlerts: number;
    correlatedClusters: number;
    createdIncidents: number;
    updatedIncidents: number;
  } | null>(null);
  const [correlationError, setCorrelationError] = useState<string | null>(null);

  const { data: incidents, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['incidents-list'],
    queryFn: incidentsApi.getIncidents,
  });

  const correlateMutation = useMutation({
    mutationFn: () =>
      incidentsApi.correlateLiveAlerts({
        windowMinutes: 60,
        minRuleLevel: 7,
      }),
    onSuccess: (res) => {
      setCorrelationError(null);
      setCorrelationBanner(res);
      queryClient.invalidateQueries({ queryKey: ['incidents-list'] });
      queryClient.invalidateQueries({ queryKey: ['dfir-attack-graph'] });
    },
    onError: (err: any) => {
      setCorrelationBanner(null);
      setCorrelationError(
        String(err?.response?.data?.detail || err?.message || 'Failed to correlate live alerts')
      );
    },
  });

  const filteredIncidents = (incidents || []).filter((inc) => {
    if (!matchesStatusFilter(inc.status, statusFilter)) return false;
    if (severityFilter !== 'all' && (inc.severity || '').toLowerCase() !== severityFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        inc.id.toLowerCase().includes(q) ||
        inc.title.toLowerCase().includes(q) ||
        inc.assignedAnalyst.toLowerCase().includes(q) ||
        inc.affectedAssetNames.some((a) => a.toLowerCase().includes(q)) ||
        inc.attackerIps.some((ip) => ip.toLowerCase().includes(q))
      );
    }
    return true;
  });

  const handleExportCases = () => {
    const blob = new Blob([JSON.stringify(filteredIncidents, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `cybershark-incidents-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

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
              Correlated security incidents with live alert clustering, composite risk scoring, DFIR custody, and SOAR response.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="primary"
            size="xs"
            onClick={() => correlateMutation.mutate()}
            isLoading={correlateMutation.isPending}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Correlate Live Alerts
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={handleExportCases}
            leftIcon={<Download className="w-3.5 h-3.5" />}
          >
            Export Cases
          </Button>
        </div>
      </div>

      {/* Live Correlation Status Banner */}
      {correlationError && (
        <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg font-mono text-xs text-red-200 flex items-center justify-between gap-3">
          <span>
            <strong>Live Correlation Failed:</strong> {correlationError}
          </span>
          <Button variant="secondary" size="xs" onClick={() => correlateMutation.mutate()}>
            Retry
          </Button>
        </div>
      )}

      {correlationBanner && !correlationBanner.indexer_connected && (
        <div className="p-3 bg-amber-950/50 border border-amber-800/80 rounded-lg font-mono text-xs text-amber-200 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <WifiOff className="w-4 h-4 text-amber-400 flex-shrink-0" />
            <span>
              <strong>CyberShark Indexer Offline:</strong>{' '}
              {correlationBanner.indexer_error || 'Live OpenSearch alerts could not be queried.'}
            </span>
          </div>
          <Button variant="secondary" size="xs" onClick={() => correlateMutation.mutate()}>
            Retry Sync
          </Button>
        </div>
      )}

      {correlationBanner && correlationBanner.indexer_connected && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-800/70 rounded-lg font-mono text-xs text-emerald-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
            <span>
              <strong>Live Alert Correlation Complete:</strong> Scanned {correlationBanner.alertsScanned} alerts (
              {correlationBanner.qualifiedAlerts} qualified ≥ rule level 7) → {correlationBanner.correlatedClusters} clusters ·{' '}
              <strong>{correlationBanner.createdIncidents} created</strong>,{' '}
              <strong>{correlationBanner.updatedIncidents} updated</strong>.
            </span>
          </div>
          <button
            onClick={() => setCorrelationBanner(null)}
            className="text-[11px] text-emerald-400 hover:underline"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        <div className="flex items-center gap-2 flex-1 max-w-sm bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search incident ID, title, analyst, asset, IP..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-slate-500">Status:</span>
          {(['all', 'NEW', 'TRIAGING', 'IN_PROGRESS', 'CONTAINED', 'RESOLVED', 'CLOSED'] as const).map((st) => (
            <button
              key={st}
              onClick={() => setStatusFilter(st)}
              className={cn(
                'px-2.5 py-1 rounded text-[11px] transition-colors',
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
        ) : isError ? (
          <div className="p-6 m-4 bg-red-950/60 border border-red-800 rounded-lg text-xs font-mono text-red-200 space-y-2">
            <div className="font-bold">Failed to Load Incidents</div>
            <div>{String((error as any)?.response?.data?.detail || (error as any)?.message || 'Backend API request failed')}</div>
            <button onClick={() => refetch()} className="px-3 py-1 bg-red-900 hover:bg-red-800 rounded text-white">Retry</button>
          </div>
        ) : filteredIncidents.length === 0 ? (
          <EmptyState
            title="0 Incidents Found"
            description="No active incidents match your current filter criteria. Click Correlate Live Alerts to group live high-severity alerts."
            action={
              <Button
                variant="primary"
                size="xs"
                isLoading={correlateMutation.isPending}
                onClick={() => correlateMutation.mutate()}
              >
                Correlate Live Alerts
              </Button>
            }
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
                    <RiskScoreBadge score={inc.riskScore ?? inc.confidence ?? 0} size="sm" />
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
                      Assets: <strong className="text-slate-200">{inc.affectedAssetNames.join(', ') || 'Pending'}</strong>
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
                    to={`/evidence-graph?incidentId=${encodeURIComponent(inc.id)}`}
                    className="px-3 py-2 bg-[#11192c] hover:bg-indigo-600/80 hover:text-white border border-[#23334d] rounded text-xs font-mono font-semibold transition-all inline-flex items-center gap-1.5 text-indigo-300"
                  >
                    <Share2 className="w-3.5 h-3.5" />
                    <span>Attack Graph</span>
                  </Link>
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
