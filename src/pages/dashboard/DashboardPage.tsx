import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { connectorsApi } from '../../services/api/connectors';
import { incidentsApi } from '../../services/api/incidents';
import { useLiveStreamStore } from '../../store/liveStreamStore';
import { formatEps, formatNumber } from '../../utils/formatters';
import { EventsOverTimeChart } from '../../components/charts/EventsOverTimeChart';
import { SeverityDonutChart } from '../../components/charts/SeverityDonutChart';
import { WorkflowStepper } from '../../components/soar/WorkflowStepper';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { LoadingSpinner } from '../../components/ui/LoadingStates';
import { ConnectorHealth, DashboardMetrics, Incident } from '../../types';
import {
  Flame,
  ShieldAlert,
  Server,
  Radio,
  Award,
  Activity,
  ArrowRight,
  RefreshCw,
  ExternalLink,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const DashboardPage: React.FC = () => {
  const { currentEps } = useLiveStreamStore();
  const navigate = useNavigate();

  const {
    data: metrics,
    refetch: refetchMetrics,
  } = useQuery<DashboardMetrics>({
    queryKey: ['dashboard-metrics'],
    queryFn: () => connectorsApi.getDashboardMetrics(),
    refetchInterval: 5000,
  });

  const {
    data: connectors,
    isLoading: connectorsLoading,
  } = useQuery<ConnectorHealth[]>({
    queryKey: ['connectors-health'],
    queryFn: () => connectorsApi.getConnectors(),
    refetchInterval: 5000,
  });

  const {
    data: incidents,
    isLoading: incidentsLoading,
  } = useQuery<Incident[]>({
    queryKey: ['active-incidents'],
    queryFn: () => incidentsApi.getIncidents(),
  });

  const activeCriticalIncidents = (incidents || []).filter(
    (i) => i.severity === 'critical' && i.status !== 'CLOSED'
  );

  return (
    <div className="space-y-5">
      {/* Top Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#182235] pb-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold text-slate-100 tracking-wide font-mono uppercase">
              SECURITY OPERATIONS OVERVIEW
            </h1>
            <span className="text-[10px] font-mono px-2 py-0.5 bg-cyan-950/80 border border-cyan-800/80 text-cyan-300 rounded font-semibold">
              REAL-TIME SOC CONSOLE
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Global telemetry correlation, AI incident triage, evidence integrity, and response orchestration.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="xs"
            onClick={() => refetchMetrics()}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Sync Metrics
          </Button>
          <Button
            variant="primary"
            size="xs"
            onClick={() => navigate('/live-monitor')}
            leftIcon={<Radio className="w-3.5 h-3.5" />}
          >
            Live Monitor
          </Button>
        </div>
      </div>

      {/* Security Operations Workflow Stepper */}
      <WorkflowStepper currentStep="HUMAN_APPROVAL" />

      {/* Compact KPI Metric Cards Grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        {/* Total Events */}
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-3 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">TOTAL EVENTS</span>
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="text-lg font-bold font-mono text-slate-100">
            {formatNumber(metrics?.totalEvents ?? 0)}
          </div>
          <span className="text-[10px] text-slate-400 font-mono mt-0.5">Historical indexed total</span>
        </div>

        {/* Open Incidents */}
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-3 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">OPEN INCIDENTS</span>
            <Flame className="w-3.5 h-3.5 text-red-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-lg font-bold font-mono text-slate-100">
              {metrics?.openIncidents ?? 0}
            </span>
            <span className="text-[10px] font-mono font-bold text-red-400 bg-red-950/60 border border-red-800/80 px-1.5 py-0.2 rounded">
              {`${metrics?.criticalIncidents ?? 0} Critical`}
            </span>
          </div>
          <Link to="/incidents" className="text-[10px] text-cyan-400 hover:underline font-mono mt-0.5">
            View active triage →
          </Link>
        </div>

        {/* Critical Alerts */}
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-3 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">CRITICAL ALERTS</span>
            <ShieldAlert className="w-3.5 h-3.5 text-orange-400" />
          </div>
          <div className="text-lg font-bold font-mono text-orange-300">
            {metrics?.criticalAlerts ?? 0}
          </div>
          <span className="text-[10px] text-slate-400 font-mono mt-0.5">
            {metrics?.pendingApprovals ?? 0} pending SOAR
          </span>
        </div>

        {/* Assets Monitored */}
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-3 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">MONITORED ASSETS</span>
            <Server className="w-3.5 h-3.5 text-indigo-400" />
          </div>
          <div className="text-lg font-bold font-mono text-slate-100">
            {metrics?.monitoredAssets ?? 0}
          </div>
          <span className="text-[10px] text-slate-400 font-mono mt-0.5">
            {metrics?.healthyAssets ?? 0} online
          </span>
        </div>

        {/* Events Per Second */}
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-3 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">TELEMETRY EPS</span>
            <Radio className="w-3.5 h-3.5 text-cyan-400 live-indicator" />
          </div>
          <div className="text-lg font-bold font-mono text-cyan-400">
            {formatEps(metrics?.eventsPerSecond ?? currentEps ?? 0)}
          </div>
          <span className="text-[10px] text-cyan-400/70 font-mono mt-0.5">Rolling live rate</span>
        </div>

        {/* Evidence Trust */}
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-3 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">EVIDENCE TRUST</span>
            <Award className="w-3.5 h-3.5 text-emerald-400" />
          </div>
          <div className="flex items-baseline gap-1">
            <span className="text-lg font-bold font-mono text-emerald-400">
              {metrics?.averageEvidenceTrust ?? 0}
            </span>
            <span className="text-xs font-mono text-slate-500">/100</span>
          </div>
          <span className="text-[10px] text-emerald-400 font-mono mt-0.5">SHA-256 Validated</span>
        </div>
      </div>

      {/* Main Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Events Over Time Chart (2 Cols) */}
        <div className="lg:col-span-2">
          <EventsOverTimeChart onTimeSelect={(t) => console.log('Time window selected:', t)} />
        </div>

        {/* Severity Donut Chart (1 Col) */}
        <div>
          <SeverityDonutChart
            onSelectSeverity={(sev) => navigate(`/logs?severity=${sev}`)}
          />
        </div>
      </div>

      {/* Bottom Row: Active Incidents Spotlight + Connector Health */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Active Critical Incidents Workspace (2 Cols) */}
        <div className="lg:col-span-2">
          <Card
            title="CRITICAL INCIDENT INVESTIGATION QUEUE"
            subtitle="Prioritized alerts requiring analyst triage or automated response gating"
            action={
              <Link
                to="/incidents"
                className="text-xs text-cyan-400 hover:underline font-mono flex items-center gap-1"
              >
                <span>All Incidents ({incidents?.length ?? 0})</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            }
          >
            {incidentsLoading ? (
              <LoadingSpinner size="md" text="Loading incident queue..." />
            ) : (
              <div className="space-y-2.5">
                {activeCriticalIncidents.slice(0, 3).map((inc) => (
                  <div
                    key={inc.id}
                    className="p-3 bg-[#0a0f1d] hover:bg-[#121b2f] border border-[#182235] hover:border-[#2b3d60] rounded-lg transition-all flex flex-col md:flex-row md:items-center justify-between gap-3 group"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-bold font-mono text-cyan-400">{inc.id}</span>
                        <SeverityBadge severity={inc.severity} size="xs" />
                        <StatusBadge status={inc.status} size="xs" />
                        <span className="text-[10px] font-mono text-slate-400">
                          AI Confidence: <strong className="text-slate-200">{inc.confidence}%</strong>
                        </span>
                      </div>
                      <h4 className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
                        {inc.title}
                      </h4>
                      <div className="flex items-center gap-4 text-[11px] font-mono text-slate-400">
                        <span>Assets: <strong className="text-slate-300">{inc.affectedAssetNames.join(', ')}</strong></span>
                        <span>Analyst: <strong className="text-slate-300">{inc.assignedAnalyst}</strong></span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      <Link
                        to={`/incidents/${inc.id}`}
                        className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono font-medium transition-all inline-flex items-center gap-1 text-slate-200"
                      >
                        <span>Investigate</span>
                        <ExternalLink className="w-3 h-3" />
                      </Link>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>

        {/* Data Source Connector Health (1 Col) */}
        <div>
          <Card
            title="DATA SOURCE HEALTH & INGESTION"
            subtitle="Real-time telemetry connectors and ingestion lag monitoring"
            action={
              <Link
                to="/settings"
                className="text-xs text-cyan-400 hover:underline font-mono"
              >
                Manage
              </Link>
            }
          >
            {connectorsLoading ? (
              <LoadingSpinner size="sm" text="Polling connector telemetry..." />
            ) : (
              <div className="space-y-2 font-mono text-xs">
                {(connectors || []).map((conn) => (
                  <div
                    key={conn.id}
                    className="p-2.5 bg-[#0a0f1d] border border-[#182235] rounded flex items-center justify-between"
                  >
                    <div className="flex items-center gap-2.5">
                      <div
                        className={cn(
                          'w-2 h-2 rounded-full',
                          conn.status === 'CONNECTED'
                            ? 'bg-emerald-400'
                            : conn.status === 'WARNING'
                            ? 'bg-amber-400 animate-pulse'
                            : 'bg-red-400'
                        )}
                      />
                      <div>
                        <span className="font-semibold text-slate-200 block text-xs">
                          {conn.name}
                        </span>
                        <span className="text-[10px] text-slate-400 block font-sans">
                          {conn.status === 'CONNECTED' ? '● Connected' : '⚠ Delayed'} • Lag {conn.lagSeconds}s
                        </span>
                      </div>
                    </div>

                    <div className="text-right">
                      <span className="font-bold text-cyan-300 block text-xs">
                        {formatNumber(conn.eps)} EPS
                      </span>
                      <span className="text-[10px] text-slate-500 block">
                        {(conn.eventsProcessed / 1000000).toFixed(1)}M events
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
};
