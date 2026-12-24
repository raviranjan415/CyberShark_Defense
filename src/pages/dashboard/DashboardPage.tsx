import React, { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { connectorsApi } from '../../services/api/connectors';
import { incidentsApi } from '../../services/api/incidents';
import { engineApi, detectionEngineApi, systemHealthApi } from '../../services/api/engine';
import { vulnerabilitiesApi } from '../../services/api/vulnerabilities';
import { useLiveStreamStore } from '../../store/liveStreamStore';
import { formatEps, formatNumber } from '../../utils/formatters';
import { EventsOverTimeChart } from '../../components/charts/EventsOverTimeChart';
import { SeverityDonutChart } from '../../components/charts/SeverityDonutChart';
import { WorkflowStepper } from '../../components/soar/WorkflowStepper';
import { SocPerformanceSection } from '../../components/phase2/SocPerformanceSection';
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
  Bug,
  Crosshair,
  Share2,
  WifiOff,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const DashboardPage: React.FC = () => {
  const { currentEps } = useLiveStreamStore();
  const navigate = useNavigate();

  const {
    data: metrics,
    isError: metricsError,
    error: metricsErrorObj,
    refetch: refetchMetrics,
  } = useQuery<DashboardMetrics>({
    queryKey: ['dashboard-metrics'],
    queryFn: () => connectorsApi.getDashboardMetrics(),
    refetchInterval: 5000,
    retry: false,
  });

  const {
    data: sysHealth,
    isError: healthError,
    error: healthErrorObj,
    refetch: refetchHealth,
  } = useQuery({
    queryKey: ['dashboard-system-health'],
    queryFn: () => systemHealthApi.getSystemHealth(),
    refetchInterval: 10000,
    retry: false,
  });

  const {
    data: engineOverview,
    refetch: refetchEngine,
  } = useQuery({
    queryKey: ['dashboard-engine-overview'],
    queryFn: () => engineApi.getOverview(),
    refetchInterval: 10000,
    retry: false,
  });

  const {
    data: connectors,
    isLoading: connectorsLoading,
    isError: connectorsError,
    error: connectorsErrorObj,
  } = useQuery<ConnectorHealth[]>({
    queryKey: ['connectors-health'],
    queryFn: () => connectorsApi.getConnectors(),
    refetchInterval: 5000,
    retry: false,
  });

  const {
    data: incidents,
    isLoading: incidentsLoading,
    isError: incidentsError,
    error: incidentsErrorObj,
  } = useQuery<Incident[]>({
    queryKey: ['active-incidents'],
    queryFn: () => incidentsApi.getIncidents(),
    retry: false,
  });

  const { data: liveVulns, refetch: refetchVulns } = useQuery({
    queryKey: ['dashboard-live-vulns'],
    queryFn: () => vulnerabilitiesApi.getLiveVulnerabilities({ size: 6 }),
    refetchInterval: 30000,
    retry: false,
  });

  const { data: mitreMatrix, refetch: refetchMitre } = useQuery({
    queryKey: ['dashboard-mitre-live'],
    queryFn: () => detectionEngineApi.getMitreLiveMatrix(),
    refetchInterval: 30000,
    retry: false,
  });

  const refreshAll = () => {
    refetchMetrics();
    refetchHealth();
    refetchEngine();
    refetchVulns();
    refetchMitre();
  };

  const openIncidents = useMemo(
    () => (incidents || []).filter((i) => i.status !== 'CLOSED'),
    [incidents]
  );

  const activeCriticalIncidents = useMemo(
    () => openIncidents.filter((i) => (i.severity || '').toLowerCase() === 'critical'),
    [openIncidents]
  );

  const incidentSeverityCounts = useMemo(() => {
    if (metrics?.openIncidentsBySeverity && Object.keys(metrics.openIncidentsBySeverity).length > 0) {
      return metrics.openIncidentsBySeverity;
    }
    const counts: Record<string, number> = {};
    openIncidents.forEach((inc) => {
      const k = (inc.severity || 'medium').toLowerCase();
      counts[k] = (counts[k] || 0) + 1;
    });
    return counts;
  }, [metrics?.openIncidentsBySeverity, openIncidents]);

  const topMitreTechniques = useMemo(() => {
    const list = mitreMatrix?.techniques || [];
    return [...list].sort((a, b) => (b.hitCount || 0) - (a.hitCount || 0)).slice(0, 5);
  }, [mitreMatrix]);

  const engineComp = sysHealth?.components?.cybersharkEngine;
  const indexerComp = sysHealth?.components?.cybersharkIndexer || sysHealth?.components?.opensearch;
  const engineConnected = engineOverview?.engine_connected ?? engineComp?.engine_connected ?? true;
  const engineError =
    engineOverview?.engine_error ||
    engineComp?.engine_error ||
    mitreMatrix?.engine_error ||
    null;
  const indexerConnected =
    indexerComp?.connected ??
    liveVulns?.indexer_connected ??
    mitreMatrix?.indexer_connected ??
    true;
  const indexerError =
    liveVulns?.indexer_error ||
    mitreMatrix?.indexer_error ||
    null;

  const liveEvents24h = metrics?.totalEvents ?? sysHealth?.pipeline?.totalEventsIndexed ?? 0;
  const liveEps = metrics?.eventsPerSecond ?? sysHealth?.pipeline?.ingestionEps ?? currentEps ?? 0;
  const activeForwardersCount =
    engineOverview?.engine_connected && engineOverview.summary
      ? engineOverview.summary.active
      : sysHealth?.fleet?.activeForwarders ?? metrics?.onlineForwarders ?? 0;
  const offlineForwardersCount =
    engineOverview?.engine_connected && engineOverview.summary
      ? engineOverview.summary.disconnected
      : sysHealth?.fleet?.offlineForwarders ?? metrics?.offlineForwarders ?? 0;

  const apiFailureMsg =
    (metricsError && ((metricsErrorObj as any)?.response?.data?.detail || (metricsErrorObj as any)?.message || 'Failed to load dashboard metrics')) ||
    (healthError && ((healthErrorObj as any)?.response?.data?.detail || (healthErrorObj as any)?.message || 'Failed to load system health')) ||
    (connectorsError && ((connectorsErrorObj as any)?.response?.data?.detail || (connectorsErrorObj as any)?.message || 'Failed to load connector health')) ||
    (incidentsError && ((incidentsErrorObj as any)?.response?.data?.detail || (incidentsErrorObj as any)?.message || 'Failed to load incidents')) ||
    null;

  return (
    <div className="space-y-5">
      {/* Top Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#182235] pb-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-lg font-bold text-slate-100 tracking-wide font-mono uppercase">
              SECURITY OPERATIONS OVERVIEW
            </h1>
            <span className="text-[10px] font-mono px-2 py-0.5 bg-cyan-950/80 border border-cyan-800/80 text-cyan-300 rounded font-semibold">
              REAL-TIME SOC CONSOLE
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Global telemetry correlation, CSQL event indexing, live CyberShark forwarder telemetry, CVE exposure, and SOAR orchestration.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/evidence-graph"
            className="px-2.5 py-1 bg-[#121b2f] hover:bg-indigo-600/80 border border-[#1f2d47] rounded text-xs font-mono text-indigo-300 hover:text-white inline-flex items-center gap-1.5 transition-colors"
          >
            <Share2 className="w-3.5 h-3.5" />
            <span>Attack Graph</span>
          </Link>
          <Button
            variant="secondary"
            size="xs"
            onClick={refreshAll}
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

      {/* Explicit API Error Banner */}
      {apiFailureMsg && (
        <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg text-xs font-mono text-red-200 flex items-center justify-between gap-3">
          <span>API Error: {apiFailureMsg}</span>
          <Button variant="secondary" size="xs" onClick={refreshAll}>
            Retry
          </Button>
        </div>
      )}

      {/* Honest Engine / Indexer Diagnostic Banner */}
      {(!engineConnected || !indexerConnected) && (
        <div className="p-3 bg-amber-950/50 border border-amber-800/80 rounded-lg text-xs font-mono text-amber-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2">
            <WifiOff className="w-4 h-4 text-amber-400 flex-shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              {!engineConnected && (
                <div>
                  <strong>CyberShark Engine (:55000) Offline:</strong>{' '}
                  {engineError || 'Live forwarder fleet counts and engine rules cannot be polled.'}
                </div>
              )}
              {!indexerConnected && (
                <div>
                  <strong>CyberShark Indexer (:9200) Offline:</strong>{' '}
                  {indexerError || 'Live OpenSearch event histograms and CVE indices are unavailable.'}
                </div>
              )}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Link to="/system-health" className="text-cyan-300 hover:underline">
              Inspect System Health
            </Link>
            <Button variant="secondary" size="xs" onClick={refreshAll} leftIcon={<RefreshCw className="w-3 h-3" />}>
              Retry
            </Button>
          </div>
        </div>
      )}

      {/* Compact KPI Metric Cards Grid with Live Drilldowns */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        {/* Live Events 24h -> /search */}
        <Link
          to="/search"
          className="bg-[#0e1526] hover:bg-[#121b2f] border border-[#1f2d47] hover:border-cyan-700/70 rounded-lg p-3 flex flex-col justify-between transition-colors"
        >
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">LIVE EVENTS (24H)</span>
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="text-lg font-bold font-mono text-slate-100">
            {formatNumber(liveEvents24h)}
          </div>
          <span className="text-[10px] text-cyan-400 font-mono mt-0.5">Search in CSQL →</span>
        </Link>

        {/* Open Incidents -> /incidents */}
        <Link
          to="/incidents"
          className="bg-[#0e1526] hover:bg-[#121b2f] border border-[#1f2d47] hover:border-cyan-700/70 rounded-lg p-3 flex flex-col justify-between transition-colors"
        >
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">OPEN INCIDENTS</span>
            <Flame className="w-3.5 h-3.5 text-red-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-lg font-bold font-mono text-slate-100">
              {metrics?.openIncidents ?? openIncidents.length}
            </span>
            <span className="text-[10px] font-mono font-bold text-red-400 bg-red-950/60 border border-red-800/80 px-1.5 py-0.2 rounded">
              {`${metrics?.criticalIncidents ?? activeCriticalIncidents.length} Critical`}
            </span>
          </div>
          <span className="text-[10px] text-cyan-400 font-mono mt-0.5">View active triage →</span>
        </Link>

        {/* Critical Alerts & SOAR -> /ai-soar */}
        <Link
          to="/ai-soar"
          className="bg-[#0e1526] hover:bg-[#121b2f] border border-[#1f2d47] hover:border-cyan-700/70 rounded-lg p-3 flex flex-col justify-between transition-colors"
        >
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">CRITICAL ALERTS</span>
            <ShieldAlert className="w-3.5 h-3.5 text-orange-400" />
          </div>
          <div className="text-lg font-bold font-mono text-orange-300">
            {metrics?.criticalAlerts ?? 0}
          </div>
          <span className="text-[10px] text-cyan-400 font-mono mt-0.5">
            {metrics?.pendingApprovals ?? 0} pending SOAR →
          </span>
        </Link>

        {/* Active CyberShark Forwarders -> /forwarders */}
        <Link
          to="/forwarders"
          className="bg-[#0e1526] hover:bg-[#121b2f] border border-[#1f2d47] hover:border-cyan-700/70 rounded-lg p-3 flex flex-col justify-between transition-colors"
        >
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">FORWARDERS ACTIVE</span>
            <Server className="w-3.5 h-3.5 text-indigo-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-lg font-bold font-mono text-emerald-400">{activeForwardersCount}</span>
            <span className="text-[10px] font-mono text-amber-400">{offlineForwardersCount} offline</span>
          </div>
          <span className="text-[10px] text-cyan-400 font-mono mt-0.5">
            Manage fleet ({metrics?.monitoredAssets ?? 0} assets) →
          </span>
        </Link>

        {/* Live Telemetry EPS -> /system-health */}
        <Link
          to="/system-health"
          className="bg-[#0e1526] hover:bg-[#121b2f] border border-[#1f2d47] hover:border-cyan-700/70 rounded-lg p-3 flex flex-col justify-between transition-colors"
        >
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">LIVE EPS</span>
            <Radio className="w-3.5 h-3.5 text-cyan-400 live-indicator" />
          </div>
          <div className="text-lg font-bold font-mono text-cyan-400">
            {formatEps(liveEps)}
          </div>
          <span className="text-[10px] text-cyan-400/80 font-mono mt-0.5">Pipeline diagnostics →</span>
        </Link>

        {/* Live CVE Exposure -> /vulnerabilities */}
        <Link
          to="/vulnerabilities"
          className="bg-[#0e1526] hover:bg-[#121b2f] border border-[#1f2d47] hover:border-cyan-700/70 rounded-lg p-3 flex flex-col justify-between transition-colors"
        >
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[10px] font-mono uppercase tracking-wider">CVE EXPOSURE</span>
            <Bug className="w-3.5 h-3.5 text-rose-400" />
          </div>
          <div className="flex items-baseline gap-1.5">
            <span className="text-lg font-bold font-mono text-rose-300">
              {liveVulns?.total ?? 0}
            </span>
            <span className="text-[10px] font-mono text-slate-400">live CVEs</span>
          </div>
          <span className="text-[10px] text-cyan-400 font-mono mt-0.5">Inspect vulnerabilities →</span>
        </Link>
      </div>

      {/* Main Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2">
          <EventsOverTimeChart
            onTimeSelect={(timeWindow) => navigate(`/search?timeRange=${encodeURIComponent(timeWindow)}`)}
          />
        </div>

        <div>
          <SeverityDonutChart
            countsBySeverity={incidentSeverityCounts}
            title="OPEN INCIDENTS BY SEVERITY"
            onSelectSeverity={(sev) => navigate(`/incidents?severity=${sev}`)}
          />
        </div>
      </div>

      {/* Middle Row: Active Critical Incidents + Data Source Health */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2">
          <Card
            title="CRITICAL INCIDENT INVESTIGATION QUEUE"
            subtitle="Prioritized live incidents requiring analyst triage or automated containment gating"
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
            ) : activeCriticalIncidents.length === 0 ? (
              <div className="p-6 text-center text-xs font-mono text-slate-400">
                0 active critical incidents — telemetry is clear or run Live Alert Correlation under Incidents.
              </div>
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
                        to={`/evidence-graph?incidentId=${encodeURIComponent(inc.id)}`}
                        className="px-2.5 py-1.5 bg-[#121b2f] hover:bg-indigo-600/80 border border-[#23334d] rounded text-xs font-mono text-indigo-300 hover:text-white transition-colors"
                      >
                        Graph
                      </Link>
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

        {/* Data Source Health & Forwarders */}
        <div>
          <Card
            title="CYBERSHARK PIPELINE & FORWARDERS"
            subtitle="Live telemetry connectors and ingestion lag monitoring"
            action={
              <Link
                to="/system-health"
                className="text-xs text-cyan-400 hover:underline font-mono"
              >
                Health
              </Link>
            }
          >
            {connectorsLoading ? (
              <LoadingSpinner size="sm" text="Polling connector telemetry..." />
            ) : (connectors || []).length === 0 ? (
              <div className="p-4 text-xs font-mono text-slate-400">
                No active telemetry connectors registered. Visit{' '}
                <Link to="/forwarders" className="text-cyan-400 hover:underline">Forwarders</Link> to enroll endpoints.
              </div>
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
                          {conn.status === 'CONNECTED' ? 'Connected' : conn.status} • Lag {conn.lagSeconds}s
                        </span>
                      </div>
                    </div>

                    <div className="text-right">
                      <span className="font-bold text-cyan-300 block text-xs">
                        {formatNumber(conn.eps)} EPS
                      </span>
                      <span className="text-[10px] text-slate-500 block">
                        {(conn.eventsProcessed || 0).toLocaleString()} events
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      </div>

      {/* Bottom Row: Top MITRE ATT&CK, Live CVE Exposure, Top Rules, Top Hosts/Users */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 font-mono text-xs">
        <Card
          title="TOP MITRE ATT&CK TECHNIQUES"
          subtitle="Live indexed technique hits"
          action={
            <Link to="/detection-engineering" className="text-[11px] text-cyan-400 hover:underline">
              Matrix →
            </Link>
          }
        >
          <div className="space-y-1.5">
            {topMitreTechniques.length === 0 ? (
              <span className="text-slate-500">0 MITRE technique hits recorded</span>
            ) : (
              topMitreTechniques.map((tech) => (
                <Link
                  key={tech.id}
                  to={`/search?q=${encodeURIComponent(`rule.mitre.id = "${tech.id}"`)}`}
                  className="flex items-center justify-between gap-2 p-1 rounded hover:bg-[#121b2f] transition-colors"
                >
                  <span className="inline-flex items-center gap-1.5 text-slate-300 truncate">
                    <Crosshair className="w-3 h-3 text-indigo-400 flex-shrink-0" />
                    <span className="text-cyan-300 font-bold">{tech.id}</span>
                    <span className="truncate">{tech.name}</span>
                  </span>
                  <span className="text-indigo-300 font-bold flex-shrink-0">{tech.hitCount}</span>
                </Link>
              ))
            )}
          </div>
        </Card>

        <Card
          title="LIVE CVE EXPOSURE SUMMARY"
          subtitle={`${liveVulns?.total ?? 0} total live detections`}
          action={
            <Link to="/vulnerabilities" className="text-[11px] text-cyan-400 hover:underline">
              All CVEs →
            </Link>
          }
        >
          <div className="space-y-1.5">
            {(liveVulns?.vulnerabilities || []).length === 0 ? (
              <span className="text-slate-500">
                {liveVulns && !liveVulns.indexer_connected
                  ? 'CyberShark Indexer offline — 0 CVEs polled'
                  : '0 live CVEs detected'}
              </span>
            ) : (
              (liveVulns?.vulnerabilities || []).slice(0, 4).map((v) => (
                <Link
                  key={v.id}
                  to={`/vulnerabilities/${encodeURIComponent(v.cveId || v.id)}`}
                  className="flex items-center justify-between gap-2 p-1 rounded hover:bg-[#121b2f] transition-colors"
                >
                  <span className="text-rose-300 font-bold truncate">{v.cveId}</span>
                  <div className="flex items-center gap-1.5 flex-shrink-0">
                    <span className="text-[10px] text-slate-400">{v.affectedAssetName || v.affectedAgentId || 'Fleet'}</span>
                    <SeverityBadge severity={v.severity} size="xs" />
                  </div>
                </Link>
              ))
            )}
          </div>
        </Card>

        <Card
          title="TOP TRIGGERED RULES"
          subtitle="Most frequent detection alerts"
          action={
            <Link to="/search" className="text-[11px] text-cyan-400 hover:underline">
              Hunt →
            </Link>
          }
        >
          <div className="space-y-1">
            {(metrics?.topTriggeredRules || []).length === 0 ? (
              <span className="text-slate-500">0 rules triggered yet</span>
            ) : (
              (metrics?.topTriggeredRules || []).slice(0, 4).map((r, idx) => (
                <Link
                  key={idx}
                  to={`/search?q=${encodeURIComponent(`rule.description ~ "${r.rule}"`)}`}
                  className="flex items-center justify-between gap-2 p-1 rounded hover:bg-[#121b2f] transition-colors"
                >
                  <span className="text-slate-300 truncate">{r.rule}</span>
                  <span className="text-cyan-400 font-bold">{r.count}</span>
                </Link>
              ))
            )}
          </div>
        </Card>

        <Card
          title="TOP TARGETED HOSTS & USERS"
          subtitle="24h telemetry distribution"
          action={
            <Link to="/assets" className="text-[11px] text-cyan-400 hover:underline">
              Assets →
            </Link>
          }
        >
          <div className="space-y-1.5">
            {(metrics?.topTargetedHosts || []).slice(0, 2).map((h, idx) => (
              <Link
                key={`host-${idx}`}
                to={`/search?q=${encodeURIComponent(`host = "${h.host}"`)}`}
                className="flex items-center justify-between gap-2 p-1 rounded hover:bg-[#121b2f]"
              >
                <span className="text-slate-300 truncate">Host: {h.host}</span>
                <span className="text-orange-400 font-bold">{h.count}</span>
              </Link>
            ))}
            {(metrics?.topTargetedUsers || []).slice(0, 2).map((u, idx) => (
              <Link
                key={`user-${idx}`}
                to={`/search?q=${encodeURIComponent(`user = "${u.user}"`)}`}
                className="flex items-center justify-between gap-2 p-1 rounded hover:bg-[#121b2f]"
              >
                <span className="text-slate-300 truncate">User: {u.user}</span>
                <span className="text-amber-300 font-bold">{u.count}</span>
              </Link>
            ))}
            {(metrics?.topTargetedHosts || []).length === 0 &&
              (metrics?.topTargetedUsers || []).length === 0 && (
                <div className="flex items-center justify-between text-slate-500">
                  <span>Evidence Trust Score</span>
                  <span className="text-emerald-400 font-bold inline-flex items-center gap-1">
                    <Award className="w-3 h-3" />
                    {metrics?.averageEvidenceTrust ?? 0}/100
                  </span>
                </div>
              )}
          </div>
        </Card>
      </div>

      {/* Phase 2 Enterprise SOC Performance, SLA & Host Telemetry */}
      <SocPerformanceSection />
    </div>
  );
};
