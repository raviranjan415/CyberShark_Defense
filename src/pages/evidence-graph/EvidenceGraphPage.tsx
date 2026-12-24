import React, { useState, useMemo, useEffect } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import {
  dfirApi,
  AttackGraphNode,
  AttackGraphEdge,
  AttackGraphTimelineEvent,
} from '../../services/api/dfir';
import { incidentsApi } from '../../services/api/incidents';
import { evidenceApi } from '../../services/api/evidence';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimestamp } from '../../utils/formatters';
import {
  Share2,
  RefreshCw,
  Search,
  Server,
  User,
  Radio,
  Flame,
  Bug,
  Globe2,
  FileCheck2,
  Crosshair,
  Sparkles,
  Zap,
  Lock,
  Terminal,
  FileCode2,
  GitBranch,
  Clock,
  AlertTriangle,
  WifiOff,
  ZoomIn,
  ZoomOut,
  Download,
  ChevronLeft,
  ChevronRight,
  MessageSquare,
} from 'lucide-react';
import { cn } from '../../utils/cn';

type PositionedNode = AttackGraphNode & { x: number; y: number };

const normalizeEntityType = (rawType?: string): string => {
  const t = (rawType || 'unknown').trim();
  const lower = t.toLowerCase();
  switch (lower) {
    case 'asset':
    case 'host':
      return 'host';
    case 'user':
      return 'user';
    case 'ip':
    case 'src_ip':
      return 'src_ip';
    case 'dst_ip':
      return 'dst_ip';
    case 'process':
      return 'process';
    case 'file':
      return 'file';
    case 'cve':
      return 'cve';
    case 'mitre':
      return 'mitre';
    case 'incident':
      return 'incident';
    case 'evidence':
      return 'evidence';
    case 'threat':
      return 'threat';
    case 'aidecision':
      return 'aidecision';
    case 'soaraction':
      return 'soaraction';
    case 'policy':
      return 'policy';
    default:
      return lower;
  }
};

const COLUMN_X_BY_TYPE: Record<string, number> = {
  src_ip: 95,
  dst_ip: 145,
  threat: 95,
  user: 260,
  host: 315,
  process: 485,
  file: 525,
  cve: 485,
  evidence: 525,
  incident: 685,
  mitre: 715,
  aidecision: 845,
  soaraction: 845,
  policy: 845,
};

const computeDeterministicPositions = (nodes: AttackGraphNode[]): PositionedNode[] => {
  const buckets = new Map<number, AttackGraphNode[]>();

  nodes.forEach((node) => {
    const norm = normalizeEntityType(node.entityType || node.type);
    const colX = COLUMN_X_BY_TYPE[norm] ?? 485;
    const bucketKey = Math.round(colX / 160);
    const existing = buckets.get(bucketKey) || [];
    existing.push(node);
    buckets.set(bucketKey, existing);
  });

  const positioned = new Map<string, { x: number; y: number }>();
  const minY = 56;
  const maxY = 418;

  buckets.forEach((bucketNodes) => {
    const sorted = [...bucketNodes].sort((a, b) => a.id.localeCompare(b.id));
    const count = sorted.length;
    sorted.forEach((node, idx) => {
      const norm = normalizeEntityType(node.entityType || node.type);
      const baseX = COLUMN_X_BY_TYPE[norm] ?? 485;
      const staggerX = count > 4 ? (idx % 2 === 0 ? -18 : 18) : 0;
      const y =
        count === 1
          ? 235
          : Math.round(minY + (idx * (maxY - minY)) / Math.max(1, count - 1));
      positioned.set(node.id, { x: baseX + staggerX, y });
    });
  });

  return nodes.map((node) => {
    const coords = positioned.get(node.id) || { x: 460, y: 235 };
    return {
      ...node,
      x: coords.x,
      y: coords.y,
    };
  });
};

const buildFallbackCsqlPivot = (node: AttackGraphNode): string => {
  if (node.csql_pivot_query && node.csql_pivot_query.trim()) {
    return node.csql_pivot_query;
  }
  const key = node.entityKey || node.label || node.id;
  const safeKey = key.replace(/"/g, '\\"');
  const norm = normalizeEntityType(node.entityType || node.type);
  switch (norm) {
    case 'src_ip':
      return `src_ip = "${safeKey}"`;
    case 'dst_ip':
      return `dst_ip = "${safeKey}"`;
    case 'host':
      return `host = "${safeKey}"`;
    case 'user':
      return `user = "${safeKey}"`;
    case 'process':
      return `process = "${safeKey}"`;
    case 'file':
      return `file.path = "${safeKey}"`;
    case 'mitre':
      return `rule.mitre.id = "${safeKey}"`;
    case 'cve':
      return `vulnerability.cve = "${safeKey}"`;
    default:
      return `"${safeKey}"`;
  }
};

const computeStartTimeIso = (rangeKey: string): string | undefined => {
  const now = Date.now();
  switch (rangeKey) {
    case '1h':
      return new Date(now - 60 * 60 * 1000).toISOString();
    case '24h':
      return new Date(now - 24 * 60 * 60 * 1000).toISOString();
    case '7d':
      return new Date(now - 7 * 24 * 60 * 60 * 1000).toISOString();
    default:
      return undefined;
  }
};

const TYPE_FILTER_OPTIONS = [
  { id: 'all', label: 'All Entities' },
  { id: 'host', label: 'Host' },
  { id: 'user', label: 'User' },
  { id: 'src_ip', label: 'Src IP' },
  { id: 'dst_ip', label: 'Dst IP' },
  { id: 'process', label: 'Process' },
  { id: 'file', label: 'File' },
  { id: 'cve', label: 'CVE' },
  { id: 'mitre', label: 'MITRE' },
  { id: 'incident', label: 'Incident' },
  { id: 'evidence', label: 'Evidence' },
];

export const EvidenceGraphPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialIncidentId = searchParams.get('incidentId') || '';
  const initialCaseId = searchParams.get('caseId') || '';

  const [incidentFilter, setIncidentFilter] = useState<string>(initialIncidentId);
  const [caseFilter, setCaseFilter] = useState<string>(initialCaseId);
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [timeRange, setTimeRange] = useState<string>('24h');
  const [includeLive, setIncludeLive] = useState<boolean>(true);
  const [activeTypeFilter, setActiveTypeFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [zoomLevel, setZoomLevel] = useState<number>(1);
  const [panOffset, setPanOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [panOrigin, setPanOrigin] = useState<{ x: number; y: number } | null>(null);
  const [epistemicFilter, setEpistemicFilter] = useState<string>('all');
  const [maxNodesLimit, setMaxNodesLimit] = useState<number>(150);
  const [timelineStepIdx, setTimelineStepIdx] = useState<number>(0);
  const [annotationType, setAnnotationType] = useState<'CONFIRMED_OBSERVATION' | 'ANALYST_HYPOTHESIS' | 'AI_INFERENCE' | 'MISSING_INFORMATION'>('ANALYST_HYPOTHESIS');
  const [annotationText, setAnnotationText] = useState('');
  const [annotationEvidenceId, setAnnotationEvidenceId] = useState('');

  const [selectedNode, setSelectedNode] = useState<AttackGraphNode | null>(null);
  const [selectedLink, setSelectedLink] = useState<AttackGraphEdge | null>(null);
  const [expandedNodes, setExpandedNodes] = useState<AttackGraphNode[]>([]);
  const [expandedEdges, setExpandedEdges] = useState<AttackGraphEdge[]>([]);
  const [expandedTimeline, setExpandedTimeline] = useState<AttackGraphTimelineEvent[]>([]);
  const [expandNotice, setExpandNotice] = useState<string | null>(null);

  useEffect(() => {
    const paramIncident = searchParams.get('incidentId') || '';
    const paramCase = searchParams.get('caseId') || '';
    if (paramIncident !== incidentFilter) setIncidentFilter(paramIncident);
    if (paramCase !== caseFilter) setCaseFilter(paramCase);
  }, [searchParams]);

  const startTimeIso = useMemo(() => computeStartTimeIso(timeRange), [timeRange]);

  const { data: incidentsList } = useQuery({
    queryKey: ['incidents-list-for-graph'],
    queryFn: incidentsApi.getIncidents,
    retry: false,
  });

  const {
    data: graphData,
    isLoading,
    isFetching,
    isError,
    error,
    refetch,
  } = useQuery({
    queryKey: [
      'dfir-attack-graph',
      incidentFilter,
      caseFilter,
      severityFilter,
      timeRange,
      includeLive,
      maxNodesLimit,
    ],
    queryFn: () =>
      dfirApi.getAttackGraph({
        incidentId: incidentFilter || undefined,
        caseId: caseFilter || undefined,
        severity: severityFilter === 'all' ? undefined : severityFilter,
        startTime: startTimeIso,
        includeLive,
        maxNodes: maxNodesLimit,
        maxEdges: maxNodesLimit * 2,
        maxDepth: 3,
      }),
    retry: false,
  });

  const annotationsQ = useQuery({
    queryKey: ['dfir-graph-annotations', incidentFilter || caseFilter],
    queryFn: () => evidenceApi.getGraphAnnotations(incidentFilter || caseFilter || undefined),
    retry: false,
  });

  const annotationMut = useMutation({
    mutationFn: () =>
      evidenceApi.addGraphAnnotation({
        nodeId: selectedNode!.id,
        caseId: incidentFilter || caseFilter || undefined,
        epistemicType: annotationType,
        content: annotationText.trim(),
        evidenceIds: annotationEvidenceId.trim() ? [annotationEvidenceId.trim()] : [],
      }),
    onSuccess: () => {
      setAnnotationText('');
      setAnnotationEvidenceId('');
      annotationsQ.refetch();
      refetch();
    },
  });

  useEffect(() => {
    setExpandedNodes([]);
    setExpandedEdges([]);
    setExpandedTimeline([]);
    setExpandNotice(null);
    setSelectedNode(null);
    setSelectedLink(null);
  }, [incidentFilter, caseFilter, severityFilter, timeRange, includeLive]);

  const expandMutation = useMutation({
    mutationFn: (node: AttackGraphNode) =>
      dfirApi.expandAttackGraph({
        nodeId: node.id,
        entityType: node.entityType || node.type,
        entityValue: node.entityKey || node.label,
        severity: severityFilter === 'all' ? undefined : severityFilter,
        startTime: startTimeIso,
      }),
    onSuccess: (res) => {
      setExpandedNodes((prev) => {
        const map = new Map<string, AttackGraphNode>();
        prev.forEach((n) => map.set(n.id, n));
        (res.nodes || []).forEach((n) => map.set(n.id, n));
        return Array.from(map.values());
      });
      setExpandedEdges((prev) => {
        const seen = new Set(prev.map((e) => `${e.source}->${e.target}:${e.relationship}`));
        const merged = [...prev];
        (res.edges || res.links || []).forEach((e) => {
          const sig = `${e.source}->${e.target}:${e.relationship}`;
          if (!seen.has(sig)) {
            seen.add(sig);
            merged.push(e);
          }
        });
        return merged;
      });
      setExpandedTimeline((prev) => {
        const seen = new Set(prev.map((t) => `${t.timestamp}:${t.source}:${t.target}:${t.relationship}`));
        const merged = [...prev];
        (res.timeline || []).forEach((t) => {
          const sig = `${t.timestamp}:${t.source}:${t.target}:${t.relationship}`;
          if (!seen.has(sig)) {
            seen.add(sig);
            merged.push(t);
          }
        });
        return merged;
      });
      setExpandNotice(
        `Expanded ${res.nodeCount} related nodes & ${res.edgeCount} edges from ${res.rootNodeId}`
      );
    },
  });

  const mergedNodes = useMemo(() => {
    const map = new Map<string, AttackGraphNode>();
    (graphData?.nodes || []).forEach((n) => map.set(n.id, n));
    expandedNodes.forEach((n) => {
      if (!map.has(n.id)) map.set(n.id, n);
    });
    return Array.from(map.values());
  }, [graphData, expandedNodes]);

  const mergedEdges = useMemo(() => {
    const base = graphData?.edges || graphData?.links || [];
    const seen = new Set<string>();
    const combined: AttackGraphEdge[] = [];
    [...base, ...expandedEdges].forEach((e) => {
      const sig = `${e.source}->${e.target}:${e.relationship}`;
      if (!seen.has(sig)) {
        seen.add(sig);
        combined.push(e);
      }
    });
    return combined;
  }, [graphData, expandedEdges]);

  const mergedTimeline = useMemo(() => {
    const base = graphData?.timeline || [];
    const seen = new Set<string>();
    const combined: AttackGraphTimelineEvent[] = [];
    [...base, ...expandedTimeline].forEach((t) => {
      const sig = `${t.timestamp}:${t.source}:${t.target}:${t.relationship}`;
      if (!seen.has(sig)) {
        seen.add(sig);
        combined.push(t);
      }
    });
    return combined.sort((a, b) => (a.timestamp || '').localeCompare(b.timestamp || ''));
  }, [graphData, expandedTimeline]);

  const layoutNodes = useMemo(
    () => computeDeterministicPositions(mergedNodes),
    [mergedNodes]
  );

  const visibleNodes = useMemo(() => {
    return layoutNodes.filter((node) => {
      const normType = normalizeEntityType(node.entityType || node.type);
      if (activeTypeFilter !== 'all' && normType !== activeTypeFilter) return false;
      if (epistemicFilter !== 'all' && (node.epistemicType || 'CONFIRMED_OBSERVATION') !== epistemicFilter) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          node.label.toLowerCase().includes(q) ||
          (node.subLabel && node.subLabel.toLowerCase().includes(q)) ||
          (node.entityKey && node.entityKey.toLowerCase().includes(q)) ||
          normType.includes(q)
        );
      }
      return true;
    });
  }, [layoutNodes, activeTypeFilter, epistemicFilter, searchQuery]);

  const visibleNodeIds = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleLinks = useMemo(() => {
    return mergedEdges.filter(
      (l) => visibleNodeIds.has(l.source) && visibleNodeIds.has(l.target)
    );
  }, [mergedEdges, visibleNodeIds]);

  const getNodeColor = (rawType: string) => {
    switch (normalizeEntityType(rawType)) {
      case 'incident':
        return '#ef4444';
      case 'host':
        return '#06b6d4';
      case 'evidence':
        return '#10b981';
      case 'threat':
        return '#f97316';
      case 'mitre':
        return '#818cf8';
      case 'aidecision':
        return '#a855f7';
      case 'soaraction':
        return '#eab308';
      case 'user':
        return '#38bdf8';
      case 'src_ip':
        return '#f43f5e';
      case 'dst_ip':
        return '#fb7185';
      case 'process':
        return '#c084fc';
      case 'file':
        return '#34d399';
      case 'cve':
        return '#fb923c';
      case 'policy':
        return '#64748b';
      default:
        return '#94a3b8';
    }
  };

  const getNodeIcon = (rawType: string) => {
    switch (normalizeEntityType(rawType)) {
      case 'host':
        return <Server className="w-3.5 h-3.5" />;
      case 'user':
        return <User className="w-3.5 h-3.5" />;
      case 'src_ip':
      case 'dst_ip':
        return <Radio className="w-3.5 h-3.5" />;
      case 'process':
        return <Terminal className="w-3.5 h-3.5" />;
      case 'file':
        return <FileCode2 className="w-3.5 h-3.5" />;
      case 'incident':
        return <Flame className="w-3.5 h-3.5" />;
      case 'cve':
        return <Bug className="w-3.5 h-3.5" />;
      case 'threat':
        return <Globe2 className="w-3.5 h-3.5" />;
      case 'evidence':
        return <FileCheck2 className="w-3.5 h-3.5" />;
      case 'mitre':
        return <Crosshair className="w-3.5 h-3.5" />;
      case 'aidecision':
        return <Sparkles className="w-3.5 h-3.5" />;
      case 'soaraction':
        return <Zap className="w-3.5 h-3.5" />;
      case 'policy':
        return <Lock className="w-3.5 h-3.5" />;
      default:
        return <Share2 className="w-3.5 h-3.5" />;
    }
  };

  const handleIncidentSelection = (nextId: string) => {
    setIncidentFilter(nextId);
    const nextParams = new URLSearchParams(searchParams);
    if (nextId) nextParams.set('incidentId', nextId);
    else nextParams.delete('incidentId');
    setSearchParams(nextParams, { replace: true });
  };

  return (
    <div className="space-y-4 flex flex-col min-h-[calc(100vh-6.5rem)]">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-3.5 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded text-indigo-400">
            <Share2 className="w-5 h-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                INTERACTIVE ATTACK & EVIDENCE GRAPH
              </h1>
              <span className="text-[10px] font-mono px-1.5 py-0.5 bg-cyan-950/60 border border-cyan-800/80 text-cyan-300 rounded font-semibold">
                {mergedNodes.length} NODES · {mergedEdges.length} EDGES
              </span>
              {incidentFilter && (
                <span className="text-[10px] font-mono px-1.5 py-0.5 bg-red-950/60 border border-red-800/80 text-red-300 rounded font-semibold">
                  SCOPED: {incidentFilter}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Live DFIR correlation linking attacker infrastructure, compromised hosts, processes, files, CVEs, MITRE tactics, and evidence chain.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="xs"
            onClick={() => refetch()}
            isLoading={isFetching}
            leftIcon={<RefreshCw className="w-3 h-3" />}
          >
            Refresh Graph
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => setZoomLevel((z) => Math.min(1.5, Number((z + 0.1).toFixed(2))))}
            leftIcon={<ZoomIn className="w-3 h-3" />}
          >
            Zoom In
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => setZoomLevel((z) => Math.max(0.7, Number((z - 0.1).toFixed(2))))}
            leftIcon={<ZoomOut className="w-3 h-3" />}
          >
            Zoom Out
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => {
              const payload = JSON.stringify({ nodes: visibleNodes, edges: visibleLinks, timeline: mergedTimeline, metrics: graphData?.traversalMetrics }, null, 2);
              const blob = new Blob([payload], { type: 'application/json' });
              const url = URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.href = url;
              a.download = `cybershark_attack_graph_${incidentFilter || 'all'}.json`;
              a.click();
              URL.revokeObjectURL(url);
            }}
            leftIcon={<Download className="w-3 h-3" />}
          >
            Export JSON
          </Button>
          <Button
            variant="ghost"
            size="xs"
            onClick={() => {
              setZoomLevel(1);
              setPanOffset({ x: 0, y: 0 });
              setSelectedNode(null);
              setSelectedLink(null);
              setActiveTypeFilter('all');
              setEpistemicFilter('all');
              setSearchQuery('');
              setExpandedNodes([]);
              setExpandedEdges([]);
              setExpandedTimeline([]);
              setExpandNotice(null);
            }}
          >
            Reset
          </Button>
        </div>
      </div>

      {/* Live Engine / Indexer Connectivity Warnings */}
      {isError && (
        <div className="p-3 bg-red-950/60 border border-red-800/80 rounded-lg font-mono text-xs text-red-200 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400 flex-shrink-0" />
            <span>
              <strong>Attack Graph API Failed:</strong>{' '}
              {String((error as any)?.response?.data?.detail || (error as any)?.message || 'Unable to fetch /dfir/graph')}
            </span>
          </div>
          <Button variant="secondary" size="xs" onClick={() => refetch()}>
            Retry
          </Button>
        </div>
      )}

      {graphData && (!graphData.engine_connected || !graphData.indexer_connected) && (
        <div className="p-3 bg-amber-950/50 border border-amber-800/80 rounded-lg font-mono text-xs text-amber-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2">
            <WifiOff className="w-4 h-4 text-amber-400 flex-shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              {!graphData.indexer_connected && (
                <div>
                  <strong>CyberShark Indexer Offline:</strong>{' '}
                  {graphData.indexer_error || 'Live alert correlation overlay unavailable; displaying stored PostgreSQL graph entities only.'}
                </div>
              )}
              {!graphData.engine_connected && (
                <div>
                  <strong>CyberShark Engine Offline:</strong>{' '}
                  {graphData.engine_error || 'Live endpoint enrichment unavailable.'}
                </div>
              )}
            </div>
          </div>
          <Button variant="secondary" size="xs" onClick={() => refetch()} leftIcon={<RefreshCw className="w-3 h-3" />}>
            Retry Live Sync
          </Button>
        </div>
      )}

      {/* Filter & Scope Controls */}
      <div className="space-y-2.5 bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 flex-1 min-w-[200px] max-w-xs bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
            <Search className="w-3.5 h-3.5 text-slate-500" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search host, IP, user, MITRE, CVE..."
              className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
            />
          </div>

          <div className="flex items-center gap-1.5">
            <span className="text-slate-500 text-[11px]">Incident:</span>
            <select
              value={incidentFilter}
              onChange={(e) => handleIncidentSelection(e.target.value)}
              className="bg-[#121b2f] border border-[#1f2d47] text-xs text-slate-200 px-2 py-1.5 rounded focus:outline-none max-w-[220px]"
            >
              <option value="">All Correlated Incidents</option>
              {(incidentsList || []).map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.id} — {inc.title.slice(0, 34)}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <span className="text-slate-500 text-[11px]">Severity:</span>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-[#121b2f] border border-[#1f2d47] text-xs text-slate-200 px-2 py-1.5 rounded focus:outline-none"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <span className="text-slate-500 text-[11px]">Window:</span>
            {(['1h', '24h', '7d', 'all'] as const).map((win) => (
              <button
                key={win}
                onClick={() => setTimeRange(win)}
                className={cn(
                  'px-2 py-1 rounded text-[11px] transition-colors',
                  timeRange === win
                    ? 'bg-cyan-600 text-white font-bold'
                    : 'bg-[#121b2f] text-slate-400 hover:text-slate-200'
                )}
              >
                {win.toUpperCase()}
              </button>
            ))}
          </div>

          <select
            value={epistemicFilter}
            onChange={(e) => setEpistemicFilter(e.target.value)}
            className="bg-[#121b2f] border border-[#1f2d47] text-xs text-slate-200 px-2 py-1.5 rounded focus:outline-none"
            title="Filter by epistemic classification"
          >
            <option value="all">All Epistemic Tags</option>
            <option value="CONFIRMED_OBSERVATION">Confirmed Observation</option>
            <option value="ANALYST_HYPOTHESIS">Analyst Hypothesis</option>
            <option value="AI_INFERENCE">AI Inference</option>
            <option value="MISSING_INFORMATION">Missing Information</option>
          </select>

          <select
            value={maxNodesLimit}
            onChange={(e) => setMaxNodesLimit(Number(e.target.value))}
            className="bg-[#121b2f] border border-[#1f2d47] text-xs text-slate-200 px-2 py-1.5 rounded focus:outline-none"
            title="Bounded O(V+E) Graph Node Cap"
          >
            <option value={50}>Max 50 nodes</option>
            <option value={150}>Max 150 nodes</option>
            <option value={300}>Max 300 nodes</option>
          </select>

          <label className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer ml-auto">
            <input
              type="checkbox"
              checked={includeLive}
              onChange={(e) => setIncludeLive(e.target.checked)}
              className="rounded border-[#2a3b5c] bg-[#0c1220] text-cyan-500 focus:ring-0"
            />
            <span>Live Indexer Alerts</span>
          </label>
        </div>

        {/* Entity Type Pills */}
        <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar pt-1 border-t border-[#141f33]">
          {TYPE_FILTER_OPTIONS.map((t) => (
            <button
              key={t.id}
              onClick={() => setActiveTypeFilter(t.id)}
              className={cn(
                'px-2.5 py-0.5 rounded text-[11px] whitespace-nowrap transition-colors',
                activeTypeFilter === t.id
                  ? 'bg-cyan-600 text-white font-bold'
                  : 'bg-[#121b2f] text-slate-400 hover:text-slate-200'
              )}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Main Canvas & Inspection Drawer */}
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-4 gap-4 min-h-[460px]">
        {/* Graph Canvas Container (3 Cols) */}
        <div
          tabIndex={0}
          onKeyDown={(e) => {
            if (!visibleNodes.length) return;
            if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
              e.preventDefault();
              const idx = visibleNodes.findIndex((n) => n.id === selectedNode?.id);
              const nextIdx = e.key === 'ArrowRight'
                ? (idx + 1) % visibleNodes.length
                : (idx - 1 + visibleNodes.length) % visibleNodes.length;
              setSelectedNode(visibleNodes[nextIdx]);
              setSelectedLink(null);
            }
          }}
          onMouseDown={(e) => setPanOrigin({ x: e.clientX - panOffset.x, y: e.clientY - panOffset.y })}
          onMouseMove={(e) => {
            if (panOrigin) setPanOffset({ x: e.clientX - panOrigin.x, y: e.clientY - panOrigin.y });
          }}
          onMouseUp={() => setPanOrigin(null)}
          onMouseLeave={() => setPanOrigin(null)}
          className="lg:col-span-3 bg-[#0a0f1d] border border-[#1f2d47] rounded-lg overflow-hidden relative flex items-center justify-center p-4 cursor-grab active:cursor-grabbing focus:outline-none focus:border-cyan-600"
        >
          {isLoading ? (
            <LoadingSpinner size="lg" text="Correlating live attack graph entities..." />
          ) : visibleNodes.length === 0 ? (
            <EmptyState
              title="No Attack Graph Entities Matched"
              description={
                incidentFilter || severityFilter !== 'all' || activeTypeFilter !== 'all' || searchQuery
                  ? 'Try broadening the time window, clearing node filters, or running live alert correlation.'
                  : 'Run Correlate Live Alerts from Incidents or ingest security alerts to build the kill-chain graph.'
              }
              action={
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => {
                    setIncidentFilter('');
                    setSeverityFilter('all');
                    setActiveTypeFilter('all');
                    setSearchQuery('');
                    setTimeRange('all');
                    setSearchParams({}, { replace: true });
                  }}
                >
                  Reset Filters
                </Button>
              }
            />
          ) : (
            <svg
              className="w-full h-full min-h-[450px]"
              viewBox="0 0 920 480"
              style={{
                transform: `translate(${panOffset.x}px, ${panOffset.y}px) scale(${zoomLevel})`,
                transformOrigin: 'center center',
              }}
            >
              <defs>
                <pattern id="graphGrid" width="30" height="30" patternUnits="userSpaceOnUse">
                  <path d="M 30 0 L 0 0 0 30" fill="none" stroke="#131e33" strokeWidth="0.8" />
                </pattern>
                <marker
                  id="arrowhead"
                  markerWidth="8"
                  markerHeight="6"
                  refX="18"
                  refY="3"
                  orient="auto"
                >
                  <polygon points="0 0, 8 3, 0 6" fill="#4f6d9e" />
                </marker>
              </defs>
              <rect width="920" height="480" fill="url(#graphGrid)" />

              {/* Render Links / Edges */}
              {visibleLinks.map((link, idx) => {
                const sourceNode = layoutNodes.find((n) => n.id === link.source);
                const targetNode = layoutNodes.find((n) => n.id === link.target);
                if (!sourceNode || !targetNode) return null;

                const isLinkSelected =
                  selectedLink?.source === link.source &&
                  selectedLink?.target === link.target &&
                  selectedLink?.relationship === link.relationship;

                return (
                  <g
                    key={`${link.source}-${link.target}-${link.relationship}-${idx}`}
                    onClick={() => {
                      setSelectedLink(link);
                      setSelectedNode(null);
                    }}
                    className="cursor-pointer group"
                  >
                    <line
                      x1={sourceNode.x}
                      y1={sourceNode.y}
                      x2={targetNode.x}
                      y2={targetNode.y}
                      stroke={isLinkSelected ? '#06b6d4' : '#283d61'}
                      strokeWidth={isLinkSelected ? 2.5 : 1.5}
                      strokeDasharray={link.confidence < 85 ? '4 3' : 'none'}
                      markerEnd="url(#arrowhead)"
                      className="group-hover:stroke-cyan-400 transition-colors"
                    />
                    <text
                      x={(sourceNode.x + targetNode.x) / 2}
                      y={(sourceNode.y + targetNode.y) / 2 - 5}
                      fill={isLinkSelected ? '#38bdf8' : '#7a8da8'}
                      fontSize="9"
                      fontFamily="JetBrains Mono"
                      textAnchor="middle"
                      className="select-none pointer-events-none"
                    >
                      {link.relationship}
                    </text>
                  </g>
                );
              })}

              {/* Render Nodes */}
              {visibleNodes.map((node) => {
                const isSelected = selectedNode?.id === node.id;
                const nodeType = node.entityType || node.type;
                const color = getNodeColor(nodeType);
                const shortLabel =
                  node.label.length > 22 ? `${node.label.slice(0, 20)}..` : node.label;

                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x}, ${node.y})`}
                    onClick={() => {
                      setSelectedNode(node);
                      setSelectedLink(null);
                    }}
                    className="cursor-pointer group"
                  >
                    {isSelected && (
                      <circle
                        r="22"
                        fill="none"
                        stroke="#06b6d4"
                        strokeWidth="2"
                        opacity="0.85"
                        className="animate-pulse"
                      />
                    )}

                    <circle
                      r="16"
                      fill="#0c121e"
                      stroke={color}
                      strokeWidth={isSelected ? 2.5 : 1.75}
                      className="group-hover:scale-110 transition-transform"
                    />

                    <circle r="5" fill={color} />

                    <text
                      y="26"
                      fill={isSelected ? '#38bdf8' : '#e2e8f0'}
                      fontSize="10"
                      fontWeight="bold"
                      fontFamily="JetBrains Mono"
                      textAnchor="middle"
                      className="select-none pointer-events-none"
                    >
                      {shortLabel}
                    </text>

                    <text
                      y="37"
                      fill="#64748b"
                      fontSize="8"
                      fontFamily="JetBrains Mono"
                      textAnchor="middle"
                      className="select-none pointer-events-none uppercase"
                    >
                      {node.subLabel || normalizeEntityType(nodeType)}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}

          {/* Graph Helper Overlay */}
          <div className="absolute bottom-3 left-3 px-2.5 py-1 bg-[#090e18]/90 border border-[#1f2d47] rounded text-[10px] font-mono text-slate-400">
            Click any node to Expand Neighbors or Pivot to CSQL · Layered left-to-right kill-chain layout
          </div>
        </div>

        {/* Right Inspection Panel (1 Col) */}
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 font-mono text-xs overflow-y-auto space-y-4">
          <div className="border-b border-[#182235] pb-2 flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
              ENTITY INSPECTOR
            </h3>
            {expandNotice && (
              <span className="text-[10px] text-emerald-400">Expanded</span>
            )}
          </div>

          {expandNotice && (
            <div className="p-2 bg-emerald-950/40 border border-emerald-800/70 rounded text-[11px] text-emerald-300">
              {expandNotice}
            </div>
          )}

          {expandMutation.isError && (
            <div className="p-2 bg-red-950/50 border border-red-800/80 rounded text-[11px] text-red-300">
              Expansion failed:{' '}
              {String((expandMutation.error as any)?.response?.data?.detail || (expandMutation.error as any)?.message || 'Request failed')}
            </div>
          )}

          {selectedNode ? (
            <div className="space-y-3">
              <div className="p-2.5 bg-[#080d17] border border-[#182235] rounded space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-[10px] text-cyan-300 uppercase">
                    {getNodeIcon(selectedNode.entityType || selectedNode.type)}
                    {normalizeEntityType(selectedNode.entityType || selectedNode.type)}
                  </span>
                  {selectedNode.severity && (
                    <SeverityBadge severity={selectedNode.severity} size="xs" />
                  )}
                </div>
                <h4 className="text-sm font-bold text-slate-100 break-all">{selectedNode.label}</h4>
                {selectedNode.subLabel && (
                  <p className="text-[11px] text-slate-400 font-sans">{selectedNode.subLabel}</p>
                )}
                {selectedNode.entityKey && (
                  <div className="text-[10px] text-slate-500 break-all">
                    Key: <span className="text-slate-300">{selectedNode.entityKey}</span>
                  </div>
                )}
                <div className="text-[10px] pt-1">
                  <span className="px-1.5 py-0.5 rounded bg-indigo-950/70 border border-indigo-700/60 text-indigo-200">
                    {selectedNode.epistemicType || 'CONFIRMED_OBSERVATION'}
                  </span>
                </div>
              </div>

              {selectedNode.riskScore !== undefined && (
                <div className="flex justify-between bg-[#080d17] p-2 rounded border border-[#182235]">
                  <span className="text-slate-400">Risk Score:</span>
                  <span className="text-red-400 font-bold">{selectedNode.riskScore}/100</span>
                </div>
              )}

              {selectedNode.trustScore !== undefined && (
                <div className="flex justify-between bg-[#080d17] p-2 rounded border border-[#182235]">
                  <span className="text-slate-400">Evidence Trust:</span>
                  <span className="text-emerald-400 font-bold">{selectedNode.trustScore}/100</span>
                </div>
              )}

              {selectedNode.metadata && Object.keys(selectedNode.metadata).length > 0 && (
                <div className="p-2.5 bg-[#080d17] border border-[#182235] rounded space-y-1.5">
                  <div className="text-[10px] text-slate-500 uppercase">Attributes</div>
                  {Object.entries(selectedNode.metadata).slice(0, 8).map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-2 text-[11px]">
                      <span className="text-slate-500 truncate">{k}:</span>
                      <span className="text-slate-200 truncate text-right">{String(v)}</span>
                    </div>
                  ))}
                </div>
              )}

              {/* Primary Graph Actions */}
              <div className="space-y-2 pt-1">
                <Button
                  variant="primary"
                  size="xs"
                  className="w-full"
                  onClick={() => expandMutation.mutate(selectedNode)}
                  isLoading={expandMutation.isPending}
                  leftIcon={<GitBranch className="w-3.5 h-3.5" />}
                >
                  Expand Neighbors
                </Button>

                <Link
                  to={`/search?q=${encodeURIComponent(buildFallbackCsqlPivot(selectedNode))}`}
                  className="w-full py-1.5 px-3 bg-cyan-950/60 hover:bg-cyan-600 text-cyan-200 hover:text-white border border-cyan-800/80 rounded text-center inline-flex items-center justify-center gap-1.5 transition-colors text-xs font-semibold"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  <span>Pivot to CSQL →</span>
                </Link>

                {/* Node Epistemic Annotation Composer */}
                <div className="p-2.5 bg-[#080d17] border border-[#182235] rounded space-y-2">
                  <div className="text-[10px] text-slate-400 uppercase font-bold flex items-center gap-1">
                    <MessageSquare className="w-3 h-3 text-indigo-400" /> Epistemic Annotation
                  </div>
                  <select
                    value={annotationType}
                    onChange={(e) => setAnnotationType(e.target.value as any)}
                    className="w-full bg-[#0c1220] border border-[#1f2d47] rounded px-2 py-1 text-[11px] text-slate-200"
                  >
                    <option value="ANALYST_HYPOTHESIS">Analyst Hypothesis</option>
                    <option value="CONFIRMED_OBSERVATION">Confirmed Observation</option>
                    <option value="AI_INFERENCE">AI Inference</option>
                    <option value="MISSING_INFORMATION">Missing Information</option>
                  </select>
                  {annotationType === 'CONFIRMED_OBSERVATION' && (
                    <input
                      value={annotationEvidenceId}
                      onChange={(e) => setAnnotationEvidenceId(e.target.value)}
                      placeholder="Required Evidence ID (EVD-...)"
                      className="w-full bg-[#0c1220] border border-[#1f2d47] rounded px-2 py-1 text-[11px] text-slate-200"
                    />
                  )}
                  <textarea
                    rows={2}
                    value={annotationText}
                    onChange={(e) => setAnnotationText(e.target.value)}
                    placeholder="Record hypothesis or telemetry gap note..."
                    className="w-full bg-[#0c1220] border border-[#1f2d47] rounded px-2 py-1 text-[11px] text-slate-200 resize-none"
                  />
                  <Button
                    variant="secondary"
                    size="xs"
                    className="w-full"
                    disabled={!annotationText.trim() || (annotationType === 'CONFIRMED_OBSERVATION' && !annotationEvidenceId.trim())}
                    isLoading={annotationMut.isPending}
                    onClick={() => annotationMut.mutate()}
                  >
                    Save Node Annotation
                  </Button>
                  {((annotationsQ.data || []).filter((a) => a.nodeId === selectedNode.id)).map((ann) => (
                    <div key={ann.id} className="p-1.5 bg-[#0c1220] border border-[#182235] rounded text-[10px]">
                      <div className="text-indigo-300 font-bold">{ann.epistemicType} · {ann.author}</div>
                      <div className="text-slate-300">{ann.content}</div>
                    </div>
                  ))}
                </div>

                {normalizeEntityType(selectedNode.entityType || selectedNode.type) === 'host' && (
                  <Link
                    to={`/assets/${selectedNode.entityKey || selectedNode.id}`}
                    className="w-full py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] rounded text-center block transition-colors text-slate-200"
                  >
                    Open Asset Record →
                  </Link>
                )}
                {normalizeEntityType(selectedNode.entityType || selectedNode.type) === 'incident' && (
                  <Link
                    to={`/incidents/${selectedNode.entityKey || selectedNode.id}`}
                    className="w-full py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] rounded text-center block transition-colors text-slate-200"
                  >
                    Open Incident Workspace →
                  </Link>
                )}
                {normalizeEntityType(selectedNode.entityType || selectedNode.type) === 'evidence' && (
                  <Link
                    to={`/evidence/${selectedNode.entityKey || selectedNode.id}`}
                    className="w-full py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] rounded text-center block transition-colors text-slate-200"
                  >
                    Inspect Evidence Custody →
                  </Link>
                )}
              </div>
            </div>
          ) : selectedLink ? (
            <div className="space-y-3">
              <div className="p-2.5 bg-[#080d17] border border-[#182235] rounded space-y-1.5">
                <span className="text-[10px] text-slate-500 uppercase">Correlated Relationship</span>
                <h4 className="text-xs font-bold text-cyan-300 break-all">
                  {selectedLink.source} → {selectedLink.target}
                </h4>
                <div className="text-[11px] text-slate-300 font-sans">
                  Relationship: <strong>{selectedLink.relationship}</strong>
                </div>
                {selectedLink.description && (
                  <p className="text-[11px] text-slate-400 font-sans">{selectedLink.description}</p>
                )}
                <div className="text-[10px] text-slate-400">
                  Confidence: <strong className="text-emerald-400">{selectedLink.confidence}%</strong>
                </div>
              </div>

              {(selectedLink.supportingEvidenceIds?.length || selectedLink.evidenceId) && (
                <div className="space-y-2">
                  <span className="text-[10px] text-slate-400 uppercase block">Supporting Evidence</span>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedLink.evidenceId && <AICitationBadge evidenceId={selectedLink.evidenceId} />}
                    {(selectedLink.supportingEvidenceIds || []).map((ev) => (
                      <AICitationBadge key={ev} evidenceId={ev} />
                    ))}
                  </div>
                </div>
              )}

              {selectedLink.csql_pivot_query && (
                <Link
                  to={`/search?q=${encodeURIComponent(selectedLink.csql_pivot_query)}`}
                  className="w-full py-1.5 px-3 bg-cyan-950/60 hover:bg-cyan-600 text-cyan-200 hover:text-white border border-cyan-800/80 rounded text-center inline-flex items-center justify-center gap-1.5 transition-colors text-xs font-semibold"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  <span>Pivot Edge in CSQL →</span>
                </Link>
              )}
            </div>
          ) : (
            <div className="text-slate-500 text-xs text-center py-10 space-y-2">
              <p>Select any graph node or relationship edge to inspect forensic attributes, expand 1-hop neighbors, or pivot directly to CSQL.</p>
            </div>
          )}
        </div>
      </div>

      {/* Chronological Kill-Chain Timeline Strip */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-3.5 space-y-2.5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 font-mono text-xs">
            <Clock className="w-4 h-4 text-cyan-400" />
            <h3 className="font-semibold text-slate-200 uppercase tracking-wider">
              CHRONOLOGICAL KILL-CHAIN TIMELINE ({mergedTimeline.length})
            </h3>
            {graphData?.traversalMetrics && (
              <span className="text-[10px] px-2 py-0.5 rounded bg-[#121b2f] border border-[#1e2d47] text-slate-400">
                Rendered {graphData.traversalMetrics.renderedNodes}/{graphData.traversalMetrics.totalCandidateNodes} nodes (O(V+E))
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 text-[11px] font-mono">
            {mergedTimeline.length > 0 && (
              <div className="inline-flex items-center gap-1">
                <button
                  onClick={() => {
                    const nextIdx = Math.max(0, timelineStepIdx - 1);
                    setTimelineStepIdx(nextIdx);
                    const ev = mergedTimeline[nextIdx];
                    const n = layoutNodes.find((x) => x.id === ev?.target) || layoutNodes.find((x) => x.id === ev?.source);
                    if (n) { setSelectedNode(n); setSelectedLink(null); }
                  }}
                  className="px-2 py-0.5 rounded bg-[#121b2f] border border-[#1f2d47] text-slate-300 hover:text-white inline-flex items-center gap-1"
                >
                  <ChevronLeft className="w-3 h-3" /> Prev
                </button>
                <span className="text-cyan-300">Step {Math.min(timelineStepIdx + 1, mergedTimeline.length)}/{mergedTimeline.length}</span>
                <button
                  onClick={() => {
                    const nextIdx = Math.min(mergedTimeline.length - 1, timelineStepIdx + 1);
                    setTimelineStepIdx(nextIdx);
                    const ev = mergedTimeline[nextIdx];
                    const n = layoutNodes.find((x) => x.id === ev?.target) || layoutNodes.find((x) => x.id === ev?.source);
                    if (n) { setSelectedNode(n); setSelectedLink(null); }
                  }}
                  className="px-2 py-0.5 rounded bg-[#121b2f] border border-[#1f2d47] text-slate-300 hover:text-white inline-flex items-center gap-1"
                >
                  Next <ChevronRight className="w-3 h-3" />
                </button>
              </div>
            )}
            <span className="text-slate-500 hidden md:inline">
              Arrow keys navigate nodes · Drag canvas to pan
            </span>
          </div>
        </div>

        {mergedTimeline.length === 0 ? (
          <div className="text-xs font-mono text-slate-500 py-2">
            No chronological attack edges recorded for the current filter scope.
          </div>
        ) : (
          <div className="flex gap-2.5 overflow-x-auto pb-1">
            {mergedTimeline.map((item, idx) => {
              const targetNode = layoutNodes.find((n) => n.id === item.target) || layoutNodes.find((n) => n.id === item.source);
              return (
                <div
                  key={`${item.timestamp}-${item.source}-${item.target}-${idx}`}
                  onClick={() => {
                    if (targetNode) {
                      setSelectedNode(targetNode);
                      setSelectedLink(null);
                    }
                  }}
                  className="min-w-[260px] max-w-[300px] flex-shrink-0 p-2.5 bg-[#080d17] hover:bg-[#10182b] border border-[#182235] hover:border-cyan-700/80 rounded-lg cursor-pointer transition-colors space-y-1.5 font-mono"
                >
                  <div className="flex items-center justify-between gap-2 text-[10px]">
                    <span className="text-slate-400">{formatTimestamp(item.timestamp)}</span>
                    {item.severity && <SeverityBadge severity={item.severity} size="xs" />}
                  </div>
                  <div className="text-[11px] font-semibold text-cyan-300 truncate">
                    {item.sourceLabel || item.source} → {item.targetLabel || item.target}
                  </div>
                  <div className="text-[10px] text-slate-400 truncate">
                    {item.relationship}
                    {item.description ? ` · ${item.description}` : ''}
                  </div>
                  <div className="flex items-center justify-between pt-0.5 text-[10px]">
                    {item.evidenceId ? (
                      <AICitationBadge evidenceId={item.evidenceId} />
                    ) : (
                      <span className="text-slate-600">Live Correlation</span>
                    )}
                    {item.csql_pivot_query && (
                      <Link
                        to={`/search?q=${encodeURIComponent(item.csql_pivot_query)}`}
                        onClick={(e) => e.stopPropagation()}
                        className="text-cyan-400 hover:underline inline-flex items-center gap-1"
                      >
                        <Terminal className="w-3 h-3" />
                        CSQL
                      </Link>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
