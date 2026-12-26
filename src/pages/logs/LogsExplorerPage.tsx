import React, { useState, useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useSearchParams, Link } from 'react-router-dom';
import { eventsApi, NormalizedLogEvent } from '../../services/api/events';
import { aiApi, AISearchResponse } from '../../services/api/ai';
import { searchApi } from '../../services/api/search';
import { useAuthStore } from '../../store/authStore';
import { Severity } from '../../types';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { Button } from '../../components/ui/Button';
import { Drawer } from '../../components/ui/Drawer';
import { Tabs } from '../../components/ui/Tabs';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimeOnly, formatTimestamp } from '../../utils/formatters';
import {
  ScrollText,
  Search,
  ChevronLeft,
  ChevronRight,
  Copy,
  Check,
  Code,
  FileText,
  Sliders,
  ExternalLink,
  ShieldAlert,
  Sparkles,
  Bot,
  Filter,
  X,
  BarChart2,
  Download,
  Terminal,
  AlertTriangle,
  RefreshCw,
  BookmarkPlus,
  Code2,
} from 'lucide-react';
import { cn } from '../../utils/cn';

interface FilterChip {
  field: string;
  value: string;
}

function normalizeDisplayEvent(evt: NormalizedLogEvent) {
  const host = evt.host || evt.agent_name || '—';
  const hostIp = evt.host_ip || '';
  const sourceIp = evt.src_ip || evt.sourceIp || '—';
  const destinationIp = evt.dst_ip || evt.destinationIp || '—';
  const ruleId = evt.rule_id || '';
  const ruleName = evt.rule || '';
  const mitre = Array.isArray(evt.mitre) ? evt.mitre.join(', ') : (evt.mitre || '');
  const processName = evt.process || evt.processName || '';
  const filePath = evt.file || evt.filePath || '';
  const message = evt.message || evt.eventType || ruleName || 'Telemetry Event';
  return {
    host,
    hostIp,
    sourceIp,
    destinationIp,
    ruleId,
    ruleName,
    mitre,
    processName,
    filePath,
    message,
  };
}

export const LogsExplorerPage: React.FC = () => {
  const canSearchOrViewLogs = useAuthStore((s) => s.hasPermission('SEARCH') || s.hasPermission('VIEW_LOGS'));
  const [searchParams, setSearchParams] = useSearchParams();
  const initialSeverity = searchParams.get('severity') || 'all';
  const initialQuery = searchParams.get('q') || searchParams.get('query') || '';
  const initialBatchId = searchParams.get('batch_id') || '';

  // Search Modes: 'structured' (CSQL / Structured) vs 'nlp' (Natural Language English)
  const [searchMode, setSearchMode] = useState<'structured' | 'nlp'>('structured');

  // Structured Query States
  const [query, setQuery] = useState(initialQuery);
  const [batchId, setBatchId] = useState(initialBatchId);
  const [severity, setSeverity] = useState<string>(initialSeverity);
  const [source, setSource] = useState<string>('all');
  const [host, setHost] = useState<string>('');
  const [timePreset, setTimePreset] = useState<'all' | '15m' | '1h' | '24h' | '7d' | 'custom'>('24h');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [customStart, setCustomStart] = useState('');
  const [customEnd, setCustomEnd] = useState('');
  const [excludeFilters, setExcludeFilters] = useState<FilterChip[]>([]);
  const [page, setPage] = useState(1);
  const limit = 20;

  // Sync URL query params (?q=, ?query=, ?batch_id=, ?severity=)
  useEffect(() => {
    const nextQ = searchParams.get('q') || searchParams.get('query') || '';
    const nextBatch = searchParams.get('batch_id') || '';
    const nextSev = searchParams.get('severity');
    if (nextQ) setQuery(nextQ);
    if (nextBatch !== batchId) setBatchId(nextBatch);
    if (nextSev) setSeverity(nextSev);
    if (nextQ || nextBatch || nextSev) setPage(1);
  }, [searchParams]);

  // Drag and Drop Filter System
  const [activeFilters, setActiveFilters] = useState<FilterChip[]>([]);
  const [isDragOver, setIsDragOver] = useState(false);

  // NLP Search States
  const [nlQuery, setNlQuery] = useState('');
  const [nlResult, setNlResult] = useState<AISearchResponse | null>(null);
  const [nlError, setNlError] = useState<string | null>(null);
  const [isNlLoading, setIsNlLoading] = useState(false);

  // Detail Drawer & Feedback States
  const [selectedEvent, setSelectedEvent] = useState<NormalizedLogEvent | null>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<'normalized' | 'raw' | 'json'>('normalized');
  const [copied, setCopied] = useState(false);
  const [bookmarkNotice, setBookmarkNotice] = useState<string | null>(null);
  const [bookmarkError, setBookmarkError] = useState<string | null>(null);

  useEffect(() => {
    const clearRestricted = () => {
      setNlResult(null);
      setSelectedEvent(null);
      setDrawerOpen(false);
    };
    if (!canSearchOrViewLogs) clearRestricted();
    window.addEventListener('cybershark:clear_restricted_cache', clearRestricted);
    return () => window.removeEventListener('cybershark:clear_restricted_cache', clearRestricted);
  }, [canSearchOrViewLogs]);

  // Derive active filter overrides
  const effectiveSeverity = activeFilters.find((f) => f.field === 'severity')?.value || severity;
  const effectiveHost = activeFilters.find((f) => f.field === 'host')?.value || host;
  const effectiveSource = activeFilters.find((f) => f.field === 'source')?.value || source;
  const effectiveSourceIp = activeFilters.find((f) => f.field === 'sourceIp')?.value;

  // Compute start/end ISO bounds from preset
  const computedWindow = (() => {
    if (timePreset === 'custom') {
      return {
        startTime: customStart ? new Date(customStart).toISOString() : undefined,
        endTime: customEnd ? new Date(customEnd).toISOString() : undefined,
      };
    }
    if (timePreset === 'all') return { startTime: undefined, endTime: undefined };
    const msMap: Record<string, number> = {
      '15m': 15 * 60 * 1000,
      '1h': 60 * 60 * 1000,
      '24h': 24 * 60 * 60 * 1000,
      '7d': 7 * 24 * 60 * 60 * 1000,
    };
    const now = new Date();
    return {
      startTime: new Date(now.getTime() - (msMap[timePreset] || msMap['24h'])).toISOString(),
      endTime: now.toISOString(),
    };
  })();

  // Structured search via GET /api/v1/logs or POST /api/v1/logs/search (when excludeFilters active)
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: [
      'logs-explorer',
      query,
      batchId,
      effectiveSeverity,
      effectiveSource,
      effectiveHost,
      effectiveSourceIp,
      timePreset,
      sortOrder,
      customStart,
      customEnd,
      JSON.stringify(excludeFilters),
      page,
    ],
    queryFn: () => {
      const sharedParams = {
        query: [query.trim(), effectiveSource !== 'all' ? effectiveSource : ''].filter(Boolean).join(' ') || undefined,
        batchId: batchId.trim() || undefined,
        severity: effectiveSeverity !== 'all' ? effectiveSeverity : undefined,
        host: effectiveHost.trim() || undefined,
        sourceIp: effectiveSourceIp,
        startTime: computedWindow.startTime,
        endTime: computedWindow.endTime,
        sortOrder,
        excludeFilters,
        page,
        limit,
      };
      return excludeFilters.length > 0
        ? eventsApi.searchLogs(sharedParams)
        : eventsApi.getLogsGet(sharedParams);
    },
    enabled: searchMode === 'structured' && canSearchOrViewLogs,
  });

  // Query stats for frequency timeline
  const { data: statsData } = useQuery({
    queryKey: ['event-aggregations-timeline'],
    queryFn: () => eventsApi.getEventStats(24),
  });

  const totalPages = Math.ceil((data?.total || 0) / limit) || 1;

  // Handle Drag & Drop Filtering
  const handleDragStart = (e: React.DragEvent, field: string, value: string) => {
    e.dataTransfer.setData('application/json', JSON.stringify({ field, value }));
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    try {
      const dataStr = e.dataTransfer.getData('application/json');
      if (dataStr) {
        const item: FilterChip = JSON.parse(dataStr);
        addFilter(item.field, item.value);
      }
    } catch {
      // Ignore invalid drag data
    }
  };

  const addFilter = (field: string, value: string) => {
    if (!activeFilters.some((f) => f.field === field && f.value.toLowerCase() === value.toLowerCase())) {
      setActiveFilters((prev) => [...prev, { field, value }]);
      setPage(1);
    }
  };

  const removeFilter = (index: number) => {
    setActiveFilters((prev) => prev.filter((_, i) => i !== index));
    setPage(1);
  };

  const addExcludeFilter = (field: string, value: string) => {
    if (!excludeFilters.some((f) => f.field === field && f.value.toLowerCase() === value.toLowerCase())) {
      setExcludeFilters((prev) => [...prev, { field, value }]);
      setPage(1);
    }
  };

  const removeExcludeFilter = (index: number) => {
    setExcludeFilters((prev) => prev.filter((_, i) => i !== index));
    setPage(1);
  };

  const clearAllFilters = () => {
    setActiveFilters([]);
    setExcludeFilters([]);
    setSeverity('all');
    setSource('all');
    setHost('');
    setQuery('');
    setBatchId('');
    setSearchParams({});
    setPage(1);
  };

  const buildCsqlPivotQuery = (evt: NormalizedLogEvent): string => {
    const norm = normalizeDisplayEvent(evt);
    if (norm.ruleId) return `search rule_id="${norm.ruleId}" | head 50`;
    if (norm.host && norm.host !== '—') return `search host="${norm.host}" | head 50`;
    if (norm.sourceIp && norm.sourceIp !== '—') return `search src_ip="${norm.sourceIp}" | head 50`;
    return `search severity="${evt.severity || 'high'}" | head 50`;
  };

  const handleBookmarkEvent = async (evt: NormalizedLogEvent, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    const norm = normalizeDisplayEvent(evt);
    const evId = String(evt.id || evt._id || `log-${Date.now()}`);
    setBookmarkError(null);
    setBookmarkNotice(null);
    try {
      await searchApi.createBookmark({
        title: `${norm.ruleName || evt.eventType || 'Log Event'} (${norm.host})`,
        query: buildCsqlPivotQuery(evt),
        eventIds: [evId],
        severity: String(evt.severity || 'medium').toLowerCase(),
        notes: norm.message,
      });
      setBookmarkNotice(`Bookmarked log event ${evId} for incident promotion.`);
    } catch (err: any) {
      setBookmarkError(err?.response?.data?.detail || 'Failed to bookmark log row');
    }
  };

  // Handle NLP Search Execution
  const handleExecuteNlSearch = async (queryText: string) => {
    if (!queryText.trim()) return;
    setIsNlLoading(true);
    setNlError(null);
    try {
      const res = await aiApi.executeAISearch(queryText.trim());
      setNlResult(res);
    } catch (err: any) {
      const detail = err?.response?.data?.detail || err?.message || 'Natural language log query failed';
      setNlError(String(detail));
    } finally {
      setIsNlLoading(false);
    }
  };

  const handleCopy = (id: string) => {
    navigator.clipboard.writeText(id);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  // Export search results
  const exportLogsAsJson = () => {
    const eventsToExport = searchMode === 'nlp' && nlResult ? nlResult.results : (data?.events || []);
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(eventsToExport, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `cybershark_logs_export_${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  return (
    <div className="space-y-4 flex flex-col min-h-[calc(100vh-6.5rem)]">
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-3.5 rounded-lg shadow-sm">
        <div className="flex items-center gap-2.5">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded text-indigo-400">
            <ScrollText className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide flex items-center gap-2">
              SECURITY LOG SEARCH & ANALYTICS ENGINE
              <span className="text-[10px] px-2 py-0.2 bg-[#121c2e] border border-[#233554] text-cyan-300 font-mono rounded">
                Splunk / Sentinel Parity
              </span>
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Multi-index log telemetry search with conversational NLP intelligence and interactive drag-and-drop filtering.
            </p>
          </div>
        </div>

        {/* Search Mode Switcher */}
        <div className="flex items-center gap-2">
          <div className="flex items-center bg-[#080d17] p-0.5 rounded border border-[#182235] font-mono text-xs">
            <button
              onClick={() => setSearchMode('structured')}
              className={cn(
                'px-3 py-1 rounded transition-colors flex items-center gap-1.5',
                searchMode === 'structured'
                  ? 'bg-cyan-900/60 text-cyan-200 border border-cyan-700/80'
                  : 'text-slate-400 hover:text-slate-200'
              )}
            >
              <Terminal className="w-3.5 h-3.5" />
              SPL / Structured
            </button>
            <button
              onClick={() => setSearchMode('nlp')}
              className={cn(
                'px-3 py-1 rounded transition-colors flex items-center gap-1.5',
                searchMode === 'nlp'
                  ? 'bg-purple-900/60 text-purple-200 border border-purple-700/80'
                  : 'text-slate-400 hover:text-slate-200'
              )}
            >
              <Sparkles className="w-3.5 h-3.5 text-purple-400" />
              NLP Natural Language
            </button>
          </div>

          <Button
            variant="secondary"
            size="xs"
            onClick={exportLogsAsJson}
            className="flex items-center gap-1.5 text-slate-300"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </Button>
        </div>
      </div>

      {/* NLP Natural Language Search Engine Interface */}
      {searchMode === 'nlp' && (
        <div className="bg-[#0c121e] border border-purple-900/40 rounded-lg p-4 space-y-3.5 shadow-lg relative overflow-hidden">
          <div className="absolute top-0 right-0 w-64 h-64 bg-purple-600/5 rounded-full blur-3xl pointer-events-none" />

          <div className="flex items-center justify-between">
            <span className="text-xs font-mono font-bold text-purple-300 flex items-center gap-2">
              <Bot className="w-4 h-4 text-purple-400" />
              AI Conversational Query Planner (Plain English Log Translation)
            </span>
            <span className="text-[10px] font-mono text-slate-500">
              Zero-Hallucination Evidence Grounding • Deterministic AST Compilation
            </span>
          </div>

          {/* NLP Input Bar */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleExecuteNlSearch(nlQuery);
            }}
            className="flex items-center gap-2"
          >
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-purple-400 absolute left-3 top-3" />
              <input
                type="text"
                value={nlQuery}
                onChange={(e) => setNlQuery(e.target.value)}
                placeholder="Ask in normal English e.g. 'Show failed logins from IP 198.51.100.24' or 'Find powershell bypass scripts on WEB-SRV-01'"
                className="w-full bg-[#080d17] border border-purple-800/60 text-slate-100 placeholder-slate-500 text-xs font-mono rounded-lg pl-9 pr-3 py-2.5 focus:outline-none focus:border-purple-500 focus:ring-1 focus:ring-purple-500/30"
              />
            </div>
            <Button
              type="submit"
              variant="primary"
              size="md"
              isLoading={isNlLoading}
              className="bg-purple-600 hover:bg-purple-500 text-white font-mono text-xs flex items-center gap-1.5"
            >
              <Sparkles className="w-3.5 h-3.5" />
              Plan & Execute
            </Button>
          </form>

          {/* Quick NLP Prompt Suggestions */}
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-slate-500">Try asking:</span>
            {[
              'Show suspicious powershell executions on DESKTOP-001',
              'Failed logins from 198.51.100.24 in last 2 hours',
              'Critical sudo privilege escalation on LINUX-SRV-01',
              'Port scan sweeps targeting gateway in the last hour',
            ].map((suggestion, idx) => (
              <button
                key={idx}
                type="button"
                onClick={() => {
                  setNlQuery(suggestion);
                  handleExecuteNlSearch(suggestion);
                }}
                className="px-2 py-0.5 bg-[#121c2e] hover:bg-[#1a2740] border border-[#233554] text-purple-300 rounded text-[10px] transition-colors"
              >
                {suggestion}
              </button>
            ))}
          </div>

          {/* NLP Interpretation & Grounding Breakdown */}
          {nlResult && (
            <div className="bg-[#080d17] border border-purple-900/50 rounded-lg p-3 space-y-2.5 text-xs font-mono animate-fadeIn">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
                <div className="flex items-center gap-2">
                  <span className="text-slate-400">Interpreted Intent:</span>
                  <span className="px-2 py-0.5 bg-purple-950/70 border border-purple-800 text-purple-300 font-bold rounded">
                    {nlResult.interpretedIntent}
                  </span>
                </div>
                <div className="flex items-center gap-2 text-slate-400">
                  <span>Grounding Proof:</span>
                  <span className="text-emerald-400 font-bold">
                    {nlResult.evidenceGroundingIds.length} verified events
                  </span>
                </div>
              </div>

              {/* Extracted Entities & AST */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                <div>
                  <span className="text-slate-500 block mb-1">Extracted Entities:</span>
                  <div className="flex flex-wrap gap-1.5">
                    {nlResult.extractedEntities.map((ent, i) => (
                      <span
                        key={i}
                        className="px-2 py-0.5 bg-[#101828] border border-slate-700 text-cyan-300 rounded"
                      >
                        {ent.type}: {ent.value}
                      </span>
                    ))}
                  </div>
                </div>
                <div>
                  <span className="text-slate-500 block mb-1">Compiled AST Query Plan:</span>
                  <code className="text-amber-300 bg-[#060a12] p-1.5 rounded block truncate">
                    {nlResult.astQueryPlan ? `${JSON.stringify(nlResult.astQueryPlan.filters)} (limit: ${nlResult.astQueryPlan.bounds?.limit || 50})` : 'AST Query Plan Deterministic Evaluation'}
                  </code>
                </div>
              </div>

              {/* Natural Language Grounded Summary & Compiled CSQL */}
              {nlResult.generatedCsql && (
                <div className="p-2.5 bg-[#060a12] border border-cyan-900/50 rounded flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <span className="text-cyan-300 truncate flex-1">CSQL: {nlResult.generatedCsql}</span>
                  <Link
                    to={`/search?q=${encodeURIComponent(nlResult.generatedCsql)}`}
                    className="text-cyan-400 hover:text-cyan-300 underline whitespace-nowrap"
                  >
                    Open in CSQL Workbench →
                  </Link>
                </div>
              )}
              {(nlResult.explanation || nlResult.groundedSummary) && (
                <div className="p-2.5 bg-purple-950/30 border border-purple-800/40 rounded text-slate-200 text-xs">
                  {nlResult.explanation || nlResult.groundedSummary}
                </div>
              )}
              {nlResult.indexer_connected === false && (
                <div className="p-2.5 bg-amber-950/60 border border-amber-700 rounded text-amber-200 text-xs">
                  <strong>CyberShark Indexer Offline:</strong> {nlResult.indexer_error || 'Live telemetry cluster unreachable.'}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Structured Search & Interactive Drag-and-Drop Filter Zone */}
      {searchMode === 'structured' && (
        <div className="space-y-3">
          {/* Dedicated Interactive Filter Drop Zone */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragOver(true);
            }}
            onDragLeave={() => setIsDragOver(false)}
            onDrop={handleDrop}
            className={cn(
              'border-2 border-dashed rounded-lg p-3 text-xs font-mono transition-all flex flex-wrap items-center justify-between gap-3',
              isDragOver
                ? 'border-cyan-400 bg-cyan-950/40 shadow-lg shadow-cyan-950/30'
                : 'border-[#1f2d47] bg-[#0c121e]/80 hover:border-slate-600'
            )}
          >
            <div className="flex items-center gap-2">
              <Filter className={cn('w-4 h-4', isDragOver ? 'text-cyan-400 animate-pulse' : 'text-slate-400')} />
              <span className="font-semibold text-slate-300">
                {isDragOver ? 'Release to Apply Field Filter!' : 'Drag & Drop Filter Zone:'}
              </span>
              <span className="text-[11px] text-slate-500">
                Drag any field chip from the logs below (or click them) to dynamically constrain the query stream.
              </span>
            </div>

            {/* Active Applied Filter Chips */}
            <div className="flex flex-wrap items-center gap-1.5">
                  {batchId && (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 bg-indigo-950/80 border border-indigo-700 text-indigo-200 text-[11px] rounded shadow-sm">
                      <strong className="text-indigo-300">batch_id:</strong>
                      <span>{batchId}</span>
                      <button
                        onClick={() => {
                          setBatchId('');
                          const nextParams = new URLSearchParams(searchParams);
                          nextParams.delete('batch_id');
                          setSearchParams(nextParams);
                          setPage(1);
                        }}
                        className="text-indigo-300 hover:text-white ml-0.5"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    </span>
                  )}
                  {excludeFilters.map((f, i) => (
                    <span
                      key={`ex-${i}`}
                      className="inline-flex items-center gap-1 px-2 py-0.5 bg-red-950/80 border border-red-700 text-red-200 text-[11px] rounded shadow-sm"
                    >
                      <strong className="text-red-400">-{f.field}:</strong>
                      <span>{f.value}</span>
                      <button
                        onClick={() => removeExcludeFilter(i)}
                        className="text-red-400 hover:text-white ml-0.5"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    </span>
                  ))}
                  {activeFilters.length === 0 && excludeFilters.length === 0 && !batchId ? (
                <span className="text-[11px] text-slate-600 italic">No drag-and-drop or exclude filters applied</span>
              ) : (
                <>
                  {activeFilters.map((f, i) => (
                    <span
                      key={i}
                      className="inline-flex items-center gap-1 px-2 py-0.5 bg-cyan-950/80 border border-cyan-700 text-cyan-200 text-[11px] rounded shadow-sm"
                    >
                      <strong className="text-cyan-400">{f.field}:</strong>
                      <span>{f.value}</span>
                      <button
                        onClick={() => removeFilter(i)}
                        className="text-cyan-400 hover:text-white ml-0.5"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    </span>
                  ))}
                  <button
                    onClick={clearAllFilters}
                    className="text-[10px] text-slate-400 hover:text-red-400 underline ml-1"
                  >
                    Clear All
                  </button>
                </>
              )}
            </div>
          </div>

          {/* Splunk / Sentinel Query Bar */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
            {/* Keyword / SPL search */}
            <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
              <Search className="w-3.5 h-3.5 text-slate-500" />
              <input
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setPage(1);
                }}
                placeholder="Search keywords or SPL pipe..."
                className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
              />
            </div>

            {/* Severity Filter */}
            <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
              <span className="text-slate-500">Severity:</span>
              <select
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(1);
                }}
                className="bg-transparent border-none text-xs text-slate-200 focus:outline-none cursor-pointer w-full"
              >
                <option value="all" className="bg-[#0c1220]">All Severities</option>
                <option value="critical" className="bg-[#0c1220]">Critical</option>
                <option value="high" className="bg-[#0c1220]">High</option>
                <option value="medium" className="bg-[#0c1220]">Medium</option>
                <option value="low" className="bg-[#0c1220]">Low</option>
                <option value="info" className="bg-[#0c1220]">Info</option>
              </select>
            </div>

            {/* Source Telemetry Stream */}
            <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
              <span className="text-slate-500">Source:</span>
              <select
                value={source}
                onChange={(e) => {
                  setSource(e.target.value);
                  setPage(1);
                }}
                className="bg-transparent border-none text-xs text-slate-200 focus:outline-none cursor-pointer w-full"
              >
                <option value="all" className="bg-[#0c1220]">All Sources</option>
                <option value="Windows" className="bg-[#0c1220]">Windows Event Logs</option>
                <option value="EDR" className="bg-[#0c1220]">EDR Sensor Telemetry</option>
                <option value="Linux/Syslog" className="bg-[#0c1220]">Linux Syslog</option>
                <option value="Firewall/IDS" className="bg-[#0c1220]">Firewall / IDS</option>
                <option value="Nginx" className="bg-[#0c1220]">Web / Nginx Access</option>
                <option value="Cloud" className="bg-[#0c1220]">Cloud Audit</option>
              </select>
            </div>

            {/* Host Target Filter */}
            <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
              <span className="text-slate-500">Host:</span>
              <input
                value={host}
                onChange={(e) => {
                  setHost(e.target.value);
                  setPage(1);
                }}
                placeholder="e.g. WEB-SRV-01"
                className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
              />
            </div>
          </div>

          {/* Time Range & Query Telemetry Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 bg-[#080d17] border border-[#182235] px-3 py-2 rounded-lg font-mono text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[10px] uppercase text-slate-500 mr-1">Time Window:</span>
              {(['15m', '1h', '24h', '7d', 'all', 'custom'] as const).map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => {
                    setTimePreset(preset);
                    setPage(1);
                  }}
                  className={cn(
                    'px-2 py-0.5 rounded border text-[11px] transition-colors',
                    timePreset === preset
                      ? 'bg-cyan-500/20 border-cyan-500 text-cyan-300 font-bold'
                      : 'bg-[#0c1220] border-[#1f2d47] text-slate-400 hover:text-slate-200',
                  )}
                >
                  {preset === 'all' ? 'All Time' : preset === 'custom' ? 'Custom' : `Last ${preset}`}
                </button>
              ))}
              {timePreset === 'custom' && (
                <div className="flex items-center gap-1.5 ml-2">
                  <input
                    type="datetime-local"
                    value={customStart}
                    onChange={(e) => {
                      setCustomStart(e.target.value);
                      setPage(1);
                    }}
                    className="bg-[#0c1220] border border-[#1f2d47] rounded px-1.5 py-0.5 text-[11px] text-slate-200"
                  />
                  <span className="text-slate-500">to</span>
                  <input
                    type="datetime-local"
                    value={customEnd}
                    onChange={(e) => {
                      setCustomEnd(e.target.value);
                      setPage(1);
                    }}
                    className="bg-[#0c1220] border border-[#1f2d47] rounded px-1.5 py-0.5 text-[11px] text-slate-200"
                  />
                </div>
              )}
            </div>
            <div className="flex items-center gap-3 text-[11px] text-slate-400">
              {data?.took_ms != null && (
                <span>
                  Query time: <strong className="text-emerald-400">{data.took_ms} ms</strong> •{' '}
                </span>
              )}
              <span>
                Backend: <strong className="text-cyan-300">{data?.backend || 'live'}</strong>
              </span>
              <button
                type="button"
                onClick={() => {
                  setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'));
                  setPage(1);
                }}
                className="px-2 py-0.5 bg-[#0c1220] border border-[#1f2d47] rounded text-slate-300 hover:text-cyan-300"
              >
                Sort: {sortOrder === 'desc' ? 'Newest First' : 'Oldest First'}
              </button>
              <Link
                to={`/search?q=${encodeURIComponent(query.trim() ? `search ${query.trim()} | head 50` : 'search severity="critical" | head 50')}`}
                className="px-2 py-0.5 bg-cyan-950/60 border border-cyan-800 rounded text-cyan-300 hover:bg-cyan-900/60"
              >
                Open in CSQL
              </Link>
            </div>
          </div>

          {data?.indexer_connected === false && (
            <div className="flex flex-wrap items-center justify-between gap-3 bg-amber-950/60 border border-amber-700/80 text-amber-200 rounded-lg px-4 py-2.5 font-mono text-xs">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                <div>
                  <span className="font-bold">CyberShark Indexer Offline: </span>
                  <span>{data.indexer_error || 'Live log indexer unreachable; zero events displayed.'}</span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => refetch()}
                className="inline-flex items-center gap-1.5 px-3 py-1 bg-amber-600 hover:bg-amber-500 text-white rounded font-bold"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Retry</span>
              </button>
            </div>
          )}

          {bookmarkNotice && (
            <div className="flex items-center justify-between bg-emerald-950/50 border border-emerald-800 text-emerald-200 rounded-lg px-4 py-2 font-mono text-xs">
              <div className="flex items-center gap-2">
                <span>{bookmarkNotice}</span>
                <Link to="/threat-hunting" className="text-cyan-300 underline">View Bookmarks</Link>
              </div>
              <button onClick={() => setBookmarkNotice(null)} className="text-emerald-300 hover:text-white">✕</button>
            </div>
          )}

          {bookmarkError && (
            <div className="flex items-center justify-between bg-red-950/60 border border-red-800 text-red-200 rounded-lg px-4 py-2 font-mono text-xs">
              <span>{bookmarkError}</span>
              <button onClick={() => setBookmarkError(null)} className="text-red-300 hover:text-white">✕</button>
            </div>
          )}
        </div>
      )}

      {/* Timeline Histogram Overview (Splunk / Sentinel Event Distribution) */}
      {statsData && statsData.timeline && (
        <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-3 font-mono text-xs">
          <div className="flex items-center justify-between mb-2">
            <span className="text-slate-400 font-semibold flex items-center gap-1.5">
              <BarChart2 className="w-3.5 h-3.5 text-cyan-400" />
              Event Ingestion Timeline (24h Activity Distribution)
            </span>
            <span className="text-slate-500 text-[11px]">
              Active Ingestion Rate: <strong className="text-cyan-300">{statsData.eps} EPS</strong>
            </span>
          </div>

          <div className="grid grid-cols-12 gap-1.5 h-10 items-end pt-2">
            {statsData.timeline.map((bucket: any, idx: number) => {
              const maxCount = Math.max(...statsData.timeline.map((b: any) => b.count || 1), 1);
              const heightPercent = Math.min(100, Math.max(15, (bucket.count / maxCount) * 100));
              return (
                <div
                  key={idx}
                  title={`Interval ${bucket.start}: ${bucket.count} events (${bucket.critical} critical, ${bucket.high} high)`}
                  className="bg-[#121c2e] hover:bg-[#1f2f4d] rounded-t flex flex-col justify-end overflow-hidden transition-all group relative cursor-pointer"
                  style={{ height: `${heightPercent}%` }}
                >
                  {bucket.critical > 0 && (
                    <div className="bg-red-500 w-full" style={{ height: '35%' }} />
                  )}
                  {bucket.high > 0 && (
                    <div className="bg-amber-500 w-full" style={{ height: '25%' }} />
                  )}
                  <div className="bg-cyan-600/80 w-full flex-1" />
                </div>
              );
            })}
          </div>
          <div className="flex justify-between text-[10px] text-slate-500 mt-1">
            <span>24 Hours Ago</span>
            <span>Current Pulse</span>
          </div>
        </div>
      )}

      {/* Main Results Table (+ Field Facets Sidebar in Structured Mode) */}
      <div className={cn('flex-1 grid gap-3', searchMode === 'structured' ? 'grid-cols-1 lg:grid-cols-12' : 'grid-cols-1')}>
        {searchMode === 'structured' && (
          <div className="lg:col-span-3 bg-[#0c121e] border border-[#1f2d47] rounded-lg p-3 space-y-3 font-mono text-xs overflow-y-auto max-h-[600px]">
            <div className="flex items-center justify-between border-b border-[#182235] pb-2">
              <span className="text-[11px] font-bold uppercase text-slate-300">Interesting Fields</span>
              <span className="text-[10px] text-slate-500">+ / - filter</span>
            </div>
            {!data?.facets || Object.keys(data.facets).length === 0 ? (
              <div className="text-[11px] text-slate-500">Run a search to populate field facets.</div>
            ) : (
              Object.entries(data.facets).map(([fieldName, buckets]) => {
                const bucketList: any[] = Array.isArray(buckets)
                  ? buckets
                  : Array.isArray((buckets as any)?.topValues)
                    ? (buckets as any).topValues
                    : [];
                if (bucketList.length === 0) return null;
                return (
                <div key={fieldName} className="space-y-1">
                  <div className="text-[10px] uppercase text-cyan-400 font-semibold">{fieldName}</div>
                  {bucketList.slice(0, 6).map((b: any) => {
                    const valStr = String(b.value ?? b.key ?? '');
                    if (!valStr) return null;
                    return (
                      <div key={valStr} className="flex items-center justify-between gap-1 text-[11px] bg-[#080d17] border border-[#182235] rounded px-2 py-1">
                        <span className="text-slate-300 truncate flex-1" title={valStr}>
                          {valStr}
                        </span>
                        <span className="text-slate-500 text-[10px]">{b.count}</span>
                        <button
                          type="button"
                          onClick={() => {
                            const mappedField = fieldName === 'source_ip' ? 'sourceIp' : fieldName;
                            if (mappedField === 'user' || mappedField === 'destination_ip') {
                              setQuery((prev) => `${prev ? prev + ' ' : ''}${fieldName}:${valStr}`.trim());
                              setPage(1);
                            } else {
                              addFilter(mappedField, valStr);
                            }
                          }}
                          title="Include in query (+)"
                          className="px-1 text-emerald-400 hover:bg-emerald-950/60 rounded"
                        >
                          +
                        </button>
                        <button
                          type="button"
                          onClick={() => addExcludeFilter(fieldName === 'source_ip' ? 'sourceIp' : fieldName, valStr)}
                          title="Exclude from results (-)"
                          className="px-1 text-red-400 hover:bg-red-950/60 rounded"
                        >
                          -
                        </button>
                      </div>
                    );
                  })}
                </div>
                );
              })
            )}
          </div>
        )}
        <div className={cn('bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-y-auto overflow-x-auto shadow-inner', searchMode === 'structured' ? 'lg:col-span-9' : '')}>
        {searchMode === 'nlp' ? (
          nlError ? (
            <div className="p-6 m-4 bg-red-950/60 border border-red-800 rounded-lg text-xs font-mono text-red-200 space-y-2">
              <div className="font-bold">Natural Language Query Failed</div>
              <div>{nlError}</div>
            </div>
          ) : !nlResult ? (
            <EmptyState
              title="Natural Language Query Engine Ready"
              description="Type an English investigation query above or click a prompt recommendation to plan and execute search."
            />
          ) : nlResult.results.length === 0 ? (
            <EmptyState
              title="Zero Matching Events Found"
              description="No stored security logs matched your English query bounds. CyberShark guarantees zero hallucination."
            />
          ) : (
            <table className="w-full text-left font-mono text-xs border-collapse">
              <thead className="bg-[#080d17] sticky top-0 z-10 border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
                <tr>
                  <th className="py-2.5 px-3">Item ID</th>
                  <th className="py-2.5 px-3">Entity Type</th>
                  <th className="py-2.5 px-3">Title / Finding</th>
                  <th className="py-2.5 px-3">Details / Evidence</th>
                  <th className="py-2.5 px-3">Matched Field</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Confidence</th>
                  <th className="py-2.5 px-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]/60">
                {nlResult.results.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => {
                      if (item.rawEvent) {
                        setSelectedEvent(item.rawEvent);
                        setDrawerOpen(true);
                      }
                    }}
                    className={`soc-table-row transition-colors ${item.rawEvent ? 'cursor-pointer hover:bg-[#182235]/50' : ''}`}
                  >
                    <td className="py-2 px-3 text-purple-300 font-semibold whitespace-nowrap">
                      {item.id}
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <span className="text-[10px] px-1.5 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded font-semibold uppercase">
                        {item.type}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-slate-200 font-sans font-medium">
                      {item.title}
                    </td>
                    <td className="py-2 px-3 text-slate-400 font-sans max-w-[280px] truncate">
                      {item.subtitle}
                    </td>
                    <td className="py-2 px-3 text-cyan-400 whitespace-nowrap text-[11px]">
                      {item.matchField}
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      {item.severity ? <SeverityBadge severity={item.severity} size="xs" /> : <span className="text-slate-500">-</span>}
                    </td>
                    <td className="py-2 px-3 text-emerald-400 whitespace-nowrap font-semibold">
                      {item.confidence != null ? `${item.confidence}%` : '—'}
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      {item.rawEvent ? (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedEvent(item.rawEvent!);
                            setDrawerOpen(true);
                          }}
                          className="px-2 py-0.5 text-[10px] bg-purple-600/20 text-purple-300 hover:bg-purple-600/30 rounded border border-purple-500/30"
                        >
                          Inspect Event
                        </button>
                      ) : (
                        <a
                          href={item.linkUrl}
                          className="px-2 py-0.5 text-[10px] bg-blue-600/20 text-blue-300 hover:bg-blue-600/30 rounded border border-blue-500/30"
                        >
                          View
                        </a>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        ) : isLoading ? (
          <LoadingSpinner size="lg" text="Executing structured log query..." />
        ) : isError ? (
          <div className="p-6 m-4 bg-red-950/60 border border-red-800 rounded-lg text-xs font-mono text-red-200 space-y-2">
            <div className="font-bold">Failed to Query Log Index</div>
            <div>{String((error as any)?.response?.data?.detail || (error as any)?.message || 'Log gateway or OpenSearch request failed')}</div>
            <button onClick={() => refetch()} className="px-3 py-1 bg-red-900 hover:bg-red-800 rounded text-white">Retry Query</button>
          </div>
        ) : !data || data.events.length === 0 ? (
          <EmptyState
            title="0 Events Found — Check Connected Forwarders"
            description="No matching telemetry found in live index. Verify enrolled forwarders are TELEMETRY_ACTIVE or broaden filters."
          />
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] sticky top-0 z-10 border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Rule / Source</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Host / IP</th>
                <th className="py-2.5 px-3">User / Process</th>
                <th className="py-2.5 px-3">Message / MITRE</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Pivot</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {data.events.map((evt) => {
                const norm = normalizeDisplayEvent(evt);
                return (
                <tr
                  key={evt.id}
                  onClick={() => {
                    setSelectedEvent(evt);
                    setDrawerOpen(true);
                  }}
                  className="soc-table-row cursor-pointer transition-colors"
                >
                  <td className="py-2 px-3 text-slate-400 whitespace-nowrap text-[11px]">
                    {formatTimeOnly(evt.timestamp)}
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <div className="flex items-center gap-1.5">
                      <span
                        draggable={true}
                        onDragStart={(e) => {
                          e.stopPropagation();
                          handleDragStart(e, 'source', evt.source);
                        }}
                        onClick={(e) => {
                          e.stopPropagation();
                          addFilter('source', evt.source);
                        }}
                        title="Drag to top zone or click to filter by this source"
                        className="text-[10px] px-2 py-0.5 bg-[#121b2f] hover:bg-[#1a2947] border border-[#1e2d47] hover:border-cyan-500/60 text-slate-300 rounded font-semibold cursor-grab active:cursor-grabbing inline-flex items-center gap-1 transition-colors"
                      >
                        {evt.source}
                      </span>
                      {norm.ruleId && (
                        <span className="text-[10px] text-cyan-400">#{norm.ruleId}</span>
                      )}
                    </div>
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <span
                      draggable={true}
                      onDragStart={(e) => {
                        e.stopPropagation();
                        handleDragStart(e, 'severity', evt.severity);
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        addFilter('severity', evt.severity);
                      }}
                      title="Drag to top zone or click to filter by severity"
                      className="cursor-grab active:cursor-grabbing"
                    >
                      <SeverityBadge severity={evt.severity} size="xs" />
                    </span>
                  </td>
                  <td className="py-2 px-3 text-slate-200 whitespace-nowrap">
                    <span
                      draggable={true}
                      onDragStart={(e) => {
                        e.stopPropagation();
                        handleDragStart(e, 'host', norm.host);
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        addFilter('host', norm.host);
                      }}
                      title="Drag to top zone or click to filter by this host"
                      className="px-1.5 py-0.5 bg-slate-900/60 hover:bg-slate-800 border border-slate-800 hover:border-cyan-500/50 rounded cursor-grab active:cursor-grabbing text-slate-200"
                    >
                      {norm.host}
                    </span>
                    {norm.hostIp && (
                      <div className="text-[10px] text-slate-500 mt-0.5">{norm.hostIp}</div>
                    )}
                  </td>
                  <td className="py-2 px-3 text-slate-300 whitespace-nowrap">
                    <div>{evt.user || '—'}</div>
                    {norm.processName && (
                      <div className="text-[10px] text-amber-300/90 truncate max-w-[140px]" title={norm.processName}>
                        {norm.processName}
                      </div>
                    )}
                  </td>
                  <td className="py-2 px-3 text-slate-300 font-sans max-w-[280px]">
                    <div className="truncate" title={norm.message}>{norm.message}</div>
                    {(norm.mitre || norm.filePath) && (
                      <div className="text-[10px] font-mono text-indigo-300 truncate">
                        {norm.mitre ? `MITRE: ${norm.mitre}` : ''}{norm.mitre && norm.filePath ? ' • ' : ''}{norm.filePath}
                      </div>
                    )}
                  </td>
                  <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                    <span
                      draggable={true}
                      onDragStart={(e) => {
                        e.stopPropagation();
                        handleDragStart(e, 'sourceIp', norm.sourceIp);
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        addFilter('sourceIp', norm.sourceIp);
                      }}
                      title="Drag to filter by this source IP"
                      className="px-1.5 py-0.5 hover:bg-slate-800 rounded cursor-grab text-cyan-400/90 font-mono"
                    >
                      {norm.sourceIp}
                    </span>
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <StatusBadge status={evt.status} size="xs" />
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap text-right">
                    <div className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                      <Link
                        to={`/search?q=${encodeURIComponent(buildCsqlPivotQuery(evt))}`}
                        title="Pivot to CSQL Workbench"
                        className="px-1.5 py-0.5 bg-[#121b2f] hover:bg-cyan-950/70 border border-[#1e2d47] text-cyan-300 rounded text-[10px]"
                      >
                        CSQL
                      </Link>
                      <button
                        type="button"
                        onClick={(e) => handleBookmarkEvent(evt, e)}
                        title="Bookmark Row"
                        className="px-1.5 py-0.5 bg-[#121b2f] hover:bg-amber-950/70 border border-[#1e2d47] text-amber-300 rounded text-[10px]"
                      >
                        <BookmarkPlus className="w-3 h-3" />
                      </button>
                    </div>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        )}
        </div>
      </div>

      {/* Pagination Footer (Structured Mode) */}
      {searchMode === 'structured' && (
        <div className="flex items-center justify-between px-3 py-2 bg-[#080d17] border border-[#182235] rounded-lg font-mono text-xs text-slate-400">
          <div>
            Page <strong className="text-slate-200">{page}</strong> of{' '}
            <strong className="text-slate-200">{totalPages}</strong> ({data?.total || 0} total events)
          </div>

          <div className="flex items-center gap-1.5">
            <Button
              variant="secondary"
              size="xs"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page === 1}
              leftIcon={<ChevronLeft className="w-3.5 h-3.5" />}
            >
              Previous
            </Button>

            <Button
              variant="secondary"
              size="xs"
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page >= totalPages}
              rightIcon={<ChevronRight className="w-3.5 h-3.5" />}
            >
              Next
            </Button>
          </div>
        </div>
      )}

      {/* Log Detail Drawer */}
      <Drawer
        isOpen={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title={
          selectedEvent && (
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono font-bold text-cyan-400">{selectedEvent.id}</span>
              <SeverityBadge severity={selectedEvent.severity} size="xs" />
              <span className="text-xs text-slate-300 font-sans font-medium">
                {selectedEvent.eventType}
              </span>
            </div>
          )
        }
        subtitle={selectedEvent ? `Source: ${selectedEvent.source} • Target: ${selectedEvent.host}` : undefined}
        width="lg"
      >
        {selectedEvent && (
          <div className="space-y-4 font-mono text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-3">
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => handleCopy(selectedEvent.id)}
                  leftIcon={copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                >
                  {copied ? 'Event ID Copied' : 'Copy Event ID'}
                </Button>
                <Link
                  to={`/search?q=${encodeURIComponent(buildCsqlPivotQuery(selectedEvent))}`}
                  className="inline-flex items-center gap-1 px-2.5 py-1 bg-cyan-950/60 border border-cyan-800 rounded text-cyan-300 hover:bg-cyan-900/60 font-sans"
                >
                  <Code2 className="w-3.5 h-3.5" />
                  <span>Pivot to CSQL</span>
                </Link>
                <button
                  type="button"
                  onClick={() => handleBookmarkEvent(selectedEvent)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 bg-amber-950/60 border border-amber-800 rounded text-amber-300 hover:bg-amber-900/60 font-sans"
                >
                  <BookmarkPlus className="w-3.5 h-3.5" />
                  <span>Bookmark Row</span>
                </button>
              </div>

              {selectedEvent.incidentId && (
                <Link
                  to={`/incidents/${selectedEvent.incidentId}`}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-red-950/60 border border-red-800/80 rounded text-red-300 hover:bg-red-900/60 font-sans"
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Linked Incident ({selectedEvent.incidentId})</span>
                </Link>
              )}
            </div>

            <div className="grid grid-cols-2 gap-2.5 bg-[#080d17] border border-[#182235] rounded p-3">
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Timestamp</span>
                <span className="text-slate-200">{formatTimestamp(selectedEvent.timestamp)}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Source / Rule ID</span>
                <span className="text-cyan-300 font-semibold">
                  {selectedEvent.source} {selectedEvent.rule_id ? `(#${selectedEvent.rule_id})` : ''}
                </span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Host / Host IP</span>
                <span className="text-slate-200">
                  {selectedEvent.host || selectedEvent.agent_name || '—'}
                  {selectedEvent.host_ip ? ` (${selectedEvent.host_ip})` : ''}
                </span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">User</span>
                <span className="text-slate-200">{selectedEvent.user || '—'}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Source IP</span>
                <span className="text-slate-200">{selectedEvent.src_ip || selectedEvent.sourceIp || '—'}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Destination</span>
                <span className="text-slate-200">
                  {selectedEvent.dst_ip || selectedEvent.destinationIp || '—'}
                  {selectedEvent.destinationPort ? `:${selectedEvent.destinationPort}` : ''}
                </span>
              </div>
            </div>

            <div className="border-t border-[#182235] pt-3">
              <Tabs
                variant="pills"
                activeTab={activeTab}
                onChange={(id) => setActiveTab(id as never)}
                tabs={[
                  { id: 'normalized', label: 'Normalized View', icon: <Sliders className="w-3 h-3" /> },
                  { id: 'raw', label: 'Raw Log / Event', icon: <FileText className="w-3 h-3" /> },
                  { id: 'json', label: 'JSON Payload', icon: <Code className="w-3 h-3" /> },
                ]}
              />

              <div className="mt-3">
                {activeTab === 'normalized' && (
                  <div className="space-y-1.5 bg-[#080d17] border border-[#182235] rounded p-3 text-[11px]">
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">event.id:</span>
                      <span className="text-slate-200">{selectedEvent.id}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">rule.name:</span>
                      <span className="text-slate-200">{selectedEvent.rule || selectedEvent.eventType || '—'}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">mitre.technique:</span>
                      <span className="text-indigo-300">
                        {Array.isArray(selectedEvent.mitre) ? selectedEvent.mitre.join(', ') : (selectedEvent.mitre || '—')}
                      </span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">process / file:</span>
                      <span className="text-amber-300 truncate max-w-[260px]">
                        {selectedEvent.process || selectedEvent.processName || selectedEvent.file || selectedEvent.filePath || '—'}
                      </span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">source.ip:</span>
                      <span className="text-slate-200">{selectedEvent.src_ip || selectedEvent.sourceIp || '—'}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">destination.ip:</span>
                      <span className="text-slate-200">{selectedEvent.dst_ip || selectedEvent.destinationIp || '—'}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">cryptographic.sha256:</span>
                      <span className="text-cyan-400 font-mono text-[10px] truncate max-w-[200px]">
                        {selectedEvent.hashSha256 || 'Not computed'}
                      </span>
                    </div>
                    {selectedEvent.normalizedData &&
                      Object.entries(selectedEvent.normalizedData).slice(0, 16).map(([k, v]) => (
                        <div key={k} className="flex justify-between gap-3 border-b border-[#182235]/60 pb-1">
                          <span className="text-slate-400">ocsf.{k}:</span>
                          <span className="text-slate-200 truncate max-w-[260px]">
                            {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                          </span>
                        </div>
                      ))}
                  </div>
                )}

                {activeTab === 'raw' && (
                  <div className="bg-[#080d17] border border-[#182235] rounded p-3 text-[11px] text-slate-300 font-mono whitespace-pre-wrap overflow-x-auto max-h-80">
                    {selectedEvent.rawLog ||
                      (typeof selectedEvent.raw_event === 'string'
                        ? selectedEvent.raw_event
                        : selectedEvent.raw_event
                          ? JSON.stringify(selectedEvent.raw_event, null, 2)
                          : 'No raw original payload attached to this normalized record.')}
                  </div>
                )}

                {activeTab === 'json' && (
                  <pre className="bg-[#080d17] border border-[#182235] rounded p-3 text-[11px] text-cyan-300 font-mono overflow-x-auto">
                    {JSON.stringify(selectedEvent, null, 2)}
                  </pre>
                )}
              </div>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
};
