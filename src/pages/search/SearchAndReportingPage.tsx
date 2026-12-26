import React, { useState, useEffect, useMemo, useRef } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useAuthStore } from '../../store/authStore';
import {
  searchApi,
  CsqlFieldSpec,
  TimelineBucket,
  FacetBucket,
  SavedQueryItem,
  QueryHistoryItem,
  SearchMode,
} from '../../services/api/search';
import { EventsOverTimeChart } from '../../components/charts/EventsOverTimeChart';
import {
  Play,
  Bookmark,
  BookmarkPlus,
  Info,
  Clock,
  Sparkles,
  SlidersHorizontal,
  Code2,
  ChevronDown,
  ChevronRight,
  FileCheck2,
  Copy,
  Check,
  AlertTriangle,
  RefreshCw,
  Trash2,
  Database,
  StopCircle,
  Eye,
} from 'lucide-react';

const PRESET_TO_TIMERANGE: Record<string, string> = {
  '15m': 'Last 15 Minutes',
  '1h': 'Last 1 Hour',
  '24h': 'Last 24 Hours',
  '7d': 'Last 7 Days',
};

interface NormalizedFacetGroup {
  field: string;
  coverage?: number;
  values: Array<{ value: string; count: number }>;
}

function normalizeFacetGroups(
  fieldFacets?: Record<string, FacetBucket[]>,
  legacyFacets?: Record<string, any>,
): NormalizedFacetGroup[] {
  const sourceMap = fieldFacets && Object.keys(fieldFacets).length > 0 ? fieldFacets : legacyFacets;
  if (!sourceMap) return [];

  return Object.entries(sourceMap)
    .map(([field, raw]) => {
      if (Array.isArray(raw)) {
        const values = raw
          .map((item) => ({
            value: String(item.value ?? item.key ?? ''),
            count: Number(item.count ?? 0),
          }))
          .filter((item) => item.value.length > 0);
        return { field, values };
      }
      if (raw && typeof raw === 'object' && Array.isArray(raw.topValues)) {
        const values = raw.topValues
          .map((item: any) => ({
            value: String(item.value ?? item.key ?? ''),
            count: Number(item.count ?? 0),
          }))
          .filter((item: { value: string }) => item.value.length > 0);
        return {
          field,
          coverage: typeof raw.coverage === 'number' ? raw.coverage : undefined,
          values,
        };
      }
      return { field, values: [] };
    })
    .filter((group) => group.values.length > 0);
}

export const SearchAndReportingPage: React.FC = () => {
  const hasSearchPerm = useAuthStore((s) => s.hasPermission('SEARCH'));
  const abortRef = useRef<AbortController | null>(null);
  const [searchParams] = useSearchParams();
  const urlQuery = searchParams.get('q') || searchParams.get('query') || '';
  const urlBatchId = searchParams.get('batch_id') || '';

  const [mode, setMode] = useState<SearchMode>('CSQL');
  const [query, setQuery] = useState(
    urlQuery || (urlBatchId ? `search batch_id="${urlBatchId}" | head 50` : 'search severity="critical" | head 20'),
  );
  const [timeRange, setTimeRange] = useState('Last 24 Hours');
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const [results, setResults] = useState<any[]>([]);
  const [timeline, setTimeline] = useState<TimelineBucket[]>([]);
  const [rawFacets, setRawFacets] = useState<Record<string, any>>({});
  const [fieldFacets, setFieldFacets] = useState<Record<string, FacetBucket[]>>({});
  const [tookMs, setTookMs] = useState<number | null>(null);
  const [totalHits, setTotalHits] = useState<number>(0);

  const [compiledDsl, setCompiledDsl] = useState<Record<string, any> | null>(null);
  const [dslOpen, setDslOpen] = useState(false);
  const [explain, setExplain] = useState<Record<string, any> | null>(null);
  const [explainOpen, setExplainOpen] = useState(false);
  const [generatedCsql, setGeneratedCsql] = useState<string | null>(null);
  const [nlExplanation, setNlExplanation] = useState<string | null>(null);

  const [indexerConnected, setIndexerConnected] = useState<boolean>(true);
  const [indexerError, setIndexerError] = useState<string | null>(null);

  const [history, setHistory] = useState<QueryHistoryItem[]>([]);
  const [savedSearches, setSavedSearches] = useState<SavedQueryItem[]>([]);
  const [csqlFields, setCsqlFields] = useState<CsqlFieldSpec[]>([]);
  const [customStart, setCustomStart] = useState('');
  const [customEnd, setCustomEnd] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<any>(null);
  const [copiedHash, setCopiedHash] = useState(false);

  const [saveDialogOpen, setSaveDialogOpen] = useState(false);
  const [saveTitle, setSaveTitle] = useState('');
  const [bookmarkingId, setBookmarkingId] = useState<string | null>(null);
  const [autocompleteSuggestions, setAutocompleteSuggestions] = useState<Array<{ label: string; kind: string }>>([]);
  const [planPreview, setPlanPreview] = useState<Record<string, any> | null>(null);
  const [activeQueryId, setActiveQueryId] = useState<string | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasMoreCursor, setHasMoreCursor] = useState<boolean>(false);

  // Visual Builder State
  const [visualFilters, setVisualFilters] = useState({
    host: '',
    user: '',
    severity: '',
    source: '',
    eventType: '',
  });
  const [visualGroupBy, setVisualGroupBy] = useState('');
  const [visualAggFunction, setVisualAggFunction] = useState<'count' | 'dc'>('count');
  const [visualLimit, setVisualLimit] = useState(50);

  // Pre-built CSQL Templates
  const templates = [
    { label: 'FROM High Alerts', query: 'FROM events WHERE severity="high"' },
    { label: 'FROM Auth GROUP BY', query: 'FROM events WHERE event.category="authentication" GROUP BY user.name COUNT()' },
    { label: 'Failed Logins (> 3)', query: 'search event_type="auth_failure" | stats count by user, src_ip | where count > 3 | sort -count' },
    { label: 'PowerShell Bypass', query: 'search process="powershell.exe" | fields timestamp, host, user, command_line | sort -timestamp' },
    { label: 'Outbound Volume', query: 'search category="network" direction="outbound" | stats sum(bytes) as total_bytes by dst_ip | sort -total_bytes | head 10' },
    { label: 'Critical Telemetry', query: 'search severity="critical" | head 25' },
  ];

  const facetGroups = useMemo(
    () => normalizeFacetGroups(fieldFacets, rawFacets),
    [fieldFacets, rawFacets],
  );

  const fetchMetadata = async () => {
    try {
      const [savData, histData, fieldsData] = await Promise.all([
        searchApi.getSavedQueries(),
        searchApi.getHistory(15),
        searchApi.getFields(),
      ]);
      setSavedSearches(savData);
      setHistory(histData);
      setCsqlFields(fieldsData.fields || []);
    } catch (e) {
      console.error('Failed to load CSQL search metadata:', e);
    }
  };

  const applySearchResponse = (res: any, append = false) => {
    setResults((prev) => (append ? [...prev, ...(res.results || [])] : res.results || []));
    setTimeline(res.timeline || res.histogram || []);
    setRawFacets(res.facets || {});
    setFieldFacets(res.field_facets || {});
    setTookMs(res.took_ms ?? res.explain?.executionTimeMs ?? null);
    setTotalHits(res.total_hits ?? res.total ?? res.count ?? 0);
    setCompiledDsl(res.compiled_dsl || null);
    setExplain(res.explain || null);
    setGeneratedCsql(res.generatedCsql || null);
    setNlExplanation(res.explanation || res.summary || null);
    setIndexerConnected(res.indexer_connected !== false);
    setIndexerError(res.indexer_error || null);
    setNextCursor(res.nextCursor || null);
    setHasMoreCursor(Boolean(res.hasMore && res.nextCursor));
  };

  const executeSearch = async (
    overrideQuery?: string,
    overrideMode?: SearchMode,
    overrideTimeRange?: string,
    batchIdParam?: string,
    cursorParam?: string | null,
  ) => {
    if (!useAuthStore.getState().hasPermission('SEARCH')) {
      setResults([]);
      setErrorMessage('SEARCH permission required to execute queries.');
      return;
    }
    const qToRun = overrideQuery ?? query;
    const mToRun = overrideMode ?? mode;
    const rangeToRun = overrideTimeRange ?? timeRange;
    const qid = `Q-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    if (abortRef.current) {
      try {
        abortRef.current.abort();
      } catch {
        /* ignore */
      }
    }
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setActiveQueryId(qid);
    setLoading(true);
    setErrorMessage(null);
    setStatusNotice(null);

    try {
      let res;
      if (batchIdParam && !overrideQuery) {
        res = await searchApi.executeGet({
          batch_id: batchIdParam,
          mode: 'CSQL',
          timeRange: rangeToRun,
        }, ctrl.signal);
      } else {
        const payload: any = {
          mode: mToRun,
          query: qToRun,
          timeRange: rangeToRun,
          queryId: qid,
          cursor: cursorParam || undefined,
          pageSize: 50,
        };
        if (rangeToRun === 'Custom' && customStart) {
          payload.startTime = new Date(customStart).toISOString();
        }
        if (rangeToRun === 'Custom' && customEnd) {
          payload.endTime = new Date(customEnd).toISOString();
        }
        if (mToRun === 'VISUAL') {
          payload.filters = visualFilters;
          if (visualGroupBy) payload.groupBy = visualGroupBy;
          if (visualAggFunction) payload.aggFunction = visualAggFunction;
          payload.limit = visualLimit;
        }
        res = await searchApi.executeQuery(payload, ctrl.signal);
      }

      applySearchResponse(res, Boolean(cursorParam));
      fetchMetadata();
    } catch (err: any) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') {
        setStatusNotice(`Query ${qid} cancelled.`);
      } else {
        console.error('CSQL search error:', err);
        if (err?.response?.status === 403) {
          setResults([]);
          setTimeline([]);
          setRawFacets({});
          setFieldFacets({});
        }
        setErrorMessage(err?.response?.data?.detail || err?.message || 'Search query execution failed');
      }
    } finally {
      if (abortRef.current === ctrl) abortRef.current = null;
      setLoading(false);
      setActiveQueryId(null);
    }
  };

  const handleQueryInputChange = async (nextVal: string) => {
    setQuery(nextVal);
    const lastToken = nextVal.split(/\s+/).pop() || '';
    if (lastToken.length >= 2) {
      try {
        const ac = await searchApi.getAutocomplete(lastToken);
        setAutocompleteSuggestions((ac.suggestions || []).slice(0, 6));
      } catch {
        setAutocompleteSuggestions([]);
      }
    } else {
      setAutocompleteSuggestions([]);
    }
  };

  const handlePreviewPlan = async () => {
    try {
      const plan = await searchApi.previewPlan({ mode, query, timeRange });
      setPlanPreview(plan);
      setErrorMessage(null);
    } catch (e: any) {
      setErrorMessage(e?.response?.data?.detail || 'Failed to compile query preview plan');
    }
  };

  const handleCancelActiveQuery = async () => {
    if (abortRef.current) {
      try {
        abortRef.current.abort();
      } catch {
        /* ignore */
      }
      abortRef.current = null;
    }
    if (!activeQueryId) return;
    try {
      await searchApi.cancelQuery(activeQueryId);
      setStatusNotice(`Cancelled active query ${activeQueryId}`);
    } catch {
      /* ignore cancel race */
    }
  };

  useEffect(() => {
    const clearRestricted = () => {
      setResults([]);
      setTimeline([]);
      setRawFacets({});
      setFieldFacets({});
      setCompiledDsl(null);
      setExplain(null);
      setGeneratedCsql(null);
      setNlExplanation(null);
      setHistory([]);
      setSavedSearches([]);
      setPlanPreview(null);
      setSelectedEvent(null);
    };
    if (!hasSearchPerm) {
      clearRestricted();
    }
    window.addEventListener('cybershark:clear_restricted_cache', clearRestricted);
    return () => window.removeEventListener('cybershark:clear_restricted_cache', clearRestricted);
  }, [hasSearchPerm]);

  useEffect(() => {
    if (hasSearchPerm) fetchMetadata();
  }, [hasSearchPerm]);

  useEffect(() => {
    const nextQ = searchParams.get('q') || searchParams.get('query') || '';
    const nextBatch = searchParams.get('batch_id') || '';
    if (nextQ) {
      setMode('CSQL');
      setQuery(nextQ);
      executeSearch(nextQ, 'CSQL');
    } else if (nextBatch) {
      const batchCsql = `search batch_id="${nextBatch}" | head 50`;
      setMode('CSQL');
      setQuery(batchCsql);
      executeSearch(undefined, 'CSQL', undefined, nextBatch);
    } else {
      executeSearch();
    }
  }, [searchParams]);

  const handleFacetFilter = (field: string, value: string, exclude: boolean) => {
    const safeVal = value.replace(/"/g, '\\"');
    const clause = exclude ? `${field}!="${safeVal}"` : `${field}="${safeVal}"`;
    const nextQ = query.includes('|')
      ? query.replace('|', `${clause} |`)
      : `${query} ${clause}`;
    setMode('CSQL');
    setQuery(nextQ);
    executeSearch(nextQ, 'CSQL');
  };

  const handleExport = async (format: 'csv' | 'json') => {
    setErrorMessage(null);
    try {
      const blob = await searchApi.exportResults({ query, format, timeRange });
      const url = window.URL.createObjectURL(new Blob([blob]));
      const a = document.createElement('a');
      a.href = url;
      a.download = `cybershark_search_${Date.now()}.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      setStatusNotice(`Exported results as ${format.toUpperCase()}.`);
    } catch (e: any) {
      setErrorMessage(e?.response?.data?.detail || 'Search export failed');
    }
  };

  const handleSaveSearch = async () => {
    const cleanTitle = saveTitle.trim() || query.slice(0, 48);
    if (!cleanTitle) return;
    try {
      await searchApi.saveQuery({
        title: cleanTitle,
        mode,
        query,
        timeRange,
      });
      setSaveDialogOpen(false);
      setSaveTitle('');
      setStatusNotice(`Saved search "${cleanTitle}".`);
      fetchMetadata();
    } catch (e: any) {
      setErrorMessage(e?.response?.data?.detail || 'Failed to save search');
    }
  };

  const handleDeleteSavedSearch = async (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await searchApi.deleteSavedQuery(id);
      fetchMetadata();
    } catch (err: any) {
      setErrorMessage(err?.response?.data?.detail || 'Failed to delete saved search');
    }
  };

  const handleBookmarkEvent = async (row: any, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    const rowId = String(row.id || row._id || row.event_id || `evt-${Date.now()}`);
    setBookmarkingId(rowId);
    setErrorMessage(null);
    try {
      await searchApi.createBookmark({
        title: row.rule || row.eventType || row.message?.slice(0, 60) || `CSQL Hit (${row.host || 'unknown'})`,
        query,
        eventIds: [rowId],
        notes: `Bookmarked from CSQL Workbench (${row.host || 'N/A'} | ${row.src_ip || row.sourceIp || 'N/A'})`,
        severity: String(row.severity || 'medium').toLowerCase(),
      });
      setStatusNotice(`Event ${rowId} bookmarked for incident promotion.`);
    } catch (err: any) {
      setErrorMessage(err?.response?.data?.detail || 'Failed to bookmark event');
    } finally {
      setBookmarkingId(null);
    }
  };

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200">
      {/* Header & Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-white font-mono flex items-center gap-2">
            SEARCH & REPORTING
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950 border border-cyan-800 text-cyan-300">
              CSQL ENGINE v2.1
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            CyberShark Defense search pipeline: natural language, visual query builder, and compiled CSQL.
          </p>
        </div>

        {/* Mode Selector Tabs */}
        <div className="flex items-center gap-1 bg-[#0c1220] p-1 rounded-lg border border-[#1e2d47] font-mono text-xs">
          <button
            onClick={() => setMode('NATURAL_LANGUAGE')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
              mode === 'NATURAL_LANGUAGE'
                ? 'bg-cyan-600 text-white font-bold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Mode A: Natural Language</span>
          </button>
          <button
            onClick={() => setMode('VISUAL')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
              mode === 'VISUAL'
                ? 'bg-cyan-600 text-white font-bold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <SlidersHorizontal className="w-3.5 h-3.5" />
            <span>Mode B: Visual Builder</span>
          </button>
          <button
            onClick={() => setMode('CSQL')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
              mode === 'CSQL'
                ? 'bg-cyan-600 text-white font-bold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Code2 className="w-3.5 h-3.5" />
            <span>Mode C: CSQL Advanced</span>
          </button>
        </div>
      </div>

      {/* Diagnostic / Error / Notice Banners */}
      {!indexerConnected && (
        <div className="flex flex-wrap items-center justify-between gap-3 bg-amber-950/60 border border-amber-700/80 text-amber-200 rounded-lg px-4 py-2.5 font-mono text-xs">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <div>
              <span className="font-bold">CyberShark Indexer Offline: </span>
              <span>{indexerError || 'Unable to reach telemetry indexer cluster. Zero results displayed.'}</span>
            </div>
          </div>
          <button
            onClick={() => executeSearch()}
            className="inline-flex items-center gap-1.5 px-3 py-1 bg-amber-600 hover:bg-amber-500 text-white rounded font-bold transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {errorMessage && (
        <div className="flex items-center justify-between bg-red-950/60 border border-red-800 text-red-200 rounded-lg px-4 py-2 font-mono text-xs">
          <span>{errorMessage}</span>
          <button onClick={() => setErrorMessage(null)} className="text-red-300 hover:text-white ml-4">
            ✕
          </button>
        </div>
      )}

      {statusNotice && (
        <div className="flex items-center justify-between bg-emerald-950/50 border border-emerald-800 text-emerald-200 rounded-lg px-4 py-2 font-mono text-xs">
          <div className="flex items-center gap-2">
            <span>{statusNotice}</span>
            <Link to="/threat-hunting" className="text-cyan-300 underline hover:text-cyan-200">
              Open Hunting Bookmarks
            </Link>
          </div>
          <button onClick={() => setStatusNotice(null)} className="text-emerald-300 hover:text-white ml-4">
            ✕
          </button>
        </div>
      )}

      {/* Mode A: Natural Language Search Input */}
      {mode === 'NATURAL_LANGUAGE' && (
        <div className="bg-[#0c1220] p-3 rounded-lg border border-cyan-900/50 space-y-2">
          <label className="text-xs font-mono font-bold text-cyan-300 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5" />
            <span>Ask in Plain English (Compiled to Grounded CSQL):</span>
          </label>
          <div className="flex gap-2">
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="e.g. Find failed login attempts followed by PowerShell executions in the last 24 hours"
              className="flex-1 bg-[#060a12] border border-[#1e2d47] focus:border-cyan-500 rounded px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none"
              onKeyDown={(e) => e.key === 'Enter' && executeSearch()}
            />
            <button
              onClick={() => executeSearch()}
              disabled={loading}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-mono font-bold flex items-center gap-1.5 transition-colors disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>{loading ? 'Synthesizing...' : 'Execute'}</span>
            </button>
          </div>
          {generatedCsql && (
            <div className="bg-[#060a12] border border-[#182235] rounded p-2.5 font-mono text-[11px] space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-400">Compiled CSQL:</span>
                <button
                  onClick={() => {
                    setMode('CSQL');
                    setQuery(generatedCsql);
                    executeSearch(generatedCsql, 'CSQL');
                  }}
                  className="text-cyan-400 hover:text-cyan-300 underline"
                >
                  Open in CSQL Editor
                </button>
              </div>
              <div className="text-cyan-200 break-all">{generatedCsql}</div>
              {nlExplanation && <div className="text-slate-400">{nlExplanation}</div>}
            </div>
          )}
        </div>
      )}

      {/* Mode B: Visual Query Builder */}
      {mode === 'VISUAL' && (
        <div className="bg-[#0c1220] p-3.5 rounded-lg border border-[#1e2d47] space-y-3 font-mono text-xs">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2">
            <span className="font-bold text-cyan-300">STRUCTURED VISUAL FILTERS</span>
            <span className="text-[10px] text-slate-500">Auto-generates validated CSQL AST</span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Host / Asset:</label>
              <input
                type="text"
                placeholder="e.g. WEB-SRV-01"
                value={visualFilters.host}
                onChange={(e) => setVisualFilters({ ...visualFilters, host: e.target.value })}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1.5 text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">User Account:</label>
              <input
                type="text"
                placeholder="e.g. administrator"
                value={visualFilters.user}
                onChange={(e) => setVisualFilters({ ...visualFilters, user: e.target.value })}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1.5 text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Severity:</label>
              <select
                value={visualFilters.severity}
                onChange={(e) => setVisualFilters({ ...visualFilters, severity: e.target.value })}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Source Stream:</label>
              <select
                value={visualFilters.source}
                onChange={(e) => setVisualFilters({ ...visualFilters, source: e.target.value })}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="">All Sources</option>
                <option value="Windows">Windows EventLog</option>
                <option value="EDR">Sysmon / EDR</option>
                <option value="Linux/Syslog">Linux Syslog</option>
                <option value="Firewall">Firewall / Network</option>
              </select>
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Event Type:</label>
              <input
                type="text"
                placeholder="e.g. B07_TEST"
                value={visualFilters.eventType}
                onChange={(e) => setVisualFilters({ ...visualFilters, eventType: e.target.value })}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1.5 text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Group By:</label>
              <select
                value={visualGroupBy}
                onChange={(e) => setVisualGroupBy(e.target.value)}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="">None (Raw Events)</option>
                <option value="host">host</option>
                <option value="severity">severity</option>
                <option value="user">user</option>
                <option value="src_ip">src_ip</option>
                <option value="source">source</option>
              </select>
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Aggregate / Limit:</label>
              <div className="flex gap-1.5">
                <select
                  value={visualAggFunction}
                  onChange={(e) => setVisualAggFunction(e.target.value as 'count' | 'dc')}
                  className="bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1.5 text-xs text-slate-100"
                >
                  <option value="count">count</option>
                  <option value="dc">dc</option>
                </select>
                <input
                  type="number"
                  min={1}
                  max={500}
                  value={visualLimit}
                  onChange={(e) => setVisualLimit(Math.max(1, Math.min(500, Number(e.target.value) || 50)))}
                  className="w-20 bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1.5 text-xs text-slate-100"
                />
              </div>
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Action:</label>
              <button
                onClick={() => executeSearch()}
                className="w-full mt-0.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold transition-colors"
              >
                Apply Filters
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Mode C: Advanced CSQL Editor */}
      {mode === 'CSQL' && (
        <div className="bg-[#0c1220] p-3.5 rounded-lg border border-[#1e2d47] space-y-2">
          {/* Templates & Field Chips */}
          <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
            <span className="text-slate-500 font-bold mr-1">Templates:</span>
            {templates.map((tpl, i) => (
              <button
                key={i}
                onClick={() => {
                  setQuery(tpl.query);
                  executeSearch(tpl.query, 'CSQL');
                }}
                className="px-2 py-0.5 rounded bg-[#16223b] hover:bg-cyan-950 hover:text-cyan-300 text-slate-300 border border-[#233557] whitespace-nowrap transition-colors"
              >
                {tpl.label}
              </button>
            ))}
          </div>

          {csqlFields.length > 0 && (
            <div className="flex items-center gap-1.5 overflow-x-auto pb-1 text-[10px] font-mono no-scrollbar">
              <span className="text-slate-500 uppercase whitespace-nowrap">Fields:</span>
              {csqlFields.slice(0, 12).map((fld) => (
                <button
                  key={fld.name}
                  type="button"
                  title={fld.description || `Insert ${fld.name}`}
                  onClick={() => setQuery((prev) => `${prev.trim()} ${fld.name}=""`)}
                  className="px-1.5 py-0.5 rounded bg-[#080d17] hover:border-cyan-500 text-cyan-300 border border-[#182235] whitespace-nowrap"
                >
                  {fld.name}
                </button>
              ))}
            </div>
          )}

          {/* Large Code Editor */}
          <div className="relative font-mono space-y-1.5">
            <textarea
              rows={3}
              value={query}
              onChange={(e) => handleQueryInputChange(e.target.value)}
              placeholder='search severity="critical" | stats count by host | sort -count  OR  FROM events WHERE host.name = "LAB-01"'
              className="w-full bg-[#060a12] border border-[#1e2d47] focus:border-cyan-500 rounded p-3 text-xs font-mono text-cyan-200 focus:outline-none resize-none leading-relaxed"
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                  executeSearch();
                }
              }}
            />
            {autocompleteSuggestions.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                <span className="text-slate-500">Suggestions:</span>
                {autocompleteSuggestions.map((s, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => {
                      const parts = query.split(/\s+/);
                      parts[parts.length - 1] = s.label;
                      setQuery(parts.join(' ') + ' ');
                      setAutocompleteSuggestions([]);
                    }}
                    className="px-2 py-0.5 rounded bg-[#0c1526] hover:bg-cyan-950 border border-[#1e2d47] text-cyan-300"
                  >
                    {s.label} <span className="text-slate-500">({s.kind})</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Execution Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 font-mono text-xs">
            <div className="flex flex-wrap items-center gap-2">
              {/* Time Range Presets + Dropdown */}
              <div className="flex items-center gap-1 bg-[#060a12] border border-[#1e2d47] px-2 py-1 rounded">
                <Clock className="w-3.5 h-3.5 text-slate-400" />
                <select
                  value={timeRange}
                  onChange={(e) => {
                    const nextRange = e.target.value;
                    setTimeRange(nextRange);
                    if (nextRange !== 'Custom') {
                      executeSearch(undefined, undefined, nextRange);
                    }
                  }}
                  className="bg-transparent border-none text-xs text-slate-200 focus:outline-none"
                >
                  <option value="Last 15 Minutes" className="bg-[#0c1220]">Last 15 Minutes</option>
                  <option value="Last 1 Hour" className="bg-[#0c1220]">Last 1 Hour</option>
                  <option value="Last 24 Hours" className="bg-[#0c1220]">Last 24 Hours</option>
                  <option value="Last 7 Days" className="bg-[#0c1220]">Last 7 Days</option>
                  <option value="Custom" className="bg-[#0c1220]">Custom Range</option>
                </select>
              </div>
              {timeRange === 'Custom' && (
                <div className="flex items-center gap-1.5">
                  <input
                    type="datetime-local"
                    value={customStart}
                    onChange={(e) => setCustomStart(e.target.value)}
                    className="bg-[#060a12] border border-[#1e2d47] px-1.5 py-1 rounded text-[11px] text-slate-200"
                  />
                  <span className="text-slate-500">to</span>
                  <input
                    type="datetime-local"
                    value={customEnd}
                    onChange={(e) => setCustomEnd(e.target.value)}
                    className="bg-[#060a12] border border-[#1e2d47] px-1.5 py-1 rounded text-[11px] text-slate-200"
                  />
                </div>
              )}

              {/* Save Search Toggle */}
              <button
                onClick={() => {
                  setSaveTitle(query.slice(0, 40));
                  setSaveDialogOpen((prev) => !prev);
                }}
                className="flex items-center gap-1 px-2.5 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-300 transition-colors"
              >
                <Bookmark className="w-3.5 h-3.5 text-amber-400" />
                <span>Save</span>
              </button>
            </div>

            <div className="flex items-center gap-2">
              <div className="flex items-center gap-1 bg-[#060a12] border border-[#1e2d47] rounded px-1">
                <button
                  onClick={() => handleExport('csv')}
                  className="px-2 py-1 hover:text-cyan-300 text-slate-400 transition-colors text-[11px]"
                >
                  Export CSV
                </button>
                <span className="text-slate-600">|</span>
                <button
                  onClick={() => handleExport('json')}
                  className="px-2 py-1 hover:text-cyan-300 text-slate-400 transition-colors text-[11px]"
                >
                  Export JSON
                </button>
              </div>

              <button
                type="button"
                onClick={handlePreviewPlan}
                className="flex items-center gap-1 px-2.5 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-indigo-300 transition-colors"
              >
                <Eye className="w-3.5 h-3.5" />
                <span>Preview Plan</span>
              </button>

              {loading && activeQueryId && (
                <button
                  type="button"
                  onClick={handleCancelActiveQuery}
                  className="flex items-center gap-1 px-2.5 py-1 bg-red-950/60 hover:bg-red-900 border border-red-800 rounded text-red-200"
                >
                  <StopCircle className="w-3.5 h-3.5" />
                  <span>Cancel</span>
                </button>
              )}

              <button
                onClick={() => executeSearch()}
                disabled={loading}
                className="flex items-center gap-1.5 px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold shadow-md transition-colors disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>{loading ? 'Executing...' : 'Search'}</span>
              </button>
            </div>
          </div>

          {planPreview && (
            <div className="p-2.5 bg-[#060a12] border border-indigo-900/60 rounded text-[11px] font-mono space-y-1">
              <div className="flex items-center justify-between text-indigo-300 font-bold">
                <span>TRANSLATED QUERY PLAN ({planPreview.grammarVersion}) — valid={String(planPreview.valid)}</span>
                <button onClick={() => setPlanPreview(null)} className="text-slate-400 hover:text-white">×</button>
              </div>
              <div className="text-cyan-300">Canonical CSQL: {planPreview.canonicalCsql}</div>
              {planPreview.error && <div className="text-red-400">Syntax Error: {planPreview.error}</div>}
              {Array.isArray(planPreview.assumptions) && planPreview.assumptions.length > 0 && (
                <div className="text-slate-400">Assumptions: {planPreview.assumptions.join(' | ')}</div>
              )}
            </div>
          )}

          {saveDialogOpen && (
            <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[#182235] font-mono text-xs">
              <input
                type="text"
                value={saveTitle}
                onChange={(e) => setSaveTitle(e.target.value)}
                placeholder="Saved query title..."
                className="flex-1 min-w-[200px] bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1 text-xs text-slate-100"
              />
              <button
                onClick={handleSaveSearch}
                className="px-3 py-1 bg-amber-600 hover:bg-amber-500 text-white rounded font-bold"
              >
                Confirm Save
              </button>
              <button
                onClick={() => setSaveDialogOpen(false)}
                className="px-2.5 py-1 bg-[#121b2f] text-slate-300 rounded"
              >
                Cancel
              </button>
            </div>
          )}
        </div>
      )}

      {/* CSQL Histogram / Events Over Time Chart */}
      <EventsOverTimeChart
        timeline={timeline}
        totalEventsOverride={totalHits}
        title="CSQL QUERY TIMELINE & SEVERITY HISTOGRAM"
        subtitle={`${totalHits.toLocaleString()} matched events across ${timeRange}${tookMs !== null ? ` (${tookMs} ms)` : ''}`}
        onTimeSelect={(preset) => {
          const nextRange = PRESET_TO_TIMERANGE[preset];
          if (nextRange) {
            setTimeRange(nextRange);
            executeSearch(undefined, undefined, nextRange);
          }
        }}
      />

      {/* Collapsible Inspect Compiled DSL + Search Explain */}
      {(compiledDsl || explain) && (
        <div className="grid grid-cols-1 gap-2 font-mono text-xs">
          {compiledDsl && (
            <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
              <button
                onClick={() => setDslOpen(!dslOpen)}
                className="w-full flex items-center justify-between p-2.5 bg-[#080d17] hover:bg-[#0e1626] transition-colors"
              >
                <div className="flex items-center gap-2 text-amber-300 font-bold">
                  <Database className="w-4 h-4" />
                  <span>INSPECT COMPILED DSL</span>
                  <span className="text-[11px] text-slate-400 font-normal">
                    — {explain?.indexPattern || 'CyberShark Telemetry Index'} {tookMs !== null ? `• ${tookMs} ms` : ''}
                  </span>
                </div>
                {dslOpen ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
              </button>
              {dslOpen && (
                <div className="p-3 border-t border-[#182235] bg-[#070b14]">
                  <pre className="text-cyan-300 overflow-x-auto text-[11px] max-h-64">
                    {JSON.stringify(compiledDsl, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}

          {explain && (
            <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
              <button
                onClick={() => setExplainOpen(!explainOpen)}
                className="w-full flex items-center justify-between p-2.5 bg-[#080d17] hover:bg-[#0e1626] transition-colors"
              >
                <div className="flex items-center gap-2 text-cyan-400 font-bold">
                  <Info className="w-4 h-4" />
                  <span>SEARCH EXPLAIN (AST & PROVENANCE INSPECTION)</span>
                  <span className="text-[11px] text-slate-400 font-normal">
                    — {explain.recordsExamined ?? totalHits} examined, {explain.resultsReturned ?? results.length} returned
                    {explain.executionTimeMs != null ? ` in ${explain.executionTimeMs}ms` : ''}
                  </span>
                </div>
                {explainOpen ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
              </button>

              {explainOpen && (
                <div className="p-3.5 space-y-2 border-t border-[#182235] bg-[#070b14] text-[11px]">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    <div className="bg-[#0b101d] p-2.5 rounded border border-[#16223b]">
                      <span className="text-slate-400 block text-[10px] uppercase font-bold">Index Pattern:</span>
                      <span className="text-slate-200 mt-0.5 block">
                        {explain.indexPattern || explain.interpretedIntent || 'Compiled CSQL Pipeline'}
                      </span>
                    </div>
                    <div className="bg-[#0b101d] p-2.5 rounded border border-[#16223b]">
                      <span className="text-slate-400 block text-[10px] uppercase font-bold">Data Sources Scanned:</span>
                      <span className="text-cyan-300 mt-0.5 block">
                        {Array.isArray(explain.dataSourcesSearched)
                          ? explain.dataSourcesSearched.join(', ')
                          : 'CyberShark Telemetry Index'}
                      </span>
                    </div>
                    <div className="bg-[#0b101d] p-2.5 rounded border border-[#16223b]">
                      <span className="text-slate-400 block text-[10px] uppercase font-bold">Permission Boundaries:</span>
                      <span className="text-emerald-400 mt-0.5 block">
                        {explain.permissionRestrictions || 'Tenant RBAC enforced'}
                      </span>
                    </div>
                  </div>
                  <div className="bg-[#0b101d] p-2.5 rounded border border-[#16223b]">
                    <span className="text-slate-400 block text-[10px] uppercase font-bold mb-1">
                      Execution Plan / Stages:
                    </span>
                    <pre className="text-cyan-300 overflow-x-auto text-[10px]">
                      {JSON.stringify(explain.generatedQueryPlan || explain, null, 2)}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Field Discovery Sidebar + Search Results */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {facetGroups.length > 0 && (
          <div className="lg:col-span-3 bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-3 font-mono text-[11px] max-h-[560px] overflow-y-auto">
            <div className="font-bold text-cyan-300 border-b border-[#182235] pb-1.5">DISCOVERED FIELD FACETS</div>
            {facetGroups.map((grp) => (
              <div key={grp.field} className="space-y-1">
                <div className="flex justify-between text-slate-300 font-bold">
                  <span>{grp.field}</span>
                  {grp.coverage !== undefined && <span className="text-slate-500">{grp.coverage}%</span>}
                </div>
                {grp.values.slice(0, 6).map((tv) => (
                  <div key={tv.value} className="flex items-center justify-between gap-1 text-[10px] pl-1">
                    <span className="text-slate-400 truncate" title={tv.value}>
                      {tv.value} ({tv.count})
                    </span>
                    <div className="flex gap-1 shrink-0">
                      <button
                        onClick={() => handleFacetFilter(grp.field, tv.value, false)}
                        title="Include in CSQL (+)"
                        className="px-1.5 bg-emerald-950 hover:bg-emerald-900 text-emerald-300 rounded"
                      >
                        +
                      </button>
                      <button
                        onClick={() => handleFacetFilter(grp.field, tv.value, true)}
                        title="Exclude from CSQL (-)"
                        className="px-1.5 bg-red-950 hover:bg-red-900 text-red-300 rounded"
                      >
                        -
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            ))}
          </div>
        )}

        {/* Search Results Summary & Table */}
        <div
          className={`${facetGroups.length > 0 ? 'lg:col-span-9' : 'lg:col-span-12'} bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden`}
        >
          <div className="flex items-center justify-between p-3 border-b border-[#182235] font-mono text-xs">
            <div className="flex items-center gap-2">
              <span className="font-bold text-slate-100">MATCHING EVENTS</span>
              <span className="px-2 py-0.5 rounded text-[10px] bg-[#182235] text-cyan-300 font-bold">
                {results.length} returned ({totalHits.toLocaleString()} matched
                {tookMs !== null ? ` • ${tookMs}ms` : ''})
              </span>
            </div>
            <span className="text-[11px] text-slate-500">
              Click row to inspect raw vs normalized schema
            </span>
          </div>

          <div className="overflow-x-auto">
            {results.length === 0 ? (
              <div className="py-12 text-center text-slate-500 font-mono text-xs">
                {loading
                  ? 'Executing CSQL search across indexed telemetry...'
                  : 'No events match the specified CSQL query criteria.'}
              </div>
            ) : (
              <table className="w-full text-left font-mono text-xs">
                <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                  <tr>
                    <th className="py-2.5 px-3">Timestamp</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Source / Rule</th>
                    <th className="py-2.5 px-3">Host / Asset</th>
                    <th className="py-2.5 px-3">User</th>
                    <th className="py-2.5 px-3">Event Summary</th>
                    <th className="py-2.5 px-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#182235]">
                  {results.map((r, idx) => {
                    const rowId = String(r.id || r._id || r.event_id || idx);
                    return (
                      <tr
                        key={rowId}
                        onClick={() => setSelectedEvent(r)}
                        className="hover:bg-[#121b2f] cursor-pointer transition-colors"
                      >
                        <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                          {r.timestamp || r._time || '—'}
                        </td>
                        <td className="py-2 px-3">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] uppercase font-bold ${
                              r.severity === 'critical'
                                ? 'bg-red-950 text-red-300 border border-red-800'
                                : r.severity === 'high'
                                  ? 'bg-orange-950 text-orange-300 border border-orange-800'
                                  : r.severity === 'medium'
                                    ? 'bg-amber-950 text-amber-300 border border-amber-800'
                                    : 'bg-slate-900 text-slate-300 border border-slate-800'
                            }`}
                          >
                            {r.severity || 'info'}
                          </span>
                        </td>
                        <td className="py-2 px-3 text-cyan-400 whitespace-nowrap">
                          {r.rule || r.source || '—'}
                        </td>
                        <td className="py-2 px-3 text-slate-200 whitespace-nowrap">
                          {r.host || r.agent_name || '—'}
                        </td>
                        <td className="py-2 px-3 text-amber-300 whitespace-nowrap">
                          {r.user || '—'}
                        </td>
                        <td className="py-2 px-3 text-slate-300 truncate max-w-md">
                          {r.message || r.eventType || r.rule || r.rawLog || JSON.stringify(r)}
                        </td>
                        <td className="py-2 px-3 text-right whitespace-nowrap">
                          <button
                            onClick={(e) => handleBookmarkEvent(r, e)}
                            disabled={bookmarkingId === rowId}
                            title="Bookmark for Incident"
                            className="inline-flex items-center gap-1 px-2 py-0.5 bg-[#121b2f] hover:bg-amber-950/70 border border-[#233557] hover:border-amber-700 text-amber-300 rounded text-[10px]"
                          >
                            <BookmarkPlus className="w-3 h-3" />
                            <span>{bookmarkingId === rowId ? 'Saving...' : 'Bookmark'}</span>
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
          {hasMoreCursor && nextCursor && (
            <div className="p-3 border-t border-[#182235] flex justify-center font-mono text-xs">
              <button
                onClick={() => executeSearch(undefined, undefined, undefined, undefined, nextCursor)}
                disabled={loading}
                className="px-4 py-1.5 bg-[#121b2f] hover:bg-cyan-950 border border-[#1e2d47] text-cyan-300 rounded font-bold"
              >
                {loading ? 'Loading Page...' : 'Load Next Cursor Page →'}
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Saved & History Bar */}
      {(savedSearches.length > 0 || history.length > 0) && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
          <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-1.5">
            <div className="font-bold text-slate-300">SAVED &amp; SCHEDULED SEARCHES ({savedSearches.length})</div>
            {savedSearches.slice(0, 5).map((s) => (
              <div
                key={s.id}
                onClick={() => {
                  setMode('CSQL');
                  setQuery(s.query);
                  executeSearch(s.query, 'CSQL', s.timeRange || timeRange);
                }}
                className="p-1.5 bg-[#080d17] border border-[#182235] rounded cursor-pointer hover:border-cyan-700 flex items-center justify-between gap-2"
              >
                <span className="text-cyan-300 truncate">{s.title || s.name || s.query}</span>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-slate-500">{s.timeRange || '24h'}</span>
                  <button
                    onClick={(e) => handleDeleteSavedSearch(s.id, e)}
                    title="Delete saved search"
                    className="text-slate-500 hover:text-red-400"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              </div>
            ))}
          </div>
          <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-1.5">
            <div className="font-bold text-slate-300">RECENT QUERY HISTORY ({history.length})</div>
            {history.slice(0, 5).map((h, idx) => (
              <div
                key={h.id || idx}
                onClick={() => {
                  setMode('CSQL');
                  setQuery(h.query);
                  executeSearch(h.query, 'CSQL');
                }}
                className="p-1.5 bg-[#080d17] border border-[#182235] rounded cursor-pointer hover:border-cyan-700 flex justify-between gap-2"
              >
                <span className="text-slate-300 truncate">{h.query}</span>
                <span className="text-slate-500 whitespace-nowrap">
                  {h.resultCount ?? 0} rows
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Raw Event Detail Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-3xl w-full max-h-[85vh] flex flex-col shadow-2xl font-mono text-xs animate-in zoom-in-95">
            <div className="flex items-center justify-between p-3.5 border-b border-[#182235]">
              <div className="flex items-center gap-2">
                <FileCheck2 className="w-4 h-4 text-cyan-400" />
                <span className="font-bold text-white">EVENT DETAILS &amp; RAW LOG INSPECTION</span>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="text-slate-400 hover:text-white px-2 py-1 rounded"
              >
                ✕
              </button>
            </div>

            <div className="p-4 space-y-3 overflow-y-auto flex-1">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
                <div className="bg-[#070b14] p-2 rounded border border-[#16223b]">
                  <span className="text-slate-500 block text-[9px]">EVENT ID</span>
                  <span className="text-slate-200">{selectedEvent.id || selectedEvent._id || 'N/A'}</span>
                </div>
                <div className="bg-[#070b14] p-2 rounded border border-[#16223b]">
                  <span className="text-slate-500 block text-[9px]">SOURCE IP</span>
                  <span className="text-cyan-400">{selectedEvent.src_ip || selectedEvent.sourceIp || '—'}</span>
                </div>
                <div className="bg-[#070b14] p-2 rounded border border-[#16223b]">
                  <span className="text-slate-500 block text-[9px]">HOST / RULE ID</span>
                  <span className="text-slate-200">
                    {selectedEvent.host || '—'} {selectedEvent.rule_id ? `(#${selectedEvent.rule_id})` : ''}
                  </span>
                </div>
                <div className="bg-[#070b14] p-2 rounded border border-[#16223b]">
                  <span className="text-slate-500 block text-[9px]">SEVERITY</span>
                  <span className="text-red-400 uppercase font-bold">{selectedEvent.severity || 'info'}</span>
                </div>
              </div>

              <div className="bg-[#070b14] p-2.5 rounded border border-[#16223b] flex items-center justify-between">
                <div>
                  <span className="text-slate-500 block text-[9px] uppercase">SHA-256 Provenance Hash:</span>
                  <span className="text-[11px] text-cyan-300 break-all">
                    {selectedEvent.hash_sha256 || selectedEvent.hashSha256 || 'Not assigned'}
                  </span>
                </div>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(selectedEvent.hash_sha256 || selectedEvent.hashSha256 || '');
                    setCopiedHash(true);
                    setTimeout(() => setCopiedHash(false), 2000);
                  }}
                  className="px-2 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-300 ml-2"
                >
                  {copiedHash ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>

              <div>
                <span className="text-slate-400 block text-[10px] uppercase font-bold mb-1">
                  Normalized JSON Event Schema:
                </span>
                <pre className="p-3 bg-[#060a12] border border-[#182235] rounded text-cyan-200 overflow-x-auto text-[11px] max-h-60">
                  {JSON.stringify(selectedEvent, null, 2)}
                </pre>
              </div>
            </div>

            <div className="p-3 border-t border-[#182235] flex justify-between items-center">
              <button
                onClick={() => handleBookmarkEvent(selectedEvent)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-amber-600/20 hover:bg-amber-600/30 border border-amber-700 text-amber-300 rounded text-xs font-bold"
              >
                <BookmarkPlus className="w-3.5 h-3.5" />
                <span>Bookmark for Incident</span>
              </button>
              <button
                onClick={() => setSelectedEvent(null)}
                className="px-4 py-1.5 bg-[#121b2f] hover:bg-[#182542] text-slate-200 rounded text-xs font-bold"
              >
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
