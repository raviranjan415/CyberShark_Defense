import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiClient } from '../../services/api/client';
import {
  searchApi,
  HuntRule,
  InvestigationBookmark,
} from '../../services/api/search';
import {
  Compass,
  Play,
  Bookmark,
  Share2,
  Terminal,
  Trash2,
  AlertTriangle,
  RefreshCw,
  ChevronDown,
  ChevronRight,
  Layers,
  ExternalLink,
} from 'lucide-react';

interface BatchHuntSummaryItem {
  hunt: HuntRule;
  hits: number;
  tookMs?: number;
  indexerConnected: boolean;
  error?: string | null;
  results: any[];
}

export const ThreatHuntingPage: React.FC = () => {
  const navigate = useNavigate();

  const [huntingHypotheses, setHuntingHypotheses] = useState<HuntRule[]>([]);
  const [selectedHunt, setSelectedHunt] = useState<HuntRule | null>(null);
  const [huntQuery, setHuntQuery] = useState('');
  const [timeRange, setTimeRange] = useState('Last 24 Hours');
  const [results, setResults] = useState<any[]>([]);
  const [expandedRowIdx, setExpandedRowIdx] = useState<number | null>(null);
  const [tookMs, setTookMs] = useState<number | null>(null);
  const [totalHits, setTotalHits] = useState<number>(0);

  const [bookmarks, setBookmarks] = useState<InvestigationBookmark[]>([]);
  const [loading, setLoading] = useState(false);
  const [batchLoading, setBatchLoading] = useState(false);
  const [batchSummary, setBatchSummary] = useState<BatchHuntSummaryItem[]>([]);

  const [indexerConnected, setIndexerConnected] = useState<boolean>(true);
  const [indexerError, setIndexerError] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [promotedIncidentId, setPromotedIncidentId] = useState<string | null>(null);

  const loadData = async () => {
    setErrorMessage(null);
    try {
      const [huntsData, bmList] = await Promise.all([
        searchApi.getHunts(),
        searchApi.getBookmarks(),
      ]);
      const hunts = huntsData?.hunts || [];
      setHuntingHypotheses(hunts);
      if (hunts.length > 0 && !selectedHunt) {
        setSelectedHunt(hunts[0]);
        setHuntQuery(hunts[0].csql);
      }
      setBookmarks(bmList);
    } catch (e: any) {
      console.error('Failed to load hunts/bookmarks:', e);
      setErrorMessage(e?.response?.data?.detail || 'Failed to load hunting catalog and bookmarks');
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleRunHunt = async () => {
    setLoading(true);
    setErrorMessage(null);
    setStatusNotice(null);
    setExpandedRowIdx(null);

    try {
      const isCatalogUnmodified =
        selectedHunt && huntQuery.trim() === selectedHunt.csql.trim();
      const res = isCatalogUnmodified
        ? await searchApi.runHunt(selectedHunt!.id, { timeRange })
        : await searchApi.executeQuery({
            mode: 'CSQL',
            query: huntQuery,
            timeRange,
          });

      setResults(res.results || []);
      setTotalHits(res.total_hits ?? res.total ?? res.count ?? 0);
      setTookMs(res.took_ms ?? null);
      setIndexerConnected(res.indexer_connected !== false);
      setIndexerError(res.indexer_error || null);
    } catch (e: any) {
      setErrorMessage(e?.response?.data?.detail || 'Hunting query execution failed');
    } finally {
      setLoading(false);
    }
  };

  const handleRunAllHunts = async () => {
    if (huntingHypotheses.length === 0) return;
    setBatchLoading(true);
    setErrorMessage(null);
    setStatusNotice(null);
    const summaries: BatchHuntSummaryItem[] = [];
    let anyOffline = false;
    let firstOfflineErr: string | null = null;

    try {
      const chunkSize = 4;
      for (let i = 0; i < huntingHypotheses.length; i += chunkSize) {
        const slice = huntingHypotheses.slice(i, i + chunkSize);
        const batch = await Promise.all(
          slice.map(async (hunt) => {
            try {
              const res = await searchApi.runHunt(hunt.id, { timeRange });
              const connected = res.indexer_connected !== false;
              if (!connected && !firstOfflineErr) {
                anyOffline = true;
                firstOfflineErr = res.indexer_error || 'CyberShark Indexer is unreachable';
              }
              return {
                hunt,
                hits: res.total_hits ?? res.total ?? res.count ?? (res.results || []).length,
                tookMs: res.took_ms,
                indexerConnected: connected,
                error: res.indexer_error || null,
                results: res.results || [],
              };
            } catch (err: any) {
              return {
                hunt,
                hits: 0,
                indexerConnected: false,
                error: err?.response?.data?.detail || err?.message || 'Execution failed',
                results: [],
              };
            }
          }),
        );
        summaries.push(...batch);
      }

      setBatchSummary(summaries);
      if (anyOffline) {
        setIndexerConnected(false);
        setIndexerError(firstOfflineErr);
      } else {
        setIndexerConnected(true);
        setIndexerError(null);
      }

      const matched = summaries.filter((s) => s.hits > 0);
      if (matched.length > 0) {
        setSelectedHunt(matched[0].hunt);
        setHuntQuery(matched[0].hunt.csql);
        setResults(matched[0].results);
        setTotalHits(matched[0].hits);
        setTookMs(matched[0].tookMs ?? null);
      }
      setStatusNotice(
        `Completed ${summaries.length} catalog threat hunts (${matched.length} hunts matched telemetry).`,
      );
    } finally {
      setBatchLoading(false);
    }
  };

  const handleBookmarkRow = async (row: any, idx: number, e: React.MouseEvent) => {
    e.stopPropagation();
    const evId = String(row.event_id || row.id || row._id || `hunt-evt-${idx}-${Date.now()}`);
    setErrorMessage(null);
    try {
      await searchApi.createBookmark({
        title: selectedHunt ? `${selectedHunt.id}: ${selectedHunt.title}` : 'Hunt Evidence Bookmark',
        huntId: selectedHunt?.id,
        query: huntQuery,
        eventIds: [evId],
        severity: String(row.severity || 'high').toLowerCase(),
        notes: row.message || row.command_line || JSON.stringify(row.raw_event || row).slice(0, 200),
      });
      setStatusNotice(`Saved hunting bookmark for event ${evId}.`);
      loadData();
    } catch (err: any) {
      setErrorMessage(err?.response?.data?.detail || 'Failed to save bookmark');
    }
  };

  const handlePromoteBookmark = async (bm: InvestigationBookmark) => {
    setErrorMessage(null);
    setPromotedIncidentId(null);
    try {
      const res = await searchApi.promoteBookmarkToIncident(bm.id, {
        title: `Hunt Finding: ${bm.title}`,
        severity: (bm.severity || 'HIGH').toUpperCase(),
      });
      const incId = res?.incident?.id;
      if (incId) {
        setPromotedIncidentId(incId);
        setStatusNotice(`Promoted bookmark ${bm.id} to Incident ${incId}.`);
      }
      loadData();
    } catch (e: any) {
      setErrorMessage(e?.response?.data?.detail || 'Failed to promote bookmark to incident');
    }
  };

  const handleDeleteBookmark = async (bmId: string) => {
    try {
      await searchApi.deleteBookmark(bmId);
      loadData();
    } catch (e: any) {
      setErrorMessage(e?.response?.data?.detail || 'Failed to delete bookmark');
    }
  };

  const handleEscalateToInvestigation = async () => {
    setErrorMessage(null);
    try {
      const res = await apiClient.post('/investigations', {
        title: `Threat Hunt: ${selectedHunt?.title || 'Ad-Hoc Hunt'}`,
        priority: 'HIGH',
      });
      setStatusNotice(`Escalated hunt to Investigation ${res.data.id}.`);
      navigate('/investigations');
    } catch (e: any) {
      setErrorMessage(e?.response?.data?.detail || 'Failed to escalate hunt findings');
    }
  };

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <Compass className="w-5 h-5 text-cyan-400" />
              THREAT HUNTING WORKSPACE
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 border border-cyan-800 text-cyan-300">
              {huntingHypotheses.length} MITRE ATT&amp;CK HUNTS
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Conduct proactive hypothesis-driven CSQL threat hunts across indexed telemetry and promote evidence directly into Incidents.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={timeRange}
            onChange={(e) => setTimeRange(e.target.value)}
            className="bg-[#0c1220] border border-[#1e2d47] rounded px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="Last 15 Minutes">Last 15 Minutes</option>
            <option value="Last 1 Hour">Last 1 Hour</option>
            <option value="Last 24 Hours">Last 24 Hours</option>
            <option value="Last 7 Days">Last 7 Days</option>
          </select>

          <button
            onClick={handleRunAllHunts}
            disabled={batchLoading || huntingHypotheses.length === 0}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-indigo-950 hover:bg-indigo-900 border border-indigo-700 text-indigo-200 rounded font-bold transition-colors disabled:opacity-50"
          >
            <Layers className="w-3.5 h-3.5" />
            <span>{batchLoading ? 'Running All Hunts...' : 'Run All Hunts'}</span>
          </button>

          <button
            onClick={handleEscalateToInvestigation}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-red-950 hover:bg-red-900 border border-red-800 text-red-300 rounded font-bold transition-colors"
          >
            <Share2 className="w-3.5 h-3.5" />
            <span>Escalate to Investigation</span>
          </button>
        </div>
      </div>

      {/* Diagnostic / Status Banners */}
      {!indexerConnected && (
        <div className="flex flex-wrap items-center justify-between gap-3 bg-amber-950/60 border border-amber-700/80 text-amber-200 rounded-lg px-4 py-2.5">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <div>
              <span className="font-bold">CyberShark Indexer Offline: </span>
              <span>{indexerError || 'Unable to execute CSQL hunts against telemetry indexer.'}</span>
            </div>
          </div>
          <button
            onClick={handleRunHunt}
            className="inline-flex items-center gap-1.5 px-3 py-1 bg-amber-600 hover:bg-amber-500 text-white rounded font-bold"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {errorMessage && (
        <div className="flex items-center justify-between bg-red-950/60 border border-red-800 text-red-200 rounded-lg px-4 py-2">
          <span>{errorMessage}</span>
          <button onClick={() => setErrorMessage(null)} className="text-red-300 hover:text-white ml-4">
            ✕
          </button>
        </div>
      )}

      {statusNotice && (
        <div className="flex flex-wrap items-center justify-between gap-2 bg-emerald-950/50 border border-emerald-800 text-emerald-200 rounded-lg px-4 py-2">
          <div className="flex items-center gap-2">
            <span>{statusNotice}</span>
            {promotedIncidentId && (
              <Link
                to={`/incidents/${promotedIncidentId}`}
                className="inline-flex items-center gap-1 px-2 py-0.5 bg-emerald-700 hover:bg-emerald-600 text-white rounded font-bold"
              >
                <span>Open Incident {promotedIncidentId}</span>
                <ExternalLink className="w-3 h-3" />
              </Link>
            )}
          </div>
          <button onClick={() => setStatusNotice(null)} className="text-emerald-300 hover:text-white ml-4">
            ✕
          </button>
        </div>
      )}

      {/* Batch Hunt Summary Strip */}
      {batchSummary.length > 0 && (
        <div className="bg-[#0c1220] border border-indigo-900/60 rounded-lg p-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-bold text-indigo-300">
              ALL-HUNTS SWEEP RESULTS ({batchSummary.filter((s) => s.hits > 0).length} / {batchSummary.length} TRIGGERED)
            </span>
            <button onClick={() => setBatchSummary([])} className="text-slate-400 hover:text-white text-[11px]">
              Clear Summary
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 max-h-48 overflow-y-auto">
            {batchSummary.map((item) => (
              <button
                key={item.hunt.id}
                onClick={() => {
                  setSelectedHunt(item.hunt);
                  setHuntQuery(item.hunt.csql);
                  setResults(item.results);
                  setTotalHits(item.hits);
                  setTookMs(item.tookMs ?? null);
                  setExpandedRowIdx(null);
                }}
                className={`text-left p-2 rounded border transition-colors ${
                  item.hits > 0
                    ? 'bg-red-950/30 border-red-800/70 hover:border-red-500'
                    : 'bg-[#070b14] border-[#16223b] hover:border-cyan-700'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-bold text-cyan-300">{item.hunt.id}</span>
                  <span className={`font-bold ${item.hits > 0 ? 'text-red-300' : 'text-slate-500'}`}>
                    {item.hits} hits
                  </span>
                </div>
                <div className="text-[11px] text-slate-200 truncate mt-0.5">{item.hunt.title}</div>
                <div className="text-[10px] text-slate-500 truncate">{item.hunt.techniqueId}</div>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Hunting Hypotheses Catalog + Bookmarks */}
        <div className="lg:col-span-4 space-y-3">
          <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2 max-h-[460px] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-[#182235] pb-2">
              <span className="font-bold text-slate-300">HUNTING HYPOTHESES ({huntingHypotheses.length})</span>
              <span className="text-[10px] text-slate-500">MITRE ATT&amp;CK</span>
            </div>

            <div className="space-y-2">
              {huntingHypotheses.map((h) => (
                <div
                  key={h.id}
                  onClick={() => {
                    setSelectedHunt(h);
                    setHuntQuery(h.csql);
                  }}
                  className={`p-2.5 rounded border cursor-pointer transition-all ${
                    selectedHunt?.id === h.id
                      ? 'bg-[#121b2f] border-cyan-600/80 shadow-sm'
                      : 'bg-[#070b14] border-[#16223b] hover:bg-[#0e1626]'
                  }`}
                >
                  <div className="flex items-center justify-between text-[10px] mb-1">
                    <span className="font-bold text-cyan-300">{h.id}</span>
                    <span className="text-slate-400">
                      {h.techniqueId ? `${h.techniqueId} • ` : ''}{h.technique}
                    </span>
                  </div>
                  <div className="font-bold text-slate-200 text-xs mb-1">{h.title}</div>
                  <p className="text-[10px] text-slate-400 line-clamp-2">{h.description}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
            <div className="flex items-center justify-between border-b border-[#182235] pb-2">
              <span className="font-bold text-amber-300 flex items-center gap-1.5">
                <Bookmark className="w-3.5 h-3.5" /> HUNTING BOOKMARKS ({bookmarks.length})
              </span>
            </div>
            {bookmarks.length === 0 ? (
              <p className="text-[11px] text-slate-500">No hunting bookmarks saved yet.</p>
            ) : (
              <div className="space-y-2 max-h-60 overflow-y-auto">
                {bookmarks.map((bm) => (
                  <div key={bm.id} className="p-2 bg-[#070b14] border border-[#16223b] rounded space-y-1.5">
                    <div className="flex justify-between items-center">
                      <span className="font-bold text-cyan-300">{bm.id}</span>
                      <span className="text-[10px] text-slate-400">{bm.eventIds?.length || 0} event(s)</span>
                    </div>
                    <div className="text-slate-200 truncate">{bm.title}</div>
                    <div className="flex items-center justify-between gap-2 pt-1">
                      {bm.promotedIncidentId ? (
                        <Link
                          to={`/incidents/${bm.promotedIncidentId}`}
                          className="text-emerald-400 underline text-[10px] inline-flex items-center gap-1"
                        >
                          <span>Linked: {bm.promotedIncidentId}</span>
                          <ExternalLink className="w-3 h-3" />
                        </Link>
                      ) : (
                        <button
                          onClick={() => handlePromoteBookmark(bm)}
                          className="px-2 py-0.5 bg-cyan-700 hover:bg-cyan-600 text-white rounded text-[10px] font-bold"
                        >
                          Promote to Incident
                        </button>
                      )}
                      <button onClick={() => handleDeleteBookmark(bm.id)} className="text-slate-500 hover:text-red-400">
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right: Hunting Notebook & Execution Table */}
        <div className="lg:col-span-8 space-y-3">
          <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-2.5">
            <div className="flex items-center justify-between border-b border-[#182235] pb-2">
              <span className="font-bold text-cyan-300 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5" />
                HUNTING CSQL NOTEBOOK: {selectedHunt?.id || 'CUSTOM'}
              </span>
              <span className="text-[10px] text-slate-400">Time Range: {timeRange}</span>
            </div>

            <textarea
              rows={3}
              value={huntQuery}
              onChange={(e) => setHuntQuery(e.target.value)}
              className="w-full bg-[#060a12] border border-[#1e2d47] focus:border-cyan-500 rounded p-3 text-cyan-200 text-xs font-mono focus:outline-none resize-none leading-relaxed"
            />

            <div className="flex items-center justify-between pt-1">
              <span className="text-[10px] text-slate-500">
                Execute CSQL hypothesis across all indexed telemetry streams
              </span>
              <button
                onClick={handleRunHunt}
                disabled={loading}
                className="flex items-center gap-1.5 px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold shadow-md transition-colors disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>{loading ? 'Scanning Fleets...' : 'Execute Threat Hunt'}</span>
              </button>
            </div>
          </div>

          <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
            <div className="p-3 border-b border-[#182235] flex items-center justify-between">
              <span className="font-bold text-slate-100">HUNT EVIDENCE MATCHES</span>
              <span className="px-2 py-0.5 rounded text-[10px] bg-[#182235] text-cyan-300 font-bold">
                {results.length} shown ({totalHits.toLocaleString()} matched{tookMs !== null ? ` • ${tookMs}ms` : ''})
              </span>
            </div>

            <div className="overflow-x-auto">
              {results.length === 0 ? (
                <div className="py-12 text-center text-slate-500">
                  {loading
                    ? 'Evaluating threat hypothesis across indexed records...'
                    : 'Execute a threat hunt to inspect matching telemetry.'}
                </div>
              ) : (
                <table className="w-full text-left">
                  <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                    <tr>
                      <th className="py-2.5 px-3 w-6"></th>
                      <th className="py-2.5 px-3">Timestamp</th>
                      <th className="py-2.5 px-3">Host</th>
                      <th className="py-2.5 px-3">User</th>
                      <th className="py-2.5 px-3">Severity</th>
                      <th className="py-2.5 px-3">Telemetry Evidence</th>
                      <th className="py-2.5 px-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#182235]">
                    {results.map((r, i) => {
                      const isExpanded = expandedRowIdx === i;
                      return (
                        <React.Fragment key={i}>
                          <tr
                            onClick={() => setExpandedRowIdx(isExpanded ? null : i)}
                            className="hover:bg-[#121b2f] cursor-pointer transition-colors"
                          >
                            <td className="py-2 px-3 text-slate-500">
                              {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                            </td>
                            <td className="py-2 px-3 text-slate-400 whitespace-nowrap">{r.timestamp || r._time || '—'}</td>
                            <td className="py-2 px-3 text-slate-200">{r.host || r.agent_name || '—'}</td>
                            <td className="py-2 px-3 text-amber-300">{r.user || '—'}</td>
                            <td className="py-2 px-3">
                              <span className="text-red-400 font-bold uppercase">{r.severity || 'high'}</span>
                            </td>
                            <td className="py-2 px-3 text-slate-300 truncate max-w-md">
                              {r.process_cmd || r.command_line || r.rule || r.eventType || r.message || JSON.stringify(r)}
                            </td>
                            <td className="py-2 px-3 text-right whitespace-nowrap">
                              <button
                                onClick={(e) => handleBookmarkRow(r, i, e)}
                                className="inline-flex items-center gap-1 px-2 py-1 bg-[#121b2f] hover:bg-amber-950/60 border border-[#1e2d47] hover:border-amber-700 text-amber-300 rounded text-[10px]"
                              >
                                <Bookmark className="w-3 h-3" /> Bookmark
                              </button>
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="bg-[#070b14]">
                              <td colSpan={7} className="p-3 border-t border-[#16223b] space-y-2">
                                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
                                  <div><span className="text-slate-500">Host IP: </span><span className="text-slate-200">{r.host_ip || '—'}</span></div>
                                  <div><span className="text-slate-500">Source IP: </span><span className="text-cyan-300">{r.src_ip || r.sourceIp || '—'}</span></div>
                                  <div><span className="text-slate-500">Rule ID: </span><span className="text-slate-200">{r.rule_id || '—'}</span></div>
                                  <div><span className="text-slate-500">MITRE: </span><span className="text-indigo-300">{Array.isArray(r.mitre) ? r.mitre.join(', ') : (r.mitre || '—')}</span></div>
                                </div>
                                <pre className="p-2.5 bg-[#05080f] border border-[#182235] rounded text-[10px] text-cyan-200 overflow-x-auto max-h-56">
                                  {JSON.stringify(r.raw_event || r, null, 2)}
                                </pre>
                                <div className="flex justify-end">
                                  <Link
                                    to={`/search?q=${encodeURIComponent(huntQuery)}`}
                                    className="text-cyan-400 hover:underline text-[11px]"
                                  >
                                    Open Query in CSQL Workbench →
                                  </Link>
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
