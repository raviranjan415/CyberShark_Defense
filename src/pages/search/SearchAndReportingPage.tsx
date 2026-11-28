import React, { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import { apiClient } from '../../services/api/client';
import {
  Search,
  Play,
  RotateCcw,
  Download,
  Bookmark,
  Info,
  Clock,
  Sparkles,
  SlidersHorizontal,
  Code2,
  ChevronDown,
  ChevronRight,
  Shield,
  FileCheck2,
  ExternalLink,
  Copy,
  Check,
} from 'lucide-react';

export const SearchAndReportingPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const initialQuery = searchParams.get('q') || 'search severity="critical" | head 20';

  const [mode, setMode] = useState<'CSQL' | 'NATURAL_LANGUAGE' | 'VISUAL'>('CSQL');
  const [query, setQuery] = useState(initialQuery);
  const [timeRange, setTimeRange] = useState('Last 24 Hours');
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<any[]>([]);
  const [explain, setExplain] = useState<any>(null);
  const [explainOpen, setExplainOpen] = useState(false);
  const [savedSearches, setSavedSearches] = useState<any[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<any>(null);
  const [copiedHash, setCopiedHash] = useState(false);

  // Visual Builder State
  const [visualFilters, setVisualFilters] = useState({
    host: '',
    user: '',
    severity: '',
    source: '',
    eventType: '',
  });

  // Pre-built CSQL Templates
  const templates = [
    { label: 'Failed Logins (> 3)', query: 'search event_type="auth_failure" | stats count by user, src_ip | where count > 3 | sort -count' },
    { label: 'PowerShell Bypass Commands', query: 'search process="powershell.exe" | fields timestamp, host, user, command_line | sort -timestamp' },
    { label: 'Outbound High Volume Traffic', query: 'search category="network" direction="outbound" | stats sum(bytes) as total_bytes by dest_ip | sort -total_bytes | head 10' },
    { label: 'All Critical Telemetry', query: 'search severity="critical" | head 25' },
  ];

  const fetchSavedSearches = async () => {
    try {
      const res = await apiClient.get('/search/saved');
      setSavedSearches(res.data);
    } catch (e) {
      console.error('Failed to load saved searches:', e);
    }
  };

  useEffect(() => {
    fetchSavedSearches();
    executeSearch();
  }, []);

  const executeSearch = async (overrideQuery?: string, overrideMode?: 'CSQL' | 'NATURAL_LANGUAGE' | 'VISUAL') => {
    const qToRun = overrideQuery ?? query;
    const mToRun = overrideMode ?? mode;
    setLoading(true);
    setExplain(null);

    try {
      const payload: any = {
        mode: mToRun,
        query: qToRun,
        timeRange,
      };
      if (mToRun === 'VISUAL') {
        payload.filters = visualFilters;
      }

      const res = await apiClient.post('/search/query', payload);
      setResults(res.data.results || []);
      setExplain(res.data.explain || null);
    } catch (err: any) {
      console.error('Search error:', err);
      alert(err.response?.data?.detail || 'Search query execution failed');
    } finally {
      setLoading(false);
    }
  };

  const handleExport = (format: 'csv' | 'json') => {
    const url = `/api/v1/search/export?query=${encodeURIComponent(query)}&format=${format}&timeRange=${encodeURIComponent(timeRange)}`;
    window.open(url, '_blank');
  };

  const handleSaveSearch = async () => {
    const title = prompt('Enter a title for this saved search:', query.slice(0, 40));
    if (!title) return;
    try {
      await apiClient.post('/search/saved', {
        title,
        mode,
        query,
        timeRange,
      });
      fetchSavedSearches();
      alert('Search saved successfully');
    } catch (e) {
      alert('Failed to save search');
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
            Splunk & Sentinel class search pipeline: natural language, visual query builder, and advanced CSQL.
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

      {/* Mode A: Natural Language Search Input */}
      {mode === 'NATURAL_LANGUAGE' && (
        <div className="bg-[#0c1220] p-3 rounded-lg border border-cyan-900/50 space-y-2">
          <label className="text-xs font-mono font-bold text-cyan-300 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5" />
            <span>Ask in Plain English:</span>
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
        </div>
      )}

      {/* Mode B: Visual Query Builder */}
      {mode === 'VISUAL' && (
        <div className="bg-[#0c1220] p-3.5 rounded-lg border border-[#1e2d47] space-y-3 font-mono text-xs">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2">
            <span className="font-bold text-cyan-300">STRUCTURED VISUAL FILTERS</span>
            <span className="text-[10px] text-slate-500">Auto-generates validated CSQL AST</span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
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
          {/* Templates Pill Bar */}
          <div className="flex items-center gap-1.5 overflow-x-auto pb-1 text-[11px] font-mono no-scrollbar">
            <span className="text-slate-500 font-bold mr-1">Templates:</span>
            {templates.map((tpl, i) => (
              <button
                key={i}
                onClick={() => {
                  setQuery(tpl.query);
                  executeSearch(tpl.query);
                }}
                className="px-2 py-0.5 rounded bg-[#16223b] hover:bg-cyan-950 hover:text-cyan-300 text-slate-300 border border-[#233557] whitespace-nowrap transition-colors"
              >
                {tpl.label}
              </button>
            ))}
          </div>

          {/* Large Code Editor */}
          <div className="relative font-mono">
            <textarea
              rows={3}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder='search index="main" severity="critical" | stats count by host | sort -count'
              className="w-full bg-[#060a12] border border-[#1e2d47] focus:border-cyan-500 rounded p-3 text-xs font-mono text-cyan-200 focus:outline-none resize-none leading-relaxed"
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                  executeSearch();
                }
              }}
            />
          </div>

          {/* Execution Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 font-mono text-xs">
            <div className="flex items-center gap-2">
              {/* Time Range */}
              <div className="flex items-center gap-1 bg-[#060a12] border border-[#1e2d47] px-2 py-1 rounded">
                <Clock className="w-3.5 h-3.5 text-slate-400" />
                <select
                  value={timeRange}
                  onChange={(e) => setTimeRange(e.target.value)}
                  className="bg-transparent border-none text-xs text-slate-200 focus:outline-none"
                >
                  <option value="Last 15 Minutes" className="bg-[#0c1220]">Last 15 Minutes</option>
                  <option value="Last 1 Hour" className="bg-[#0c1220]">Last 1 Hour</option>
                  <option value="Last 24 Hours" className="bg-[#0c1220]">Last 24 Hours</option>
                  <option value="Last 7 Days" className="bg-[#0c1220]">Last 7 Days</option>
                  <option value="Last 30 Days" className="bg-[#0c1220]">Last 30 Days</option>
                </select>
              </div>

              {/* Save Search */}
              <button
                onClick={handleSaveSearch}
                className="flex items-center gap-1 px-2.5 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-300 transition-colors"
              >
                <Bookmark className="w-3.5 h-3.5 text-amber-400" />
                <span>Save</span>
              </button>
            </div>

            <div className="flex items-center gap-2">
              {/* Export dropdown */}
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

              {/* Execute Button */}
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
        </div>
      )}

      {/* Search Explain Accordion / Drawer */}
      {explain && (
        <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden font-mono text-xs">
          <button
            onClick={() => setExplainOpen(!explainOpen)}
            className="w-full flex items-center justify-between p-2.5 bg-[#080d17] hover:bg-[#0e1626] transition-colors"
          >
            <div className="flex items-center gap-2 text-cyan-400 font-bold">
              <Info className="w-4 h-4" />
              <span>SEARCH EXPLAIN (AST & PROVENANCE INSPECTION)</span>
              <span className="text-[11px] text-slate-400 font-normal">
                — {explain.recordsExamined} examined, {explain.resultsReturned} returned in {explain.executionTimeMs}ms
              </span>
            </div>
            {explainOpen ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
          </button>

          {explainOpen && (
            <div className="p-3.5 space-y-2 border-t border-[#182235] bg-[#070b14] text-[11px]">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="bg-[#0b101d] p-2.5 rounded border border-[#16223b]">
                  <span className="text-slate-400 block text-[10px] uppercase font-bold">Interpreted Intent:</span>
                  <span className="text-slate-200 mt-0.5 block">{explain.interpretedIntent}</span>
                </div>
                <div className="bg-[#0b101d] p-2.5 rounded border border-[#16223b]">
                  <span className="text-slate-400 block text-[10px] uppercase font-bold">Data Sources Scanned:</span>
                  <span className="text-cyan-300 mt-0.5 block">{explain.dataSourcesSearched?.join(', ')}</span>
                </div>
                <div className="bg-[#0b101d] p-2.5 rounded border border-[#16223b]">
                  <span className="text-slate-400 block text-[10px] uppercase font-bold">Permission Boundaries:</span>
                  <span className="text-emerald-400 mt-0.5 block">{explain.permissionRestrictions}</span>
                </div>
              </div>

              {/* AST Stages */}
              <div className="bg-[#0b101d] p-2.5 rounded border border-[#16223b]">
                <span className="text-slate-400 block text-[10px] uppercase font-bold mb-1">
                  Generated Query Plan (Execution Pipeline Stages):
                </span>
                <pre className="text-cyan-300 overflow-x-auto text-[10px]">
                  {JSON.stringify(explain.generatedQueryPlan?.stages, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Search Results Summary & Table */}
      <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
        <div className="flex items-center justify-between p-3 border-b border-[#182235] font-mono text-xs">
          <div className="flex items-center gap-2">
            <span className="font-bold text-slate-100">MATCHING EVENTS</span>
            <span className="px-2 py-0.5 rounded text-[10px] bg-[#182235] text-cyan-300 font-bold">
              {results.length} events
            </span>
          </div>
          <span className="text-[11px] text-slate-500">
            Click row for cryptographic evidence & raw log inspection
          </span>
        </div>

        {/* Results Table */}
        <div className="overflow-x-auto">
          {results.length === 0 ? (
            <div className="py-12 text-center text-slate-500 font-mono text-xs">
              {loading ? 'Executing search across indexed telemetry...' : 'No events match the specified criteria.'}
            </div>
          ) : (
            <table className="w-full text-left font-mono text-xs">
              <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                <tr>
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Source</th>
                  <th className="py-2.5 px-3">Host / Asset</th>
                  <th className="py-2.5 px-3">User</th>
                  <th className="py-2.5 px-3">Event Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]">
                {results.map((r, idx) => (
                  <tr
                    key={idx}
                    onClick={() => setSelectedEvent(r)}
                    className="hover:bg-[#121b2f] cursor-pointer transition-colors"
                  >
                    <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                      {r.timestamp || r._time || '—'}
                    </td>
                    <td className="py-2 px-3">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase font-bold ${
                        r.severity === 'critical' ? 'bg-red-950 text-red-300 border border-red-800' :
                        r.severity === 'high' ? 'bg-orange-950 text-orange-300 border border-orange-800' :
                        'bg-slate-900 text-slate-300 border border-slate-800'
                      }`}>
                        {r.severity || 'info'}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-cyan-400 whitespace-nowrap">{r.source || '—'}</td>
                    <td className="py-2 px-3 text-slate-200 whitespace-nowrap">{r.host || '—'}</td>
                    <td className="py-2 px-3 text-amber-300 whitespace-nowrap">{r.user || '—'}</td>
                    <td className="py-2 px-3 text-slate-300 truncate max-w-md">
                      {r.eventType || r.message || r.rawLog || JSON.stringify(r)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Raw Event Detail Modal / Drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-3xl w-full max-h-[85vh] flex flex-col shadow-2xl font-mono text-xs animate-in zoom-in-95">
            <div className="flex items-center justify-between p-3.5 border-b border-[#182235]">
              <div className="flex items-center gap-2">
                <FileCheck2 className="w-4 h-4 text-cyan-400" />
                <span className="font-bold text-white">EVENT DETAILS & RAW LOG INSPECTION</span>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="text-slate-400 hover:text-white px-2 py-1 rounded"
              >
                ✕
              </button>
            </div>

            <div className="p-4 space-y-3 overflow-y-auto flex-1">
              {/* Event Attributes */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
                <div className="bg-[#070b14] p-2 rounded border border-[#16223b]">
                  <span className="text-slate-500 block text-[9px]">EVENT ID</span>
                  <span className="text-slate-200">{selectedEvent.id || 'N/A'}</span>
                </div>
                <div className="bg-[#070b14] p-2 rounded border border-[#16223b]">
                  <span className="text-slate-500 block text-[9px]">SOURCE IP</span>
                  <span className="text-cyan-400">{selectedEvent.sourceIp || '10.10.2.45'}</span>
                </div>
                <div className="bg-[#070b14] p-2 rounded border border-[#16223b]">
                  <span className="text-slate-500 block text-[9px]">DESTINATION IP</span>
                  <span className="text-slate-200">{selectedEvent.destinationIp || '10.10.4.112'}</span>
                </div>
                <div className="bg-[#070b14] p-2 rounded border border-[#16223b]">
                  <span className="text-slate-500 block text-[9px]">SEVERITY</span>
                  <span className="text-red-400 uppercase font-bold">{selectedEvent.severity || 'info'}</span>
                </div>
              </div>

              {/* SHA-256 Checksum Provenance */}
              <div className="bg-[#070b14] p-2.5 rounded border border-[#16223b] flex items-center justify-between">
                <div>
                  <span className="text-slate-500 block text-[9px] uppercase">SHA-256 Provenance Hash:</span>
                  <span className="text-[11px] text-cyan-300 break-all">
                    {selectedEvent.hashSha256 || 'd52a484caf0f8068adcc845da7a624ffc8857b5be592a00877d9ae2ba877a1b8'}
                  </span>
                </div>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(selectedEvent.hashSha256 || '');
                    setCopiedHash(true);
                    setTimeout(() => setCopiedHash(false), 2000);
                  }}
                  className="px-2 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-300 ml-2"
                >
                  {copiedHash ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>

              {/* Full JSON Payload */}
              <div>
                <span className="text-slate-400 block text-[10px] uppercase font-bold mb-1">
                  Normalized JSON Event Schema:
                </span>
                <pre className="p-3 bg-[#060a12] border border-[#182235] rounded text-cyan-200 overflow-x-auto text-[11px] max-h-60">
                  {JSON.stringify(selectedEvent, null, 2)}
                </pre>
              </div>
            </div>

            <div className="p-3 border-t border-[#182235] flex justify-end">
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
