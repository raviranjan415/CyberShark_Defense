import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { useUIStore } from '../../store/uiStore';
import { aiApi, AISearchResponse } from '../../services/api/ai';
import { USE_MOCK_API } from '../../services/api/client';
import { Search, Sparkles, ArrowRight, Loader2, FileText, Server, Flame, X, Terminal, AlertTriangle } from 'lucide-react';
import { SeverityBadge } from '../security/SeverityBadge';

export const GlobalSearchModal: React.FC = () => {
  const { globalSearchOpen, setGlobalSearchOpen } = useUIStore();
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AISearchResponse | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const navigate = useNavigate();

  // Keyboard shortcut cmd+k / ctrl+k listener
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setGlobalSearchOpen(!globalSearchOpen);
      }
      if (e.key === 'Escape' && globalSearchOpen) {
        setGlobalSearchOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [globalSearchOpen, setGlobalSearchOpen]);

  // Debounced search
  useEffect(() => {
    if (!query.trim()) {
      setResult(null);
      setErrorMsg(null);
      return;
    }
    const timer = setTimeout(async () => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await aiApi.executeAISearch(query);
        setResult(res);
      } catch (err: any) {
        setResult(null);
        setErrorMsg(
          String(
            err?.response?.data?.detail ||
              err?.message ||
              (USE_MOCK_API ? 'Demo search failed' : 'Live AI/Search query unavailable — press Enter to run directly in CSQL Explorer.')
          )
        );
      } finally {
        setLoading(false);
      }
    }, 250);
    return () => clearTimeout(timer);
  }, [query]);

  if (!globalSearchOpen) return null;

  const handleSelect = (url: string) => {
    setGlobalSearchOpen(false);
    navigate(url);
  };

  const handleRunInCsql = (rawQuery?: string) => {
    const q = (rawQuery || query).trim();
    if (!q) return;
    setGlobalSearchOpen(false);
    navigate(`/search?q=${encodeURIComponent(q)}`);
  };

  const sampleQueries = [
    'src_ip = "198.51.100.24"',
    'severity = "critical"',
    'vulnerability.cve = "CVE-2024-38077"',
    'host = "WEB-SRV-01"',
    'Show critical assets involved in active incidents',
  ];

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-20 p-4">
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm transition-opacity"
        onClick={() => setGlobalSearchOpen(false)}
      />

      <div className="relative w-full max-w-2xl bg-[#0c121e] border border-[#1f2d47] rounded-xl shadow-2xl overflow-hidden z-10 animate-in fade-in zoom-in-95 duration-150">
        {/* Search Input Bar */}
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-[#182235] bg-[#090e18]">
          <Search className="w-4 h-4 text-cyan-400 flex-shrink-0" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && query.trim()) {
                e.preventDefault();
                handleRunInCsql();
              }
            }}
            placeholder="Search CSQL, IP, hash, CVE, host, incident, or natural language..."
            className="w-full bg-transparent text-sm text-slate-100 placeholder-slate-500 focus:outline-none font-mono"
          />
          {loading && <Loader2 className="w-4 h-4 text-cyan-400 animate-spin flex-shrink-0" />}
          {query.trim() && (
            <button
              type="button"
              onClick={() => handleRunInCsql()}
              className="px-2.5 py-1 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-[11px] font-mono font-semibold inline-flex items-center gap-1 flex-shrink-0"
            >
              <Terminal className="w-3 h-3" />
              <span>Run CSQL</span>
            </button>
          )}
          {query && (
            <button
              onClick={() => setQuery('')}
              className="text-slate-400 hover:text-slate-200 p-1"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        {errorMsg && (
          <div className="mx-4 mt-3 p-2.5 bg-red-950/50 border border-red-800/80 rounded-lg font-mono text-xs text-red-200 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-3.5 h-3.5 text-red-400 flex-shrink-0" />
              <span>{errorMsg}</span>
            </div>
            <button
              type="button"
              onClick={() => handleRunInCsql()}
              className="text-cyan-300 hover:underline whitespace-nowrap"
            >
              Open in /search →
            </button>
          </div>
        )}

        {/* Quick Sample Queries */}
        {!query && (
          <div className="p-4 space-y-3">
            <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block">
              SUGGESTED SECURITY QUERIES
            </span>
            <div className="flex flex-wrap gap-1.5">
              {sampleQueries.map((sq) => (
                <button
                  key={sq}
                  onClick={() => setQuery(sq)}
                  className="px-2.5 py-1 bg-[#121b2f] hover:bg-[#182235] border border-[#1e2d47] hover:border-slate-600 rounded text-xs font-mono text-slate-300 transition-colors"
                >
                  {sq}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Search Results & AI Interpretation */}
        {result && (
          <div className="max-h-[60vh] overflow-y-auto p-4 space-y-4 font-mono text-xs">
            {/* AI Interpretation Box */}
            <div className="bg-[#090e18] border border-[#1f2d47] rounded-lg p-3 space-y-1.5">
              <div className="flex items-center gap-1.5 text-cyan-400 font-semibold">
                <Sparkles className="w-3.5 h-3.5" />
                <span className="text-[11px] uppercase tracking-wider">AI / CSQL Query Resolution</span>
                <span className="text-[10px] text-slate-500 ml-auto">{result.confidence}% match</span>
              </div>
              <p className="text-xs text-slate-300 font-sans">
                {result.interpretedIntent || result.interpreted_intent}
              </p>
              {(result.generatedCsql || result.generated_csql) && (
                <div className="flex items-center justify-between gap-2 pt-1 border-t border-[#141f33]">
                  <code className="text-[11px] text-cyan-300 truncate">
                    {result.generatedCsql || result.generated_csql}
                  </code>
                  <button
                    type="button"
                    onClick={() => handleRunInCsql(result.generatedCsql || result.generated_csql)}
                    className="text-[11px] text-cyan-400 hover:underline whitespace-nowrap"
                  >
                    Run in CSQL →
                  </button>
                </div>
              )}
            </div>

            {/* Results items */}
            <div className="space-y-1.5">
              <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block px-1">
                RESOLVED ENTITIES ({result.results.length})
              </span>
              {result.results.length === 0 ? (
                <div className="text-center py-6 text-slate-500 text-xs">
                  No matching telemetry records or assets found.
                </div>
              ) : (
                result.results.map((item) => (
                  <div
                    key={item.id}
                    onClick={() => handleSelect(item.linkUrl)}
                    className="flex items-center justify-between p-2.5 rounded bg-[#0a0f1d] hover:bg-[#121b2f] border border-[#182235] hover:border-[#2b3d60] cursor-pointer transition-all group"
                  >
                    <div className="flex items-center gap-3">
                      <div className="p-1.5 bg-[#121b2f] border border-[#1e2d47] rounded text-slate-400 group-hover:text-cyan-400">
                        {item.type === 'ASSET' && <Server className="w-3.5 h-3.5" />}
                        {item.type === 'INCIDENT' && <Flame className="w-3.5 h-3.5 text-red-400" />}
                        {item.type === 'EVIDENCE' && <FileText className="w-3.5 h-3.5 text-cyan-400" />}
                        {item.type !== 'ASSET' && item.type !== 'INCIDENT' && item.type !== 'EVIDENCE' && (
                          <Search className="w-3.5 h-3.5" />
                        )}
                      </div>
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-slate-200">{item.title}</span>
                          <span className="text-[9px] px-1 py-0.2 bg-[#182235] text-slate-400 rounded">
                            {item.type}
                          </span>
                        </div>
                        <span className="text-[11px] text-slate-400 block font-sans mt-0.5">
                          {item.subtitle}
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      {item.severity && <SeverityBadge severity={item.severity} size="xs" />}
                      <ArrowRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400 transition-transform group-hover:translate-x-0.5" />
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {/* Footer */}
        <div className="px-4 py-2 bg-[#080d17] border-t border-[#182235] flex items-center justify-between text-[11px] font-mono text-slate-500">
          <span>Navigate with ↑↓ and Enter</span>
          <span>ESC to Close</span>
        </div>
      </div>
    </div>
  );
};
