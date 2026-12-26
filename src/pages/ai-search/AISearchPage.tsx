import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { aiApi, AISearchResponse } from '../../services/api/ai';
import { useAuthStore } from '../../store/authStore';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import {
  Search,
  Sparkles,
  ArrowRight,
  Server,
  Flame,
  FileText,
  Globe2,
  AlertTriangle,
  RefreshCw,
  Code2,
  Copy,
  Check,
  ExternalLink,
} from 'lucide-react';

export const AISearchPage: React.FC = () => {
  const canSearch = useAuthStore((s) => s.hasPermission('SEARCH') && s.hasPermission('BASIC_AI_QUERY'));
  const [query, setQuery] = useState('Find critical alerts and suspicious PowerShell execution');
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [searchResult, setSearchResult] = useState<AISearchResponse | null>(null);
  const [copiedCsql, setCopiedCsql] = useState(false);

  useEffect(() => {
    const clearRestricted = () => {
      setSearchResult(null);
      setErrorMessage(null);
    };
    if (!canSearch) clearRestricted();
    window.addEventListener('cybershark:clear_restricted_cache', clearRestricted);
    return () => window.removeEventListener('cybershark:clear_restricted_cache', clearRestricted);
  }, [canSearch]);

  const sampleQueries = [
    'Find critical alerts across all hosts',
    'Show failed SSH logins and brute force attempts',
    'Find suspicious PowerShell executions in the last 24 hours',
    'List top hosts by high severity alerts',
    'Show events involving IP 198.51.100.24',
  ];

  const handleSearch = async (q: string) => {
    if (!q.trim()) return;
    setLoading(true);
    setErrorMessage(null);
    try {
      const res = await aiApi.executeAISearch(q);
      setSearchResult(res);
    } catch (err: any) {
      setErrorMessage(err?.response?.data?.detail || err?.message || 'Natural-language AI search failed');
    } finally {
      setLoading(false);
    }
  };

  const generatedCsql = searchResult?.generatedCsql || searchResult?.generated_csql || '';
  const explanationText =
    searchResult?.explanation ||
    searchResult?.answer ||
    searchResult?.groundedSummary ||
    searchResult?.interpretedIntent ||
    searchResult?.interpreted_intent ||
    '';
  const evidenceIds = searchResult?.evidenceGroundingIds || [];
  const extractedEntities = searchResult?.extractedEntities || [];
  const correlatedResults = searchResult?.results || [];
  const aggregatedResults = searchResult?.aggregatedResults || [];

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyan-950/60 border border-cyan-800/80 rounded text-cyan-400">
            <Search className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                NATURAL-LANGUAGE AI SECURITY SEARCH &amp; CSQL TRANSLATOR
              </h1>
              <span className="text-[10px] font-mono px-1.5 py-0.2 bg-indigo-950/60 border border-indigo-800/80 text-indigo-300 rounded">
                EVIDENCE-GROUNDED NL → CSQL
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Ask operational security questions in plain English to compile validated CSQL over live CyberShark telemetry.
            </p>
          </div>
        </div>
      </div>

      {/* Query Search Box */}
      <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleSearch(query);
          }}
          className="flex flex-col sm:flex-row items-center gap-2"
        >
          <div className="relative flex-1 w-full">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="e.g. Find all critical alerts or suspicious process executions in the last 24 hours..."
              className="w-full bg-[#080d17] border border-[#1f2d47] text-slate-100 placeholder-slate-500 text-xs rounded-lg pl-9 pr-4 py-2.5 font-mono focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/30"
            />
          </div>

          <Button
            type="submit"
            variant="primary"
            size="md"
            isLoading={loading}
            leftIcon={<Sparkles className="w-4 h-4" />}
            className="w-full sm:w-auto"
          >
            Execute AI Search
          </Button>
        </form>

        {/* Suggested Queries */}
        <div className="flex flex-wrap items-center gap-1.5 pt-1">
          <span className="text-[10px] font-mono text-slate-400 uppercase mr-1">EXAMPLES:</span>
          {sampleQueries.map((sq) => (
            <button
              key={sq}
              type="button"
              onClick={() => {
                setQuery(sq);
                handleSearch(sq);
              }}
              className="px-2.5 py-1 bg-[#080d17] hover:bg-[#121b2f] border border-[#182235] hover:border-slate-600 rounded text-[11px] font-mono text-slate-300 transition-colors"
            >
              {sq}
            </button>
          ))}
        </div>
      </div>

      {/* Offline / Error Banners */}
      {searchResult?.indexer_connected === false && (
        <div className="flex flex-wrap items-center justify-between gap-3 bg-amber-950/60 border border-amber-700/80 text-amber-200 rounded-lg px-4 py-2.5 font-mono text-xs">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <div>
              <span className="font-bold">CyberShark Indexer Offline: </span>
              <span>
                {searchResult.indexer_error || 'Live telemetry indexer is unreachable; no synthetic records shown.'}
              </span>
            </div>
          </div>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => handleSearch(query)}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Retry
          </Button>
        </div>
      )}

      {errorMessage && (
        <div className="flex flex-wrap items-center justify-between gap-3 bg-red-950/60 border border-red-800 text-red-200 rounded-lg px-4 py-2.5 font-mono text-xs">
          <span>{errorMessage}</span>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => handleSearch(query)}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Retry
          </Button>
        </div>
      )}

      {/* Results Container */}
      {loading ? (
        <LoadingSpinner size="lg" text="Translating natural language to grounded CSQL and querying telemetry..." />
      ) : searchResult ? (
        <div className="space-y-4 font-mono text-xs">
          {/* AI Interpretation, Generated CSQL & Grounding Banner */}
          <div className="bg-[#0e1526] border border-cyan-900/40 rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2.5">
              <div className="flex items-center gap-2 text-cyan-400">
                <Sparkles className="w-4 h-4" />
                <h3 className="text-xs font-semibold uppercase tracking-wider">
                  Grounded CSQL Translation &amp; Query Explanation
                </h3>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {searchResult.csqlValid !== undefined && (
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] border ${
                      searchResult.csqlValid
                        ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300'
                        : 'bg-amber-950/60 border-amber-800 text-amber-300'
                    }`}
                  >
                    {searchResult.csqlValid ? 'CSQL Validated' : 'CSQL Partial'}
                  </span>
                )}
                {searchResult.executionTimeMs != null && (
                  <span className="text-[11px] text-slate-400">
                    {searchResult.executionTimeMs} ms
                  </span>
                )}
              </div>
            </div>

            {generatedCsql && (
              <div className="bg-[#080d17] border border-[#1f2d47] rounded-lg p-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[10px] uppercase text-slate-400 flex items-center gap-1.5">
                    <Code2 className="w-3.5 h-3.5 text-cyan-400" /> Generated CSQL Query
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(generatedCsql);
                        setCopiedCsql(true);
                        setTimeout(() => setCopiedCsql(false), 2000);
                      }}
                      className="inline-flex items-center gap-1 px-2 py-0.5 bg-[#121b2f] border border-[#1e2d47] rounded text-[11px] text-slate-300 hover:text-white"
                    >
                      {copiedCsql ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedCsql ? 'Copied' : 'Copy'}</span>
                    </button>
                    <Link
                      to={`/search?q=${encodeURIComponent(generatedCsql)}`}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-[11px] font-bold"
                    >
                      <span>Open in CSQL Workbench</span>
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  </div>
                </div>
                <pre className="text-cyan-300 text-xs overflow-x-auto whitespace-pre-wrap break-all">
                  {generatedCsql}
                </pre>
              </div>
            )}

            {explanationText && (
              <p className="text-xs text-slate-200 font-sans leading-relaxed">{explanationText}</p>
            )}

            {/* Extracted Entities */}
            {extractedEntities.length > 0 && (
              <div className="flex flex-wrap gap-2 pt-1">
                {extractedEntities.map((ent, idx) => (
                  <span
                    key={idx}
                    className="px-2 py-0.5 bg-[#080d17] border border-[#1f2d47] text-cyan-300 rounded text-[10px]"
                  >
                    {ent.type}: <strong>{ent.value}</strong>
                  </span>
                ))}
              </div>
            )}

            {/* Grounding Evidence */}
            <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[#182235] text-[11px]">
              <span className="text-slate-400">Grounded in Evidence:</span>
              {evidenceIds.length === 0 ? (
                <span className="text-slate-500">No persisted evidence IDs matched current query window.</span>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {evidenceIds.map((ev) => (
                    <AICitationBadge key={ev} evidenceId={ev} />
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Aggregated CSQL Summary (if NL query produced stats) */}
          {aggregatedResults.length > 0 && (
            <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-hidden p-4 space-y-2">
              <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                Aggregated CSQL Summary ({aggregatedResults.length} rows)
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[10px] uppercase">
                    <tr>
                      {Object.keys(aggregatedResults[0]).map((col) => (
                        <th key={col} className="py-2 px-3">{col}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#182235]">
                    {aggregatedResults.map((row, idx) => (
                      <tr key={idx} className="hover:bg-[#121b2f]">
                        {Object.values(row).map((val, cIdx) => (
                          <td key={cIdx} className="py-2 px-3 text-slate-200">{String(val ?? '—')}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Results List */}
          <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-hidden p-4 space-y-2.5">
            <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">
              Correlated Security Objects &amp; Events ({correlatedResults.length})
            </h3>

            {correlatedResults.length === 0 ? (
              <div className="py-8 text-center text-slate-500">
                0 live telemetry records matched this natural-language query.
              </div>
            ) : (
              correlatedResults.map((res: any, idx: number) => {
                const itemId = String(res.id || res._id || idx);
                const title = res.title || res.rule || res.eventType || res.message || itemId;
                const subtitle =
                  res.subtitle ||
                  `${res.host || res.agent_name || 'host'} • ${res.src_ip || res.sourceIp || 'no src_ip'} • ${res.timestamp || ''}`;
                const targetUrl =
                  res.linkUrl || `/logs?q=${encodeURIComponent(generatedCsql || res.id || query)}`;
                const itemType = res.type || 'EVENT';

                return (
                  <Link
                    key={itemId}
                    to={targetUrl}
                    className="p-3 bg-[#080d17] hover:bg-[#121b2f] border border-[#182235] hover:border-[#2b3d60] rounded-lg transition-all flex items-center justify-between gap-3 group block"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <div className="p-2 bg-[#121b2f] border border-[#1e2d47] rounded text-slate-400 group-hover:text-cyan-400 shrink-0">
                        {itemType === 'ASSET' && <Server className="w-4 h-4" />}
                        {itemType === 'INCIDENT' && <Flame className="w-4 h-4 text-red-400" />}
                        {itemType === 'EVIDENCE' && <FileText className="w-4 h-4 text-cyan-400" />}
                        {itemType === 'THREAT' && <Globe2 className="w-4 h-4 text-orange-400" />}
                        {itemType !== 'ASSET' &&
                          itemType !== 'INCIDENT' &&
                          itemType !== 'EVIDENCE' &&
                          itemType !== 'THREAT' && <Search className="w-4 h-4" />}
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-bold text-slate-100 group-hover:text-cyan-300 transition-colors truncate">
                            {title}
                          </span>
                          <span className="text-[9px] px-1.5 py-0.2 bg-[#16223b] text-slate-300 rounded font-semibold shrink-0">
                            {itemType}
                          </span>
                        </div>
                        <span className="text-[11px] text-slate-400 font-sans block mt-0.5 truncate">
                          {subtitle}
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      {res.severity && <SeverityBadge severity={res.severity} size="xs" />}
                      <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-cyan-400 transition-transform group-hover:translate-x-1" />
                    </div>
                  </Link>
                );
              })
            )}
          </div>
        </div>
      ) : (
        <EmptyState
          title="Ready for Natural Language Query"
          description="Type a question or select one of the suggested security queries above to translate it into grounded CSQL."
        />
      )}
    </div>
  );
};
