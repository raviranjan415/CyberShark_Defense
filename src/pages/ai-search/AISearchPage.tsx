import React, { useState } from 'react';
import { aiApi } from '../../services/api/ai';
import { AISearchInterpretation } from '../../types';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { Search, Sparkles, ArrowRight, Server, Flame, FileText, Globe2, Crosshair } from 'lucide-react';
import { Link } from 'react-router-dom';
import { cn } from '../../utils/cn';

export const AISearchPage: React.FC = () => {
  const [query, setQuery] = useState('Find all high-risk assets involved in active incidents');
  const [loading, setLoading] = useState(false);
  const [searchResult, setSearchResult] = useState<AISearchInterpretation | null>(null);

  const sampleQueries = [
    'Find all high-risk assets',
    'Show incidents related to 198.51.100.24',
    'Find failed logins followed by successful authentication',
    'Show vulnerabilities affecting internet-facing assets',
    'Investigate Kerberos ticket brute force on WEB-SRV-01',
  ];

  const handleSearch = async (q: string) => {
    if (!q.trim()) return;
    setLoading(true);
    try {
      const res = await aiApi.executeAISearch(q);
      setSearchResult(res);
    } finally {
      setLoading(false);
    }
  };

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
                NATURAL-LANGUAGE AI SECURITY SEARCH & ENTITY RESOLUTION
              </h1>
              <span className="text-[10px] font-mono px-1.5 py-0.2 bg-indigo-950/60 border border-indigo-800/80 text-indigo-300 rounded">
                SEMANTIC TELEMETRY PARSER
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Ask operational security questions in plain English to automatically correlate telemetry, assets, CVEs, and evidence.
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
              placeholder="e.g. Find all critical assets with unpatched CVEs and active C2 beaconing..."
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

      {/* Results Container */}
      {loading ? (
        <LoadingSpinner size="lg" text="Parsing semantic query and extracting entity bounds..." />
      ) : searchResult ? (
        <div className="space-y-4 font-mono text-xs">
          {/* AI Interpretation & Confidence Banner */}
          <div className="bg-[#0e1526] border border-cyan-900/40 rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2.5">
              <div className="flex items-center gap-2 text-cyan-400">
                <Sparkles className="w-4 h-4" />
                <h3 className="text-xs font-semibold uppercase tracking-wider">
                  Query Interpretation & Entity Resolution
                </h3>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[11px] text-slate-400">
                  Confidence: <strong className="text-cyan-300">{searchResult.confidence}%</strong>
                </span>
              </div>
            </div>

            <p className="text-xs text-slate-200 font-sans leading-relaxed">
              {searchResult.interpretedIntent}
            </p>

            {/* Extracted Entities */}
            {searchResult.extractedEntities.length > 0 && (
              <div className="flex flex-wrap gap-2 pt-1">
                {searchResult.extractedEntities.map((ent, idx) => (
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
            <div className="flex items-center gap-2 pt-2 border-t border-[#182235] text-[11px]">
              <span className="text-slate-400">Grounded in Evidence:</span>
              <div className="flex flex-wrap gap-1.5">
                {searchResult.evidenceGroundingIds.map((ev) => (
                  <AICitationBadge key={ev} evidenceId={ev} />
                ))}
              </div>
            </div>
          </div>

          {/* Results List */}
          <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-hidden p-4 space-y-2.5">
            <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">
              Correlated Security Objects ({searchResult.results.length})
            </h3>

            {searchResult.results.map((res) => (
              <Link
                key={res.id}
                to={res.linkUrl}
                className="p-3 bg-[#080d17] hover:bg-[#121b2f] border border-[#182235] hover:border-[#2b3d60] rounded-lg transition-all flex items-center justify-between gap-3 group block"
              >
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-[#121b2f] border border-[#1e2d47] rounded text-slate-400 group-hover:text-cyan-400">
                    {res.type === 'ASSET' && <Server className="w-4 h-4" />}
                    {res.type === 'INCIDENT' && <Flame className="w-4 h-4 text-red-400" />}
                    {res.type === 'EVIDENCE' && <FileText className="w-4 h-4 text-cyan-400" />}
                    {res.type === 'THREAT' && <Globe2 className="w-4 h-4 text-orange-400" />}
                    {res.type !== 'ASSET' && res.type !== 'INCIDENT' && res.type !== 'EVIDENCE' && res.type !== 'THREAT' && (
                      <Search className="w-4 h-4" />
                    )}
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-bold text-slate-100 group-hover:text-cyan-300 transition-colors">
                        {res.title}
                      </span>
                      <span className="text-[9px] px-1.5 py-0.2 bg-[#16223b] text-slate-300 rounded font-semibold">
                        {res.type}
                      </span>
                    </div>
                    <span className="text-[11px] text-slate-400 font-sans block mt-0.5">
                      {res.subtitle}
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  {res.severity && <SeverityBadge severity={res.severity} size="xs" />}
                  <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-cyan-400 transition-transform group-hover:translate-x-1" />
                </div>
              </Link>
            ))}
          </div>
        </div>
      ) : (
        <EmptyState
          title="Ready for Natural Language Query"
          description="Type a question or select one of the suggested security queries above to execute entity-grounded AI search."
        />
      )}
    </div>
  );
};
