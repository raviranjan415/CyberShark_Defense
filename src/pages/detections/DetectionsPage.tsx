import React, { useState, useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { detectionEngineApi } from '../../services/api/engine';
import { USE_MOCK_API } from '../../services/api/client';
import { SAMPLE_MITRE_TECHNIQUES } from '../../utils/mitre';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { Crosshair, Search, Plus, RefreshCw, Terminal, WifiOff } from 'lucide-react';
import { cn } from '../../utils/cn';

export const DetectionsPage: React.FC = () => {
  const [activeTactic, setActiveTactic] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const { data: mitreData, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['detections-mitre-live-matrix'],
    queryFn: () => detectionEngineApi.getMitreLiveMatrix(),
    retry: false,
  });

  const normalizedTechniques = useMemo(() => {
    if (USE_MOCK_API) {
      return SAMPLE_MITRE_TECHNIQUES.map((t) => ({
        id: t.id,
        name: t.name,
        tactics: [t.tactic],
        hitCount: t.relatedEventCount,
        description: t.description,
      }));
    }
    return (mitreData?.techniques || []).map((t) => ({
      id: t.id,
      name: t.name,
      tactics: t.tactics || [],
      hitCount: t.hitCount || 0,
      description: '',
    }));
  }, [mitreData]);

  const tactics = useMemo(() => {
    const discovered = new Set<string>();
    normalizedTechniques.forEach((t) => t.tactics.forEach((tac) => discovered.add(tac)));
    return ['all', ...Array.from(discovered).sort()];
  }, [normalizedTechniques]);

  const filteredTechniques = useMemo(() => {
    return normalizedTechniques.filter((tech) => {
      if (activeTactic !== 'all' && !tech.tactics.includes(activeTactic)) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          tech.name.toLowerCase().includes(q) ||
          tech.id.toLowerCase().includes(q) ||
          tech.tactics.some((t) => t.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [normalizedTechniques, activeTactic, searchQuery]);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded text-indigo-400">
            <Crosshair className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              DETECTION RULES & MITRE ATT&amp;CK MATRIX
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Live MITRE ATT&amp;CK coverage merged across CyberShark Engine rules and indexed alerts.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="xs"
            onClick={() => refetch()}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Refresh Matrix
          </Button>
          <Link
            to="/detection-engineering"
            className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-mono font-semibold inline-flex items-center gap-1.5 transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Detection Engineering</span>
          </Link>
        </div>
      </div>

      {isError && (
        <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg font-mono text-xs text-red-200 flex items-center justify-between gap-3">
          <span>
            <strong>Failed to load MITRE Matrix:</strong>{' '}
            {String((error as any)?.response?.data?.detail || (error as any)?.message || 'API error')}
          </span>
          <Button variant="secondary" size="xs" onClick={() => refetch()}>
            Retry
          </Button>
        </div>
      )}

      {!USE_MOCK_API && mitreData && (!mitreData.engine_connected || !mitreData.indexer_connected) && (
        <div className="p-3 bg-amber-950/50 border border-amber-800/80 rounded-lg font-mono text-xs text-amber-200 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <WifiOff className="w-4 h-4 text-amber-400 flex-shrink-0" />
            <span>
              {!mitreData.engine_connected
                ? `CyberShark Engine offline: ${mitreData.engine_error || 'Engine catalog unavailable.'}`
                : `CyberShark Indexer offline: ${mitreData.indexer_error || 'Live hit counts unavailable.'}`}
            </span>
          </div>
          <Button variant="secondary" size="xs" onClick={() => refetch()}>
            Retry
          </Button>
        </div>
      )}

      {/* Search & Tactics Bar */}
      <div className="bg-[#080d17] border border-[#182235] p-2.5 rounded-lg flex flex-wrap items-center gap-2 font-mono text-xs">
        <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1 rounded min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter technique ID or name..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>
        <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar flex-1">
          {tactics.map((tac) => (
            <button
              key={tac}
              onClick={() => setActiveTactic(tac)}
              className={cn(
                'px-2.5 py-1 rounded text-xs whitespace-nowrap transition-colors',
                activeTactic === tac
                  ? 'bg-cyan-600 text-white font-semibold'
                  : 'bg-[#121b2f] text-slate-400 hover:text-slate-200'
              )}
            >
              {tac === 'all' ? `All Tactics (${normalizedTechniques.length})` : tac}
            </button>
          ))}
        </div>
      </div>

      {/* Techniques Grid */}
      {isLoading ? (
        <LoadingSpinner size="lg" text="Loading live MITRE ATT&CK matrix..." />
      ) : filteredTechniques.length === 0 ? (
        <EmptyState
          title="No MITRE Techniques Matched"
          description="Verify CyberShark Engine connectivity or reset active tactic filters."
          action={
            <Button
              variant="secondary"
              size="xs"
              onClick={() => {
                setActiveTactic('all');
                setSearchQuery('');
              }}
            >
              Reset Filters
            </Button>
          }
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
          {filteredTechniques.map((tech) => (
            <div
              key={tech.id}
              className="bg-[#0e1526] border border-[#1f2d47] hover:border-[#2b3d60] rounded-lg p-4 transition-all flex flex-col justify-between gap-3 shadow-sm"
            >
              <div>
                <div className="flex items-center justify-between gap-2 mb-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-mono font-bold text-cyan-400 bg-cyan-950/60 border border-cyan-800/80 px-2 py-0.5 rounded">
                      {tech.id}
                    </span>
                    {tech.tactics.map((tactic) => (
                      <span
                        key={tactic}
                        className="text-xs font-mono text-slate-400 bg-[#16223b] px-2 py-0.5 rounded"
                      >
                        {tactic}
                      </span>
                    ))}
                  </div>
                  <span className="text-xs font-mono text-slate-400">
                    <strong className="text-cyan-300">{tech.hitCount}</strong> live hits
                  </span>
                </div>

                <h3 className="text-xs font-semibold text-slate-100 mb-1">{tech.name}</h3>
                {tech.description && (
                  <p className="text-xs text-slate-400 leading-relaxed">{tech.description}</p>
                )}
              </div>

              <div className="flex items-center justify-between border-t border-[#182235] pt-2.5 text-xs font-mono text-slate-400">
                <Link
                  to={`/search?q=${encodeURIComponent(`rule.mitre.id = "${tech.id}"`)}`}
                  className="text-cyan-400 hover:underline inline-flex items-center gap-1"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  <span>Hunt in CSQL →</span>
                </Link>
                <Link to="/detection-engineering" className="text-slate-300 hover:text-cyan-300">
                  Engine Rules →
                </Link>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
