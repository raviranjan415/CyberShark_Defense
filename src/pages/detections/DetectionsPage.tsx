import React, { useState } from 'react';
import { SAMPLE_MITRE_TECHNIQUES } from '../../utils/mitre';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { MITREBadge } from '../../components/security/MITREBadge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Tabs } from '../../components/ui/Tabs';
import { ShieldAlert, Crosshair, Search, Plus, PlayCircle, Layers, CheckCircle2 } from 'lucide-react';
import { cn } from '../../utils/cn';

export const DetectionsPage: React.FC = () => {
  const [activeTactic, setActiveTactic] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const tactics = [
    'all',
    'Initial Access',
    'Execution',
    'Persistence',
    'Privilege Escalation',
    'Defense Evasion',
    'Credential Access',
    'Discovery',
    'Lateral Movement',
    'Command & Control',
  ];

  const filteredTechniques = SAMPLE_MITRE_TECHNIQUES.filter((tech) => {
    if (activeTactic !== 'all' && tech.tactic !== activeTactic) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        tech.name.toLowerCase().includes(q) ||
        tech.id.toLowerCase().includes(q) ||
        tech.description.toLowerCase().includes(q)
      );
    }
    return true;
  });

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
              DETECTION RULES & MITRE ATT&CK MATRIX
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Automated behavioral signatures, correlation logic, and threat framework coverage.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button variant="primary" size="xs" leftIcon={<Plus className="w-3.5 h-3.5" />}>
            Create Detection Rule
          </Button>
        </div>
      </div>

      {/* MITRE Tactics Navigation Pills */}
      <div className="bg-[#080d17] border border-[#182235] p-2.5 rounded-lg flex items-center gap-1.5 overflow-x-auto no-scrollbar font-mono text-xs">
        <span className="text-slate-500 font-sans text-xs mr-1 hidden sm:inline">Tactics:</span>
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
            {tac === 'all' ? 'All Tactics (11)' : tac}
          </button>
        ))}
      </div>

      {/* Techniques List Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
        {filteredTechniques.map((tech) => (
          <div
            key={tech.id}
            className="bg-[#0e1526] border border-[#1f2d47] hover:border-[#2b3d60] rounded-lg p-4 transition-all flex flex-col justify-between gap-3 shadow-sm"
          >
            <div>
              <div className="flex items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-mono font-bold text-cyan-400 bg-cyan-950/60 border border-cyan-800/80 px-2 py-0.5 rounded">
                    {tech.id}
                  </span>
                  <span className="text-xs font-mono text-slate-400 bg-[#16223b] px-2 py-0.5 rounded">
                    {tech.tactic}
                  </span>
                </div>
                <span className="text-xs font-mono text-slate-400">
                  <strong className="text-cyan-300">{tech.relatedEventCount}</strong> triggers
                </span>
              </div>

              <h3 className="text-xs font-semibold text-slate-100 mb-1">{tech.name}</h3>
              <p className="text-xs text-slate-400 leading-relaxed">{tech.description}</p>
            </div>

            {/* AI Explanation preview */}
            <div className="bg-[#080d17] border border-[#182235] rounded p-2.5 text-[11px] font-mono text-slate-300">
              <span className="text-cyan-400 font-bold block mb-0.5">AI Correlation Insight:</span>
              <span>{tech.aiExplanation}</span>
            </div>

            <div className="flex items-center justify-between border-t border-[#182235] pt-2.5 text-xs font-mono text-slate-400">
              <span>
                Evidence: <strong className="text-cyan-300">{tech.evidenceIds.join(', ')}</strong>
              </span>
              <span>
                Incidents: <strong className="text-red-400">{tech.relatedIncidentIds.join(', ')}</strong>
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
