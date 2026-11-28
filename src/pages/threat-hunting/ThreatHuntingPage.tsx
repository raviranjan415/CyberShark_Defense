import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiClient } from '../../services/api/client';
import {
  Compass,
  Play,
  Save,
  Bookmark,
  Share2,
  Terminal,
  ShieldCheck,
  Search,
  ExternalLink,
  Flame,
  ArrowRight,
} from 'lucide-react';

export const ThreatHuntingPage: React.FC = () => {
  const navigate = useNavigate();

  const huntingHypotheses = [
    {
      id: 'HUNT-01',
      title: 'Obfuscated PowerShell Execution with Encoded Commands',
      technique: 'T1059.001 - PowerShell',
      description: 'Adversaries commonly encode PowerShell commands to conceal arguments and evade command-line string inspection.',
      csql: 'search process="powershell.exe" | fields timestamp, host, user, command_line | sort -timestamp',
    },
    {
      id: 'HUNT-02',
      title: 'Repeated Failed Logins Followed by Success (Brute Force)',
      technique: 'T1110.001 - Password Guessing',
      description: 'Attackers guess credentials repeatedly until obtaining a successful authentication session.',
      csql: 'search event_type="auth_failure" | stats count by user, src_ip | where count > 3 | sort -count',
    },
    {
      id: 'HUNT-03',
      title: 'High Volume Outbound Data Transfer (Exfiltration Anomaly)',
      technique: 'T1041 - Exfiltration Over C2 Channel',
      description: 'Massive outbound bytes sent to non-CDN external IPs outside normal operational hours.',
      csql: 'search category="network" direction="outbound" | stats sum(bytes) as total_bytes by dest_ip | sort -total_bytes | head 10',
    },
    {
      id: 'HUNT-04',
      title: 'Unauthorized Sudo and Root Privilege Transitions on Linux',
      technique: 'T1548.003 - Sudo and Sudo Caching',
      description: 'Monitors /var/log/auth.log for unexpected execution of interactive shells under root permissions.',
      csql: 'search log_source="auth.log" message contains "COMMAND=/bin/bash" or message contains "COMMAND=/bin/sh"',
    },
  ];

  const [selectedHunt, setSelectedHunt] = useState(huntingHypotheses[0]);
  const [huntQuery, setHuntQuery] = useState(huntingHypotheses[0].csql);
  const [results, setResults] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);

  const handleRunHunt = async () => {
    setLoading(true);
    try {
      const res = await apiClient.post('/search/query', {
        mode: 'CSQL',
        query: huntQuery,
        timeRange: 'Last 24 Hours',
      });
      setResults(res.data.results || []);
    } catch (e) {
      alert('Hunting query execution failed');
    } finally {
      setLoading(false);
    }
  };

  const handleEscalateToInvestigation = async () => {
    try {
      const res = await apiClient.post('/investigations', {
        title: `Threat Hunt: ${selectedHunt.title}`,
        priority: 'HIGH',
      });
      alert(`Hunt findings escalated to Investigation ${res.data.id}`);
      navigate(`/investigations`);
    } catch (e) {
      alert('Failed to escalate hunt findings');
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
              HYPOTHESIS-DRIVEN HUNTING
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Conduct proactive hypothesis-driven threat hunts across historical indexed telemetry, and escalate suspicious anomalies directly to active investigation workspaces.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleEscalateToInvestigation}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-red-950 hover:bg-red-900 border border-red-800 text-red-300 rounded font-bold transition-colors"
          >
            <Share2 className="w-3.5 h-3.5" />
            <span>Escalate to Investigation</span>
          </button>
        </div>
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Hunting Hypotheses Catalog */}
        <div className="lg:col-span-4 bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2">
            <span className="font-bold text-slate-300">HUNTING PLAYBOOK HYPOTHESES</span>
            <span className="text-[10px] text-slate-500">MITRE ATT&CK Aligned</span>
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
                  selectedHunt.id === h.id
                    ? 'bg-[#121b2f] border-cyan-600/80 shadow-sm'
                    : 'bg-[#070b14] border-[#16223b] hover:bg-[#0e1626]'
                }`}
              >
                <div className="flex items-center justify-between text-[10px] mb-1">
                  <span className="font-bold text-cyan-300">{h.id}</span>
                  <span className="text-slate-400">{h.technique}</span>
                </div>
                <div className="font-bold text-slate-200 text-xs mb-1">{h.title}</div>
                <p className="text-[10px] text-slate-400 line-clamp-2">{h.description}</p>
              </div>
            ))}
          </div>
        </div>

        {/* Right: Hunting Notebook & Execution Table */}
        <div className="lg:col-span-8 space-y-3">
          {/* Query Editor Card */}
          <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-2.5">
            <div className="flex items-center justify-between border-b border-[#182235] pb-2">
              <span className="font-bold text-cyan-300 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5" />
                HUNTING CSQL NOTEBOOK: {selectedHunt.id}
              </span>
              <span className="text-[10px] text-slate-400">Time Range: Last 24 Hours</span>
            </div>

            <textarea
              rows={3}
              value={huntQuery}
              onChange={(e) => setHuntQuery(e.target.value)}
              className="w-full bg-[#060a12] border border-[#1e2d47] focus:border-cyan-500 rounded p-3 text-cyan-200 text-xs font-mono focus:outline-none resize-none leading-relaxed"
            />

            <div className="flex items-center justify-between pt-1">
              <span className="text-[10px] text-slate-500">
                Press Run Hunt to evaluate hypothesis across all monitored endpoints
              </span>
              <button
                onClick={handleRunHunt}
                disabled={loading}
                className="flex items-center gap-1.5 px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold shadow-md transition-colors"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>{loading ? 'Scanning Fleets...' : 'Execute Threat Hunt'}</span>
              </button>
            </div>
          </div>

          {/* Hunt Results Table */}
          <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
            <div className="p-3 border-b border-[#182235] flex items-center justify-between">
              <span className="font-bold text-slate-100">HUNT EVIDENCE MATCHES</span>
              <span className="px-2 py-0.5 rounded text-[10px] bg-[#182235] text-cyan-300 font-bold">
                {results.length} records returned
              </span>
            </div>

            <div className="overflow-x-auto">
              {results.length === 0 ? (
                <div className="py-12 text-center text-slate-500">
                  {loading ? 'Evaluating threat hypothesis across indexed records...' : 'Execute a threat hunt to inspect matching telemetry.'}
                </div>
              ) : (
                <table className="w-full text-left">
                  <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                    <tr>
                      <th className="py-2.5 px-3">Timestamp</th>
                      <th className="py-2.5 px-3">Host</th>
                      <th className="py-2.5 px-3">User</th>
                      <th className="py-2.5 px-3">Severity</th>
                      <th className="py-2.5 px-3">Telemetry Evidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#182235]">
                    {results.map((r, i) => (
                      <tr key={i} className="hover:bg-[#121b2f] transition-colors">
                        <td className="py-2 px-3 text-slate-400 whitespace-nowrap">{r.timestamp || r._time || '—'}</td>
                        <td className="py-2 px-3 text-slate-200">{r.host || '—'}</td>
                        <td className="py-2 px-3 text-amber-300">{r.user || '—'}</td>
                        <td className="py-2 px-3">
                          <span className="text-red-400 font-bold uppercase">{r.severity || 'high'}</span>
                        </td>
                        <td className="py-2 px-3 text-slate-300 truncate max-w-md">
                          {r.command_line || r.eventType || r.message || JSON.stringify(r)}
                        </td>
                      </tr>
                    ))}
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
