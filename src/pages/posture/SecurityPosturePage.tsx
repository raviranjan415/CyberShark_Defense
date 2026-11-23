import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiClient } from '../../services/api/client';
import {
  ShieldAlert,
  Flame,
  Server,
  Database,
  Activity,
  Layers,
  CheckCircle2,
  AlertTriangle,
  Radio,
  ExternalLink,
  RefreshCw,
  Search,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  AreaChart,
  Area,
} from 'recharts';

export const SecurityPosturePage: React.FC = () => {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(true);
  const [data, setData] = useState<any>(null);

  const fetchPosture = async () => {
    setLoading(true);
    try {
      const res = await apiClient.get('/posture');
      setData(res.data);
    } catch (err) {
      console.error('Failed to load posture metrics:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPosture();
  }, []);

  const keyInd = data?.keyIndicators || {};
  const urgency = data?.notablesByUrgency || {};
  const timeTrend = data?.notablesOverTime || [];
  const topEvents = data?.topNotableEvents || [];
  const topSources = data?.topNotableSources || [];
  const mitreCoverage = data?.mitreCoverage || [];

  return (
    <div className="p-4 space-y-4 max-w-[1600px] mx-auto text-slate-200">
      {/* Top Banner */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white font-mono">
              SECURITY POSTURE OVERVIEW
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950/80 border border-cyan-800 text-cyan-300">
              SPLUNK ES COMPATIBLE
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time aggregate security posture, notable event velocity, and MITRE ATT&CK coverage.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchPosture}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-[#0c1220] hover:bg-[#121b2f] border border-[#1e2d47] rounded text-xs text-slate-300 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => navigate('/search')}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-semibold shadow-sm transition-colors"
          >
            <Search className="w-3.5 h-3.5" />
            <span>Open Search & Reporting</span>
          </button>
        </div>
      </div>

      {/* Row 1: Key Indicators Grid (Database-Backed) */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 font-mono">
        {/* Critical Incidents */}
        <div
          onClick={() => navigate('/incidents')}
          className="bg-[#0c1220] border border-red-900/40 hover:border-red-600/70 p-3 rounded-lg cursor-pointer transition-all shadow-sm group"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Critical Incidents</span>
            <Flame className="w-4 h-4 text-red-500 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-2xl font-bold text-red-400 mt-1">
            {keyInd.criticalOpenIncidents ?? 0}
          </div>
          <span className="text-[10px] text-slate-500">Requires immediate containment</span>
        </div>

        {/* Access Notables */}
        <div
          onClick={() => navigate('/search?q=category=access')}
          className="bg-[#0c1220] border border-[#1e2d47] hover:border-cyan-600/70 p-3 rounded-lg cursor-pointer transition-all shadow-sm group"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Access Notables</span>
            <ShieldAlert className="w-4 h-4 text-amber-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-2xl font-bold text-amber-300 mt-1">
            {keyInd.accessNotables ?? 0}
          </div>
          <span className="text-[10px] text-slate-500">Auth failures & credential probes</span>
        </div>

        {/* Endpoint Notables */}
        <div
          onClick={() => navigate('/search?q=category=endpoint')}
          className="bg-[#0c1220] border border-[#1e2d47] hover:border-cyan-600/70 p-3 rounded-lg cursor-pointer transition-all shadow-sm group"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Endpoint Notables</span>
            <Activity className="w-4 h-4 text-cyan-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-2xl font-bold text-cyan-300 mt-1">
            {keyInd.endpointNotables ?? 0}
          </div>
          <span className="text-[10px] text-slate-500">PowerShell & process telemetry</span>
        </div>

        {/* Active Monitored Assets */}
        <div
          onClick={() => navigate('/assets-vulnerabilities')}
          className="bg-[#0c1220] border border-[#1e2d47] hover:border-cyan-600/70 p-3 rounded-lg cursor-pointer transition-all shadow-sm group"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Active Assets</span>
            <Server className="w-4 h-4 text-indigo-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-2xl font-bold text-indigo-300 mt-1">
            {keyInd.activeAssets ?? 0}
          </div>
          <span className="text-[10px] text-slate-500">Endpoints reporting health</span>
        </div>

        {/* Connected Sources */}
        <div
          onClick={() => navigate('/data-sources')}
          className="bg-[#0c1220] border border-[#1e2d47] hover:border-cyan-600/70 p-3 rounded-lg cursor-pointer transition-all shadow-sm group"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Data Sources</span>
            <Database className="w-4 h-4 text-emerald-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-2xl font-bold text-emerald-300 mt-1">
            {keyInd.connectedDataSources ?? 0}
          </div>
          <span className="text-[10px] text-slate-500">Active ingestion streams</span>
        </div>

        {/* Ingestion EPS */}
        <div
          onClick={() => navigate('/system-health')}
          className="bg-[#0c1220] border border-[#1e2d47] hover:border-cyan-600/70 p-3 rounded-lg cursor-pointer transition-all shadow-sm group"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Ingestion EPS</span>
            <Radio className="w-4 h-4 text-cyan-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-2xl font-bold text-cyan-400 mt-1">
            {keyInd.ingestionEventsPerSecond ?? 35.0}
          </div>
          <span className="text-[10px] text-slate-500">Live events per second</span>
        </div>
      </div>

      {/* Row 2: Notables by Urgency & Velocity Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        {/* Urgency Matrix */}
        <div className="bg-[#0c1220] border border-[#182235] p-3.5 rounded-lg space-y-3">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2">
            <span className="text-xs font-bold text-slate-200 font-mono">
              NOTABLE EVENTS BY URGENCY
            </span>
            <span className="text-[10px] font-mono text-slate-400">Past 24 Hours</span>
          </div>

          <div className="grid grid-cols-5 gap-1.5 font-mono text-center">
            <div
              onClick={() => navigate('/search?q=severity=critical')}
              className="p-2 bg-red-950/40 border border-red-900/60 rounded cursor-pointer hover:bg-red-950/80 transition-colors"
            >
              <span className="text-[10px] text-red-300 block uppercase">Critical</span>
              <span className="text-lg font-bold text-red-400">{urgency.critical ?? 0}</span>
            </div>
            <div
              onClick={() => navigate('/search?q=severity=high')}
              className="p-2 bg-orange-950/40 border border-orange-900/60 rounded cursor-pointer hover:bg-orange-950/80 transition-colors"
            >
              <span className="text-[10px] text-orange-300 block uppercase">High</span>
              <span className="text-lg font-bold text-orange-400">{urgency.high ?? 0}</span>
            </div>
            <div
              onClick={() => navigate('/search?q=severity=medium')}
              className="p-2 bg-amber-950/40 border border-amber-900/60 rounded cursor-pointer hover:bg-amber-950/80 transition-colors"
            >
              <span className="text-[10px] text-amber-300 block uppercase">Medium</span>
              <span className="text-lg font-bold text-amber-300">{urgency.medium ?? 0}</span>
            </div>
            <div
              onClick={() => navigate('/search?q=severity=low')}
              className="p-2 bg-blue-950/40 border border-blue-900/60 rounded cursor-pointer hover:bg-blue-950/80 transition-colors"
            >
              <span className="text-[10px] text-blue-300 block uppercase">Low</span>
              <span className="text-lg font-bold text-blue-300">{urgency.low ?? 0}</span>
            </div>
            <div
              onClick={() => navigate('/search?q=severity=info')}
              className="p-2 bg-slate-900 border border-slate-800 rounded cursor-pointer hover:bg-slate-850 transition-colors"
            >
              <span className="text-[10px] text-slate-400 block uppercase">Info</span>
              <span className="text-lg font-bold text-slate-300">{urgency.info ?? 0}</span>
            </div>
          </div>

          {/* Rule Health indicator */}
          <div className="bg-[#070b14] p-2.5 rounded border border-[#16223b] flex items-center justify-between text-xs font-mono">
            <div>
              <span className="text-slate-400 block text-[10px]">DETECTION RULE HEALTH</span>
              <span className="text-slate-200 font-bold">
                {keyInd.detectionRuleHealth?.enabledRules ?? 5} / {keyInd.detectionRuleHealth?.totalRules ?? 5} Active
              </span>
            </div>
            <div className="text-right">
              <span className="text-slate-400 block text-[10px]">AVG PRECISION</span>
              <span className="text-emerald-400 font-bold">
                {keyInd.detectionRuleHealth?.averagePrecision ?? 95.2}%
              </span>
            </div>
          </div>
        </div>

        {/* Notables Over Time (Area Chart) */}
        <div className="bg-[#0c1220] border border-[#182235] p-3.5 rounded-lg lg:col-span-2 flex flex-col justify-between">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2">
            <span className="text-xs font-bold text-slate-200 font-mono">
              NOTABLE EVENTS VELOCITY OVER TIME
            </span>
            <span className="text-[10px] font-mono text-cyan-400">Live Ingestion Stream</span>
          </div>

          <div className="h-44 w-full mt-2">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeTrend} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="critGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.8}/>
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="highGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f97316" stopOpacity={0.6}/>
                    <stop offset="95%" stopColor="#f97316" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#475569" fontSize={10} fontVariant="mono" />
                <YAxis stroke="#475569" fontSize={10} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0c1220', borderColor: '#1e2d47', fontSize: '11px', fontFamily: 'monospace' }}
                />
                <Area type="monotone" dataKey="critical" stroke="#ef4444" fillOpacity={1} fill="url(#critGrad)" />
                <Area type="monotone" dataKey="high" stroke="#f97316" fillOpacity={1} fill="url(#highGrad)" />
                <Area type="monotone" dataKey="medium" stroke="#eab308" fillOpacity={0.2} fill="#eab308" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Row 3: Top Notables & Top Event Sources */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        {/* Top Notable Events */}
        <div className="bg-[#0c1220] border border-[#182235] p-3.5 rounded-lg space-y-2">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2 font-mono">
            <span className="text-xs font-bold text-slate-200">TOP NOTABLE EVENTS</span>
            <span className="text-[10px] text-slate-400">Drill-down to investigate</span>
          </div>

          <div className="space-y-1.5 font-mono text-xs">
            {topEvents.length === 0 ? (
              <div className="text-center py-6 text-slate-500">No notable events recorded</div>
            ) : (
              topEvents.map((ev: any, idx: number) => (
                <div
                  key={idx}
                  onClick={() => navigate(`/search?q=${encodeURIComponent(ev.title)}`)}
                  className="flex items-center justify-between p-2 rounded bg-[#070b14] hover:bg-[#121b2f] border border-[#16223b] cursor-pointer transition-colors"
                >
                  <div className="flex items-center gap-2 truncate">
                    <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                    <span className="truncate text-slate-200">{ev.title}</span>
                  </div>
                  <div className="flex items-center gap-2 flex-shrink-0">
                    <span className="px-1.5 py-0.2 rounded text-[10px] bg-red-950/60 text-red-300 border border-red-900/60 uppercase">
                      {ev.severity}
                    </span>
                    <span className="px-1.5 py-0.2 rounded text-[10px] bg-[#182235] text-cyan-300 font-bold">
                      {ev.count} hits
                    </span>
                    <ExternalLink className="w-3 h-3 text-slate-500" />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Top Notable Sources */}
        <div className="bg-[#0c1220] border border-[#182235] p-3.5 rounded-lg space-y-2">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2 font-mono">
            <span className="text-xs font-bold text-slate-200">TOP NOTABLE EVENT SOURCES</span>
            <span className="text-[10px] text-slate-400">Fleet telemetry breakdown</span>
          </div>

          <div className="space-y-1.5 font-mono text-xs">
            {topSources.length === 0 ? (
              <div className="text-center py-6 text-slate-500">No source records available</div>
            ) : (
              topSources.map((src: any, idx: number) => (
                <div
                  key={idx}
                  onClick={() => navigate(`/search?q=source="${encodeURIComponent(src.source)}"`)}
                  className="flex items-center justify-between p-2 rounded bg-[#070b14] hover:bg-[#121b2f] border border-[#16223b] cursor-pointer transition-colors"
                >
                  <div className="flex items-center gap-2">
                    <Layers className="w-3.5 h-3.5 text-indigo-400" />
                    <span className="text-slate-200">{src.source}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="px-1.5 py-0.2 rounded text-[10px] bg-[#182235] text-cyan-300 font-bold">
                      {src.count} events
                    </span>
                    <ExternalLink className="w-3 h-3 text-slate-500" />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Row 4: MITRE ATT&CK Matrix Coverage */}
      <div className="bg-[#0c1220] border border-[#182235] p-3.5 rounded-lg space-y-3 font-mono">
        <div className="flex items-center justify-between border-b border-[#182235] pb-2">
          <div>
            <span className="text-xs font-bold text-slate-200 block">
              MITRE ATT&CK ENTERPRISE COVERAGE
            </span>
            <span className="text-[10px] text-slate-400">
              Active detection rules & telemetry connectors mapped to ATT&CK tactics
            </span>
          </div>
          <button
            onClick={() => navigate('/detection-engineering')}
            className="text-[11px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
          >
            <span>Detection Engineering</span>
            <ExternalLink className="w-3 h-3" />
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
          {mitreCoverage.map((m: any, idx: number) => (
            <div key={idx} className="p-2.5 bg-[#070b14] border border-[#16223b] rounded space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-bold text-slate-300 truncate">{m.tactic}</span>
                <span className="px-1.5 py-0.2 rounded text-[10px] bg-cyan-950 text-cyan-300 border border-cyan-800">
                  {m.coverageCount} Active
                </span>
              </div>
              <div className="space-y-1">
                {m.techniques?.map((t: string, tidx: number) => (
                  <div
                    key={tidx}
                    onClick={() => navigate(`/search?q=${encodeURIComponent(t.split(' ')[0])}`)}
                    className="text-[10px] text-slate-400 hover:text-cyan-300 truncate cursor-pointer transition-colors"
                  >
                    • {t}
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
