import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiClient } from '../../services/api/client';
import { engineApi, postureApi, EngineAgent, ScaPolicy, ScaCheck } from '../../services/api/engine';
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
  ShieldCheck,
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

  // Configuration Assessment (SCA / CIS Benchmark) state
  const [agents, setAgents] = useState<EngineAgent[]>([]);
  const [selectedAgentId, setSelectedAgentId] = useState<string>('001');
  const [scaPolicies, setScaPolicies] = useState<ScaPolicy[]>([]);
  const [scaEngineConnected, setScaEngineConnected] = useState<boolean>(true);
  const [scaEngineError, setScaEngineError] = useState<string | null>(null);
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>('');
  const [scaChecks, setScaChecks] = useState<ScaCheck[]>([]);
  const [scaResultFilter, setScaResultFilter] = useState<string>('all');
  const [scaLoading, setScaLoading] = useState<boolean>(false);
  const [expandedCheckId, setExpandedCheckId] = useState<string | number | null>(null);

  const fetchScaPolicies = async (agentId: string) => {
    if (!agentId.trim()) return;
    setScaLoading(true);
    try {
      const res = await postureApi.getScaPolicies(agentId.trim());
      setScaEngineConnected(res.engine_connected);
      setScaEngineError(res.engine_error || null);
      setScaPolicies(res.policies || []);
      if (res.policies && res.policies.length > 0) {
        const firstPid = res.policies[0].policyId;
        setSelectedPolicyId(firstPid);
        const chk = await postureApi.getScaChecks(agentId.trim(), firstPid, {
          result: scaResultFilter !== 'all' ? scaResultFilter : undefined,
        });
        setScaChecks(chk.checks || []);
      } else {
        setSelectedPolicyId('');
        setScaChecks([]);
      }
    } catch (e: any) {
      setScaEngineConnected(false);
      setScaEngineError(String(e?.response?.data?.detail || e?.message || 'SCA check unavailable'));
      setScaPolicies([]);
      setScaChecks([]);
    } finally {
      setScaLoading(false);
    }
  };

  const fetchScaChecksOnly = async (agentId: string, policyId: string, resultFilter: string) => {
    if (!agentId.trim() || !policyId) return;
    setScaLoading(true);
    try {
      const chk = await postureApi.getScaChecks(agentId.trim(), policyId, {
        result: resultFilter !== 'all' ? resultFilter : undefined,
      });
      setScaChecks(chk.checks || []);
    } catch {
      setScaChecks([]);
    } finally {
      setScaLoading(false);
    }
  };

  const fetchPosture = async () => {
    setLoading(true);
    try {
      const [res, ovRes] = await Promise.all([
        apiClient.get('/posture'),
        engineApi.getOverview().catch(() => null),
      ]);
      setData(res.data);
      if (ovRes?.agents && ovRes.agents.length > 0) {
        setAgents(ovRes.agents);
        const firstId = ovRes.agents[0].id;
        setSelectedAgentId(firstId);
        fetchScaPolicies(firstId);
      } else {
        fetchScaPolicies(selectedAgentId);
      }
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

      {/* Row 5: Configuration Assessment & CIS Benchmark Compliance (SCA) */}
      <div className="bg-[#0c1220] border border-[#182235] p-3.5 rounded-lg space-y-3 font-mono text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
          <div>
            <span className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              CONFIGURATION ASSESSMENT &amp; CIS BENCHMARK COMPLIANCE (SCA)
            </span>
            <span className="text-[10px] text-slate-400 block mt-0.5">
              Live endpoint hardening checks, policy pass/fail posture, rationale, and remediation scripts.
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {agents.length > 0 ? (
              <select
                value={selectedAgentId}
                onChange={(e) => {
                  const idVal = e.target.value;
                  setSelectedAgentId(idVal);
                  fetchScaPolicies(idVal);
                }}
                className="bg-[#070b14] border border-[#1e2d47] rounded px-2 py-1 text-cyan-300"
              >
                {agents.map((ag) => (
                  <option key={ag.id} value={ag.id}>
                    {ag.hostname} (Agent {ag.id})
                  </option>
                ))}
              </select>
            ) : (
              <input
                value={selectedAgentId}
                onChange={(e) => setSelectedAgentId(e.target.value)}
                placeholder="Agent ID (e.g. 001)"
                className="bg-[#070b14] border border-[#1e2d47] rounded px-2 py-1 text-cyan-300 w-32"
              />
            )}
            <button
              onClick={() => fetchScaPolicies(selectedAgentId)}
              className="inline-flex items-center gap-1 px-2.5 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-200"
            >
              <RefreshCw className={`w-3 h-3 ${scaLoading ? 'animate-spin text-cyan-400' : ''}`} />
              <span>Load SCA</span>
            </button>
          </div>
        </div>

        {!scaEngineConnected && (
          <div className="p-2.5 bg-amber-950/40 border border-amber-800/70 rounded text-amber-200 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>
                <strong>CyberShark Engine SCA Offline:</strong> {scaEngineError || 'Connect CyberShark Engine and select an agent to inspect live CIS benchmarks.'}
              </span>
            </div>
            <button onClick={() => fetchScaPolicies(selectedAgentId)} className="underline text-amber-300 shrink-0">
              Retry
            </button>
          </div>
        )}

        {scaPolicies.length === 0 ? (
          <div className="py-6 text-center text-slate-500">
            {scaEngineConnected
              ? `0 SCA benchmark policies returned for agent ${selectedAgentId}.`
              : 'No SCA policies loaded while CyberShark Engine is offline.'}
          </div>
        ) : (
          <div className="space-y-3">
            {/* Policy Summary Cards */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
              {scaPolicies.map((pol) => (
                <button
                  key={pol.policyId}
                  type="button"
                  onClick={() => {
                    setSelectedPolicyId(pol.policyId);
                    fetchScaChecksOnly(selectedAgentId, pol.policyId, scaResultFilter);
                  }}
                  className={`text-left p-3 rounded border transition-colors ${
                    selectedPolicyId === pol.policyId
                      ? 'bg-cyan-950/30 border-cyan-600'
                      : 'bg-[#070b14] border-[#16223b] hover:border-slate-600'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-slate-100 truncate">{pol.name}</span>
                    <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">
                      {pol.score}%
                    </span>
                  </div>
                  <div className="flex items-center gap-3 text-[10px] mt-1.5">
                    <span className="text-emerald-400">Pass: {pol.pass}</span>
                    <span className="text-red-400">Fail: {pol.fail}</span>
                    <span className="text-slate-400">N/A: {pol.invalid}</span>
                    <span className="text-slate-500 ml-auto">Total: {pol.totalChecks}</span>
                  </div>
                </button>
              ))}
            </div>

            {/* Policy Checks Filter + Table */}
            {selectedPolicyId && (
              <div className="bg-[#070b14] border border-[#16223b] rounded overflow-hidden">
                <div className="p-2.5 border-b border-[#16223b] flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold text-cyan-300">
                    BENCHMARK CHECKS — {selectedPolicyId} ({scaChecks.length})
                  </span>
                  <div className="flex items-center gap-1">
                    {(['all', 'passed', 'failed', 'not applicable'] as const).map((rf) => (
                      <button
                        key={rf}
                        onClick={() => {
                          setScaResultFilter(rf);
                          fetchScaChecksOnly(selectedAgentId, selectedPolicyId, rf);
                        }}
                        className={`px-2 py-0.5 rounded text-[10px] capitalize ${
                          scaResultFilter === rf
                            ? 'bg-cyan-600 text-white font-bold'
                            : 'bg-[#0c1220] text-slate-400 hover:text-white'
                        }`}
                      >
                        {rf}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="max-h-80 overflow-y-auto divide-y divide-[#16223b]">
                  {scaChecks.length === 0 ? (
                    <div className="p-4 text-center text-slate-500">0 checks match the selected filter.</div>
                  ) : (
                    scaChecks.map((chk) => {
                      const isExpanded = expandedCheckId === chk.id;
                      const resLower = String(chk.result || '').toLowerCase();
                      const resBadge =
                        resLower === 'passed'
                          ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                          : resLower === 'failed'
                          ? 'bg-red-950 text-red-300 border-red-800'
                          : 'bg-slate-900 text-slate-300 border-slate-700';
                      return (
                        <div key={chk.id} className="p-2.5 hover:bg-[#0c1220] transition-colors">
                          <div
                            onClick={() => setExpandedCheckId(isExpanded ? null : chk.id)}
                            className="flex items-center justify-between gap-3 cursor-pointer"
                          >
                            <div className="min-w-0">
                              <span className="text-cyan-400 mr-2">#{chk.id}</span>
                              <span className="text-slate-200 font-semibold">{chk.title}</span>
                            </div>
                            <span className={`px-2 py-0.5 rounded text-[10px] font-bold border uppercase shrink-0 ${resBadge}`}>
                              {chk.result || 'unknown'}
                            </span>
                          </div>
                          {isExpanded && (
                            <div className="mt-2 pt-2 border-t border-[#16223b] space-y-1.5 text-[11px] text-slate-300">
                              {chk.rationale && (
                                <div>
                                  <strong className="text-slate-400">Rationale:</strong> {chk.rationale}
                                </div>
                              )}
                              {chk.remediation && (
                                <div>
                                  <strong className="text-emerald-400">Remediation:</strong> {chk.remediation}
                                </div>
                              )}
                              {chk.command && (
                                <pre className="p-1.5 bg-[#060a12] border border-[#182235] rounded text-[10px] text-cyan-200 overflow-x-auto">
                                  {chk.command}
                                </pre>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
