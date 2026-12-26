import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiClient } from '../../services/api/client';
import {
  detectionEngineApi,
  EngineRule,
  EngineDecoder,
  EngineCdbList,
  MitreLiveMatrixResponse,
} from '../../services/api/engine';
import {
  ShieldAlert,
  Play,
  Plus,
  RefreshCw,
  Sparkles,
  AlertTriangle,
  Cpu,
  BookOpen,
  Code2,
  List,
  Grid,
  Search,
  ExternalLink,
} from 'lucide-react';

export const DetectionEngineeringPage: React.FC = () => {
  const navigate = useNavigate();
  const [rules, setRules] = useState<any[]>([]);
  const [proposals, setProposals] = useState<any[]>([]);
  const [activeTab, setActiveTab] = useState<
    'RULES' | 'ENGINE_RULES' | 'DECODERS' | 'CDB_LISTS' | 'MITRE' | 'OWASP' | 'PROPOSALS'
  >('RULES');
  const [loading, setLoading] = useState(true);
  const [testingRuleId, setTestingRuleId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<any>(null);
  const [backtestingId, setBacktestingId] = useState<string | null>(null);
  const [backtestResult, setBacktestResult] = useState<any>(null);

  // CyberShark Engine Rules / Decoders / CDB Lists / MITRE state
  const [engineRules, setEngineRules] = useState<EngineRule[]>([]);
  const [engineRulesMeta, setEngineRulesMeta] = useState<{ connected: boolean; error?: string | null; total: number }>({
    connected: true,
    total: 0,
  });
  const [engineRuleSearch, setEngineRuleSearch] = useState('');
  const [engineRuleLevel, setEngineRuleLevel] = useState('');

  const [decoders, setDecoders] = useState<EngineDecoder[]>([]);
  const [decodersMeta, setDecodersMeta] = useState<{ connected: boolean; error?: string | null; total: number }>({
    connected: true,
    total: 0,
  });
  const [decoderSearch, setDecoderSearch] = useState('');

  const [cdbLists, setCdbLists] = useState<EngineCdbList[]>([]);
  const [cdbMeta, setCdbMeta] = useState<{ connected: boolean; error?: string | null }>({ connected: true });
  const [selectedListContent, setSelectedListContent] = useState<{ filename: string; content: any } | null>(null);

  const [mitreData, setMitreData] = useState<MitreLiveMatrixResponse | null>(null);
  const [owaspData, setOwaspData] = useState<any | null>(null);
  const [engineLoading, setEngineLoading] = useState(false);

  // New Rule Modal
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<any>(null);
  const [newRule, setNewRule] = useState({
    name: '',
    description: '',
    severity: 'high',
    ruleType: 'SINGLE_EVENT',
    logic: '',
    techniqueId: 'T1059.001',
    cooldownSeconds: 180,
    allowlistText: '',
  });

  const fetchEngineRules = async (searchVal?: string, levelVal?: string) => {
    setEngineLoading(true);
    try {
      const s = searchVal ?? engineRuleSearch;
      const lvl = levelVal ?? engineRuleLevel;
      const res = await detectionEngineApi.getEngineRules({
        limit: 100,
        search: s.trim() || undefined,
        level: lvl ? Number(lvl) : undefined,
      });
      setEngineRules(res.rules || []);
      setEngineRulesMeta({ connected: res.engine_connected, error: res.engine_error, total: res.total || 0 });
    } catch (e: any) {
      setEngineRulesMeta({
        connected: false,
        error: String(e?.response?.data?.detail || e?.message || 'Failed to load engine rules'),
        total: 0,
      });
    } finally {
      setEngineLoading(false);
    }
  };

  const fetchDecoders = async (searchVal?: string) => {
    setEngineLoading(true);
    try {
      const s = searchVal ?? decoderSearch;
      const res = await detectionEngineApi.getEngineDecoders({
        limit: 100,
        search: s.trim() || undefined,
      });
      setDecoders(res.decoders || []);
      setDecodersMeta({ connected: res.engine_connected, error: res.engine_error, total: res.total || 0 });
    } catch (e: any) {
      setDecodersMeta({
        connected: false,
        error: String(e?.response?.data?.detail || e?.message || 'Failed to load decoders'),
        total: 0,
      });
    } finally {
      setEngineLoading(false);
    }
  };

  const fetchCdbLists = async (filename?: string) => {
    setEngineLoading(true);
    try {
      const res = await detectionEngineApi.getEngineLists(filename ? { filename } : { limit: 100 });
      setCdbMeta({ connected: res.engine_connected, error: res.engine_error });
      if (filename) {
        setSelectedListContent({ filename, content: res.content });
      } else {
        setCdbLists(res.lists || []);
      }
    } catch (e: any) {
      setCdbMeta({
        connected: false,
        error: String(e?.response?.data?.detail || e?.message || 'Failed to load CDB lists'),
      });
    } finally {
      setEngineLoading(false);
    }
  };

  const fetchMitreMatrix = async () => {
    setEngineLoading(true);
    try {
      const res = await detectionEngineApi.getMitreLiveMatrix();
      setMitreData(res);
    } catch (e: any) {
      setMitreData({
        orgId: 'default-org',
        engine_connected: false,
        engine_error: String(e?.response?.data?.detail || e?.message || 'MITRE matrix unavailable'),
        indexer_connected: false,
        tactics: [],
        techniques: [],
        hitCounts: {},
      });
    } finally {
      setEngineLoading(false);
    }
  };

  const fetchOwaspCatalogs = async () => {
    setEngineLoading(true);
    try {
      const res = await detectionEngineApi.getOwaspCatalogs();
      setOwaspData(res);
    } catch {
      setOwaspData(null);
    } finally {
      setEngineLoading(false);
    }
  };

  useEffect(() => {
    if (activeTab === 'ENGINE_RULES' && engineRules.length === 0) fetchEngineRules();
    if (activeTab === 'DECODERS' && decoders.length === 0) fetchDecoders();
    if (activeTab === 'CDB_LISTS' && cdbLists.length === 0) fetchCdbLists();
    if (activeTab === 'MITRE' && !mitreData) fetchMitreMatrix();
    if (activeTab === 'OWASP' && !owaspData) fetchOwaspCatalogs();
  }, [activeTab]);

  const fetchData = async () => {
    setLoading(true);
    try {
      const [rulesRes, propRes] = await Promise.all([
        apiClient.get('/detection-engine/rules'),
        apiClient.get('/detection-engine/proposals'),
      ]);
      setRules(rulesRes.data);
      setProposals(propRes.data);
    } catch (e) {
      console.error('Failed to load detection engineering data:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const handleTestRule = async (ruleId: string) => {
    setTestingRuleId(ruleId);
    setTestResult(null);
    try {
      const res = await apiClient.post(`/detection-engine/rules/${ruleId}/test`);
      setTestResult(res.data);
    } catch (e) {
      alert('Failed to evaluate detection rule');
    } finally {
      setTestingRuleId(null);
    }
  };

  const handleRunBacktest = async (proposalId: string) => {
    setBacktestingId(proposalId);
    try {
      const res = await apiClient.post(`/detection-engine/proposals/${proposalId}/backtest`);
      setBacktestResult(res.data);
      fetchData();
    } catch (e) {
      alert('Failed to execute backtest');
    } finally {
      setBacktestingId(null);
    }
  };

  const handleApplyProposal = async (proposalId: string) => {
    try {
      await apiClient.post(`/detection-engine/proposals/${proposalId}/apply`);
      alert('Proposal approved and deployed to production detection pipeline');
      fetchData();
    } catch (e) {
      alert('Failed to apply proposal');
    }
  };

  const handleToggleRule = async (ruleId: string) => {
    try {
      await apiClient.patch(`/detection-engine/rules/${ruleId}/toggle`);
      fetchData();
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Failed to toggle rule status');
    }
  };

  const handleDryRunDraft = async () => {
    setDryRunResult(null);
    try {
      const res = await apiClient.post('/detection-engine/rules/dry-run', {
        logic: newRule.logic,
        ruleType: newRule.ruleType,
        timeRange: 'Last 24 Hours',
      });
      setDryRunResult(res.data);
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Dry-run evaluation failed');
    }
  };

  const handleCreateRule = async () => {
    if (!newRule.name || !newRule.logic) return;
    try {
      const allowlist = newRule.allowlistText
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => l.includes('='))
        .map((l) => {
          const [field, value] = l.split('=', 2);
          return { field: field.trim(), value: value.trim() };
        });
      await apiClient.post('/detection-engine/rules', {
        name: newRule.name,
        description: newRule.description || newRule.name,
        severity: newRule.severity,
        ruleType: newRule.ruleType,
        logic: newRule.logic,
        techniqueId: newRule.techniqueId,
        cooldownSeconds: Number(newRule.cooldownSeconds) || 180,
        allowlist,
      });
      setCreateModalOpen(false);
      setDryRunResult(null);
      fetchData();
      alert('Detection rule created successfully');
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Failed to create detection rule');
    }
  };

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono text-xs">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-cyan-400" />
              DETECTION ENGINEERING & SELF-LEARNING
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 border border-cyan-800 text-cyan-300">
              SIGMA & CSQL DETECTIONS
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Manage detection logic lifecycle, monitor precision & recall metrics, and review controlled AI self-learning proposals with historical backtesting.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Tabs */}
          <div className="flex flex-wrap items-center gap-1 bg-[#0c1220] p-1 rounded-lg border border-[#1e2d47]">
            <button
              onClick={() => setActiveTab('RULES')}
              className={`px-3 py-1.5 rounded transition-colors ${
                activeTab === 'RULES' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              CSQL Rules ({rules.length})
            </button>
            <button
              onClick={() => setActiveTab('ENGINE_RULES')}
              className={`flex items-center gap-1 px-3 py-1.5 rounded transition-colors ${
                activeTab === 'ENGINE_RULES' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <BookOpen className="w-3.5 h-3.5" />
              <span>Engine Rules ({engineRulesMeta.total})</span>
            </button>
            <button
              onClick={() => setActiveTab('DECODERS')}
              className={`flex items-center gap-1 px-3 py-1.5 rounded transition-colors ${
                activeTab === 'DECODERS' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Code2 className="w-3.5 h-3.5" />
              <span>Decoders ({decodersMeta.total})</span>
            </button>
            <button
              onClick={() => setActiveTab('CDB_LISTS')}
              className={`flex items-center gap-1 px-3 py-1.5 rounded transition-colors ${
                activeTab === 'CDB_LISTS' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <List className="w-3.5 h-3.5" />
              <span>CDB Lists ({cdbLists.length})</span>
            </button>
            <button
              onClick={() => setActiveTab('MITRE')}
              className={`flex items-center gap-1 px-3 py-1.5 rounded transition-colors ${
                activeTab === 'MITRE' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Grid className="w-3.5 h-3.5" />
              <span>MITRE Matrix</span>
            </button>
            <button
              onClick={() => setActiveTab('OWASP')}
              className={`flex items-center gap-1 px-3 py-1.5 rounded transition-colors ${
                activeTab === 'OWASP' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              <span>OWASP Web &amp; LLM</span>
            </button>
            <button
              onClick={() => setActiveTab('PROPOSALS')}
              className={`flex items-center gap-1 px-3 py-1.5 rounded transition-colors ${
                activeTab === 'PROPOSALS' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>Proposals ({proposals.length})</span>
            </button>
          </div>

          <button
            onClick={() => setCreateModalOpen(true)}
            className="flex items-center gap-1 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>New Rule</span>
          </button>
        </div>
      </div>

      {/* Rules Tab */}
      {activeTab === 'RULES' && (
        <div className="space-y-3">
          {/* Test Evaluation Result Drawer */}
          {testResult && (
            <div className="bg-[#0c1220] border border-cyan-800/80 p-3 rounded-lg space-y-2 animate-in fade-in">
              <div className="flex items-center justify-between border-b border-[#182235] pb-1.5">
                <span className="font-bold text-cyan-300">
                  RULE EVALUATION RESULTS: {testResult.ruleName}
                </span>
                <button onClick={() => setTestResult(null)} className="text-slate-400 hover:text-white">✕</button>
              </div>
              <div className="flex items-center gap-4 text-[11px]">
                <span>Matches Found: <strong className="text-white">{testResult.matchedCount}</strong></span>
                <span>Estimated Precision: <strong className="text-emerald-400">{testResult.precisionEstimated}%</strong></span>
                <span>Scan Duration: <strong className="text-cyan-400">{testResult.executionTimeMs}ms</strong></span>
              </div>
            </div>
          )}

          {/* Rules Table */}
          <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
            <div className="p-3 border-b border-[#182235] flex items-center justify-between">
              <span className="font-bold text-slate-100">ACTIVE PRODUCTION DETECTIONS</span>
              <span className="text-[10px] text-slate-400">Continuous telemetry matching</span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                  <tr>
                    <th className="py-2.5 px-3">Rule Name & MITRE Technique</th>
                    <th className="py-2.5 px-3">Type</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Schedule</th>
                    <th className="py-2.5 px-3">Precision / Recall</th>
                    <th className="py-2.5 px-3">TP / FP</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#182235]">
                  {rules.map((r) => (
                    <tr key={r.id} className="hover:bg-[#121b2f] transition-colors">
                      <td className="py-2.5 px-3">
                        <div className="font-bold text-slate-200">{r.name}</div>
                        <div className="text-[10px] text-cyan-400">{r.techniqueId} • {r.mitreTactics?.join(', ')}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className="px-1.5 py-0.2 rounded text-[10px] bg-[#16223b] text-slate-300 border border-[#223354]">
                          {r.ruleType}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`px-1.5 py-0.2 rounded text-[10px] font-bold uppercase ${
                          r.severity === 'critical' ? 'bg-red-950 text-red-300 border border-red-800' :
                          r.severity === 'high' ? 'bg-orange-950 text-orange-300 border border-orange-800' :
                          'bg-amber-950 text-amber-300 border border-amber-800'
                        }`}>
                          {r.severity}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-400">{r.schedule}</td>
                      <td className="py-2.5 px-3">
                        <span className="text-emerald-400 font-bold">{r.precisionScore}%</span>
                        <span className="text-slate-500 mx-1">/</span>
                        <span className="text-cyan-400">{r.recallScore}%</span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className="text-emerald-400">{r.truePositives} TP</span>
                        <span className="text-slate-500 mx-1">/</span>
                        <span className="text-red-400">{r.falsePositives} FP</span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`px-1.5 py-0.2 rounded text-[10px] font-bold border ${
                          r.status === 'ENABLED'
                            ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                            : 'bg-slate-900 text-slate-400 border-slate-700'
                        }`}>
                          {r.status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right space-x-1.5 whitespace-nowrap">
                        <button
                          onClick={() => handleToggleRule(r.id)}
                          className="px-2 py-1 bg-[#121b2f] hover:bg-amber-950 hover:text-amber-300 border border-[#1e2d47] rounded text-slate-300 transition-colors"
                        >
                          {r.status === 'ENABLED' ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          onClick={() => handleTestRule(r.id)}
                          disabled={testingRuleId === r.id}
                          className="px-2.5 py-1 bg-[#121b2f] hover:bg-cyan-950 hover:text-cyan-300 border border-[#1e2d47] rounded text-slate-300 transition-colors"
                        >
                          {testingRuleId === r.id ? 'Testing...' : 'Test Run'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Engine Rules Tab */}
      {activeTab === 'ENGINE_RULES' && (
        <div className="space-y-3">
          {!engineRulesMeta.connected && (
            <div className="p-3 bg-amber-950/40 border border-amber-800/70 rounded-lg text-amber-200 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                <span>
                  <strong>CyberShark Engine Offline:</strong> {engineRulesMeta.error || 'Engine ruleset API unreachable.'}
                </span>
              </div>
              <button onClick={() => fetchEngineRules()} className="underline text-amber-300 shrink-0">Retry</button>
            </div>
          )}

          <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
            <div className="p-3 border-b border-[#182235] flex flex-wrap items-center justify-between gap-2">
              <span className="font-bold text-slate-100">CYBERSHARK ENGINE RULESET ({engineRulesMeta.total})</span>
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1.5 bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1">
                  <Search className="w-3 h-3 text-slate-500" />
                  <input
                    value={engineRuleSearch}
                    onChange={(e) => setEngineRuleSearch(e.target.value)}
                    placeholder="Search rule description, group, filename..."
                    className="bg-transparent text-slate-200 focus:outline-none w-56"
                  />
                </div>
                <input
                  value={engineRuleLevel}
                  onChange={(e) => setEngineRuleLevel(e.target.value)}
                  placeholder="Min level (e.g. 7)"
                  className="bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1 text-slate-200 w-28"
                />
                <button
                  onClick={() => fetchEngineRules()}
                  className="px-2.5 py-1 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold inline-flex items-center gap-1"
                >
                  <RefreshCw className={`w-3 h-3 ${engineLoading ? 'animate-spin' : ''}`} />
                  <span>Query</span>
                </button>
              </div>
            </div>

            {engineRules.length === 0 ? (
              <div className="p-6 text-center text-slate-500">
                {engineRulesMeta.connected ? '0 engine rules matched your filter.' : 'No live engine rules loaded while CyberShark Engine is offline.'}
              </div>
            ) : (
              <div className="max-h-[480px] overflow-auto">
                <table className="w-full text-left">
                  <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                    <tr>
                      <th className="py-2 px-3">Rule ID</th>
                      <th className="py-2 px-3">Level</th>
                      <th className="py-2 px-3">Description</th>
                      <th className="py-2 px-3">Groups</th>
                      <th className="py-2 px-3">MITRE ATT&amp;CK</th>
                      <th className="py-2 px-3">File / Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#182235]">
                    {engineRules.map((er) => (
                      <tr key={String(er.id)} className="hover:bg-[#121b2f]">
                        <td className="py-2 px-3 font-bold text-cyan-300">{er.id}</td>
                        <td className="py-2 px-3">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            Number(er.level) >= 12 ? 'bg-red-950 text-red-300 border border-red-800' :
                            Number(er.level) >= 7 ? 'bg-orange-950 text-orange-300 border border-orange-800' :
                            'bg-slate-900 text-slate-300 border border-slate-700'
                          }`}>
                            L{er.level}
                          </span>
                        </td>
                        <td className="py-2 px-3 text-slate-200 max-w-md">{er.description}</td>
                        <td className="py-2 px-3 text-slate-400 text-[11px]">{(er.groups || []).join(', ')}</td>
                        <td className="py-2 px-3 text-cyan-400 text-[11px]">
                          {Array.isArray(er.mitre?.id) ? er.mitre.id.join(', ') : '—'}
                        </td>
                        <td className="py-2 px-3 text-slate-400 text-[11px]">
                          {er.filename} ({er.status})
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Decoders Tab */}
      {activeTab === 'DECODERS' && (
        <div className="space-y-3">
          {!decodersMeta.connected && (
            <div className="p-3 bg-amber-950/40 border border-amber-800/70 rounded-lg text-amber-200 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                <span>
                  <strong>CyberShark Engine Offline:</strong> {decodersMeta.error || 'Decoder catalog API unreachable.'}
                </span>
              </div>
              <button onClick={() => fetchDecoders()} className="underline text-amber-300 shrink-0">Retry</button>
            </div>
          )}

          <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
            <div className="p-3 border-b border-[#182235] flex flex-wrap items-center justify-between gap-2">
              <span className="font-bold text-slate-100">ENGINE DECODER CATALOG ({decodersMeta.total})</span>
              <div className="flex items-center gap-2">
                <input
                  value={decoderSearch}
                  onChange={(e) => setDecoderSearch(e.target.value)}
                  placeholder="Filter decoders by name or filename..."
                  className="bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1 text-slate-200 w-56"
                />
                <button
                  onClick={() => fetchDecoders()}
                  className="px-2.5 py-1 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
                >
                  Filter
                </button>
              </div>
            </div>

            {decoders.length === 0 ? (
              <div className="p-6 text-center text-slate-500">
                {decodersMeta.connected ? '0 decoders matched filter.' : 'No live decoders loaded while CyberShark Engine is offline.'}
              </div>
            ) : (
              <div className="max-h-[480px] overflow-auto">
                <table className="w-full text-left">
                  <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                    <tr>
                      <th className="py-2 px-3">Decoder Name</th>
                      <th className="py-2 px-3">Filename</th>
                      <th className="py-2 px-3">Position</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Parent / Order</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#182235]">
                    {decoders.map((dec, idx) => (
                      <tr key={`${dec.name}-${idx}`} className="hover:bg-[#121b2f]">
                        <td className="py-2 px-3 font-bold text-cyan-300">{dec.name}</td>
                        <td className="py-2 px-3 text-slate-300">{dec.filename}</td>
                        <td className="py-2 px-3 text-slate-400">{dec.position ?? '—'}</td>
                        <td className="py-2 px-3 text-emerald-300 uppercase">{dec.status}</td>
                        <td className="py-2 px-3 text-slate-400 text-[11px]">
                          {dec.details?.parent || dec.details?.order || 'root'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* CDB Lists Tab */}
      {activeTab === 'CDB_LISTS' && (
        <div className="space-y-3">
          {!cdbMeta.connected && (
            <div className="p-3 bg-amber-950/40 border border-amber-800/70 rounded-lg text-amber-200 flex items-center justify-between">
              <span>
                <strong>CyberShark Engine Offline:</strong> {cdbMeta.error || 'CDB Lookup Lists API unreachable.'}
              </span>
              <button onClick={() => fetchCdbLists()} className="underline text-amber-300">Retry</button>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <div className="md:col-span-5 bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
              <div className="flex items-center justify-between border-b border-[#182235] pb-2">
                <span className="font-bold text-slate-100">CDB LOOKUP FILES ({cdbLists.length})</span>
                <button onClick={() => fetchCdbLists()} className="text-cyan-400 hover:underline text-[11px]">Refresh</button>
              </div>
              {cdbLists.length === 0 ? (
                <div className="py-6 text-center text-slate-500">0 CDB lookup files loaded.</div>
              ) : (
                <div className="space-y-1 max-h-96 overflow-y-auto">
                  {cdbLists.map((lst, idx) => (
                    <button
                      key={`${lst.filename}-${idx}`}
                      onClick={() => fetchCdbLists(lst.filename)}
                      className={`w-full text-left p-2 rounded border transition-colors ${
                        selectedListContent?.filename === lst.filename
                          ? 'bg-cyan-950/40 border-cyan-600 text-cyan-200'
                          : 'bg-[#080d17] border-[#182235] text-slate-300 hover:border-slate-600'
                      }`}
                    >
                      <div className="font-bold">{lst.filename}</div>
                      {lst.relative_dirname && <div className="text-[10px] text-slate-500">{lst.relative_dirname}</div>}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="md:col-span-7 bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
              <span className="font-bold text-slate-100 block border-b border-[#182235] pb-2">
                LIST ENTRIES {selectedListContent ? `— ${selectedListContent.filename}` : ''}
              </span>
              {selectedListContent ? (
                <pre className="p-3 bg-[#060a12] border border-[#182235] rounded text-[11px] text-cyan-200 max-h-96 overflow-auto">
                  {JSON.stringify(selectedListContent.content, null, 2)}
                </pre>
              ) : (
                <div className="py-8 text-center text-slate-500">Select a CDB lookup list file to inspect entries.</div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* MITRE ATT&CK Matrix Tab */}
      {activeTab === 'MITRE' && (
        <div className="space-y-3">
          {mitreData && !mitreData.engine_connected && (
            <div className="p-3 bg-amber-950/40 border border-amber-800/70 rounded-lg text-amber-200 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                <span>
                  <strong>MITRE ATT&amp;CK Live Catalog Partial / Offline:</strong>{' '}
                  {mitreData.engine_error || 'CyberShark Engine MITRE reference unreachable.'}
                </span>
              </div>
              <button onClick={fetchMitreMatrix} className="underline text-amber-300 shrink-0">Retry</button>
            </div>
          )}

          <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
              <div>
                <span className="font-bold text-slate-100">
                  LIVE MITRE ATT&amp;CK MATRIX ({mitreData?.provenance?.releaseVersion || 'v15.1'})
                </span>
                <span className="text-[10px] text-slate-400 block">
                  Source: {mitreData?.provenance?.sourceUrl || 'https://attack.mitre.org/versions/v15/'} · Retrieved{' '}
                  {mitreData?.provenance?.retrievedAt || '2026-12-01'}
                </span>
              </div>
              <div className="flex items-center gap-2">
                {(['pdf', 'csv'] as const).map((fmt) => (
                  <button
                    key={fmt}
                    onClick={async () => {
                      const blob = await detectionEngineApi.exportFrameworks(fmt);
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = `cybershark-frameworks.${fmt}`;
                      a.click();
                      URL.revokeObjectURL(url);
                    }}
                    className="px-2 py-1 bg-[#121b2f] border border-[#1e2d47] rounded text-cyan-300 uppercase text-[10px]"
                  >
                    Export {fmt}
                  </button>
                ))}
                <button
                  onClick={fetchMitreMatrix}
                  className="px-2.5 py-1 bg-[#121b2f] border border-[#1e2d47] rounded text-cyan-300 inline-flex items-center gap-1"
                >
                  <RefreshCw className={`w-3 h-3 ${engineLoading ? 'animate-spin' : ''}`} />
                  <span>Refresh Matrix</span>
                </button>
              </div>
            </div>

            {mitreData?.coverage && (
              <div className="grid grid-cols-2 md:grid-cols-5 gap-2 text-[11px]">
                <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
                  Mapped Rules: <strong className="text-cyan-300">{mitreData.coverage.activelyMappedTechniques}/{mitreData.coverage.totalCatalogTechniques}</strong>
                </div>
                <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
                  Tested Detections: <strong className="text-emerald-300">{mitreData.coverage.testedTechniques}</strong>
                </div>
                <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
                  Available Telemetry: <strong className="text-indigo-300">{mitreData.coverage.availableTelemetryTechniques}</strong>
                </div>
                <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
                  Observed Detections: <strong className="text-amber-300">{mitreData.coverage.observedDetectionsCount}</strong>
                </div>
                <div className="p-2 bg-[#070b14] border border-[#16223b] rounded">
                  Unclassified Alerts: <strong className="text-slate-300">{mitreData.coverage.unclassifiedFindings}</strong>
                </div>
              </div>
            )}

            {!mitreData?.techniques || mitreData.techniques.length === 0 ? (
              <div className="py-8 text-center text-slate-500">
                0 MITRE techniques loaded. Connect CyberShark Engine or Indexer to populate live heatmap counts.
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                {mitreData.techniques.slice(0, 60).map((tech) => (
                  <div
                    key={tech.id}
                    onClick={() => navigate(`/search?q=${encodeURIComponent(tech.id)}`)}
                    className={`p-2.5 rounded border cursor-pointer transition-colors ${
                      tech.hitCount > 0
                        ? 'bg-red-950/30 border-red-800/80 hover:border-red-500'
                        : 'bg-[#070b14] border-[#16223b] hover:border-cyan-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-bold text-cyan-300">{tech.id}</span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          tech.hitCount > 0
                            ? 'bg-red-950 text-red-300 border border-red-700'
                            : 'bg-[#121b2f] text-slate-400'
                        }`}
                      >
                        {tech.hitCount} hits
                      </span>
                    </div>
                    <div className="text-slate-200 font-semibold mt-1 truncate">{tech.name}</div>
                    <div className="flex items-center justify-between text-[10px] text-slate-400 mt-1">
                      <span className="truncate">{(tech.tactics || []).join(', ') || 'General'}</span>
                      <ExternalLink className="w-3 h-3 shrink-0" />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* OWASP Web Top 10 & OWASP LLM Top 10 Tab (B17) */}
      {activeTab === 'OWASP' && (
        <div className="space-y-4">
          <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-bold text-slate-100">
                OWASP TOP 10 (WEB APPLICATIONS &amp; LLM APPLICATIONS)
              </div>
              <div className="text-[10px] text-slate-400">
                Versioned official catalogs: Web {owaspData?.provenance?.owasp_web?.releaseVersion || '2021'} ({owaspData?.provenance?.owasp_web?.sourceUrl || 'https://owasp.org/Top10/'}) · LLM {owaspData?.provenance?.owasp_llm?.releaseVersion || 'v2.0 (2025)'} ({owaspData?.provenance?.owasp_llm?.sourceUrl || 'https://genai.owasp.org/llm-top-10/'})
              </div>
            </div>
            <div className="flex items-center gap-2">
              {(['pdf', 'csv'] as const).map((fmt) => (
                <button
                  key={fmt}
                  onClick={async () => {
                    const blob = await detectionEngineApi.exportFrameworks(fmt);
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `cybershark-frameworks.${fmt}`;
                    a.click();
                    URL.revokeObjectURL(url);
                  }}
                  className="px-2.5 py-1 bg-[#121b2f] border border-[#1e2d47] rounded text-cyan-300 uppercase text-[10px]"
                >
                  Export {fmt}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
              <div className="font-bold text-cyan-300 border-b border-[#182235] pb-1.5">
                OWASP TOP 10 FOR WEB APPLICATIONS
              </div>
              {(owaspData?.owaspWeb || []).map((row: any) => (
                <div key={row.id} className="p-2 bg-[#070b14] border border-[#16223b] rounded flex items-start justify-between gap-2">
                  <div>
                    <div className="font-bold text-slate-100">{row.id} · {row.name}</div>
                    <div className="text-[10px] text-slate-400">{(row.controls || []).join(' · ')}</div>
                  </div>
                  <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] text-emerald-300 shrink-0">
                    {row.coverageStatus}
                  </span>
                </div>
              ))}
            </div>

            <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
              <div className="font-bold text-purple-300 border-b border-[#182235] pb-1.5">
                OWASP TOP 10 FOR LLM APPLICATIONS
              </div>
              {(owaspData?.owaspLlm || []).map((row: any) => (
                <div key={row.id} className="p-2 bg-[#070b14] border border-[#16223b] rounded flex items-start justify-between gap-2">
                  <div>
                    <div className="font-bold text-slate-100">{row.id} · {row.name}</div>
                    <div className="text-[10px] text-slate-400">{(row.controls || []).join(' · ')}</div>
                  </div>
                  <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] text-emerald-300 shrink-0">
                    {row.coverageStatus}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Proposals Tab */}
      {activeTab === 'PROPOSALS' && (
        <div className="space-y-3">
          <div className="bg-[#0c1220] border border-[#182235] p-3 rounded-lg flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400" />
              <span className="font-bold text-slate-200">
                CONTROLLED MODEL SELF-LEARNING PROPOSALS
              </span>
            </div>
            <span className="text-[10px] text-slate-400">
              Analyst feedback triggers automated rule tuning proposals; mandatory backtesting required before approval.
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {proposals.map((p) => (
              <div key={p.id} className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-3">
                <div className="flex items-center justify-between border-b border-[#182235] pb-2">
                  <span className="font-bold text-cyan-300">{p.id}</span>
                  <span className={`px-2 py-0.2 rounded text-[10px] font-bold ${
                    p.status === 'APPLIED' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                    'bg-amber-950 text-amber-300 border border-amber-800'
                  }`}>
                    {p.status}
                  </span>
                </div>

                <div className="space-y-1">
                  <span className="text-[10px] text-slate-400 block uppercase font-bold">Analyst Feedback:</span>
                  <div className="text-slate-200">Type: <span className="text-amber-400 font-bold">{p.feedbackType}</span></div>
                  <div className="text-slate-300 text-[11px]">{p.proposal?.reasoning}</div>
                </div>

                <div className="bg-[#070b14] p-2.5 rounded border border-[#16223b] space-y-1">
                  <span className="text-[10px] text-cyan-400 uppercase font-bold block">Tuning Proposal:</span>
                  <code className="text-cyan-200 text-[10px] block">{p.proposal?.suggestedFilter}</code>
                  <div className="flex items-center gap-3 text-[10px] text-slate-400 mt-1">
                    <span>Expected FP Reduction: <strong className="text-emerald-400">{p.proposal?.expectedFPReduction}</strong></span>
                    <span>Recall Impact: <strong className="text-cyan-400">{p.proposal?.impactOnRecall}</strong></span>
                  </div>
                </div>

                {/* Backtest Metrics */}
                {p.backtestMetrics && Object.keys(p.backtestMetrics).length > 0 && (
                  <div className="bg-[#050811] p-2.5 rounded border border-emerald-900/60 space-y-1">
                    <span className="text-[10px] text-emerald-400 uppercase font-bold block">Backtest Verified:</span>
                    <div className="grid grid-cols-2 gap-2 text-[10px] text-slate-300">
                      <div>Events Evaluated: <strong>{p.backtestMetrics.historicalEventsTested ?? p.backtestMetrics.historicalEventsEvaluated ?? 0}</strong></div>
                      <div>FP Reduction: <strong className="text-emerald-400">{p.backtestMetrics.falsePositiveReduction ?? 'N/A'}</strong></div>
                    </div>
                  </div>
                )}

                <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#182235]">
                  <button
                    onClick={() => handleRunBacktest(p.id)}
                    disabled={backtestingId === p.id}
                    className="px-3 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-300 transition-colors"
                  >
                    {backtestingId === p.id ? 'Running 30d Backtest...' : 'Run Backtest'}
                  </button>
                  {p.status !== 'APPLIED' && (
                    <button
                      onClick={() => handleApplyProposal(p.id)}
                      className="px-3 py-1 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold transition-colors"
                    >
                      Approve & Deploy
                    </button>
                  )}
                  {p.status === 'APPLIED' && (
                    <button
                      onClick={async () => {
                        await apiClient.post(`/detection-engine/proposals/${p.id}/rollback`);
                        fetchData();
                      }}
                      className="px-3 py-1 bg-amber-950/60 hover:bg-amber-900 border border-amber-700 text-amber-200 rounded font-bold transition-colors"
                    >
                      Rollback Proposal
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* New Rule Modal */}
      {createModalOpen && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-lg w-full p-4 space-y-3 font-mono text-xs shadow-2xl">
            <h3 className="text-sm font-bold text-white border-b border-[#182235] pb-2">
              CREATE DETECTION RULE
            </h3>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Rule Name:</label>
              <input
                type="text"
                value={newRule.name}
                onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
                placeholder="e.g. Sudo Privilege Escalation Anomaly"
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Rule Type:</label>
                <select
                  value={newRule.ruleType}
                  onChange={(e) => setNewRule({ ...newRule, ruleType: e.target.value })}
                  className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                >
                  <option value="SINGLE_EVENT">Single Event / CSQL</option>
                  <option value="THRESHOLD">Threshold / Frequency</option>
                  <option value="SEQUENCE">Multi-Step Sequence</option>
                  <option value="WATCHLIST">Watchlist / IOC Match</option>
                  <option value="SIGMA">SIGMA</option>
                </select>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Severity:</label>
                <select
                  value={newRule.severity}
                  onChange={(e) => setNewRule({ ...newRule, severity: e.target.value })}
                  className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">MITRE Technique ID:</label>
                <input
                  type="text"
                  value={newRule.techniqueId}
                  onChange={(e) => setNewRule({ ...newRule, techniqueId: e.target.value })}
                  className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Cooldown (seconds):</label>
                <input
                  type="number"
                  value={newRule.cooldownSeconds}
                  onChange={(e) => setNewRule({ ...newRule, cooldownSeconds: Number(e.target.value) })}
                  className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                />
              </div>
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Detection Logic (CSQL / Query):</label>
              <textarea
                rows={3}
                value={newRule.logic}
                onChange={(e) => setNewRule({ ...newRule, logic: e.target.value })}
                placeholder='search outcome="failure" | stats count by src_ip | where count >= 5'
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-cyan-200"
              />
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Allowlist Exceptions (optional field=value per line):</label>
              <textarea
                rows={2}
                value={newRule.allowlistText}
                onChange={(e) => setNewRule({ ...newRule, allowlistText: e.target.value })}
                placeholder="user=svc_scanner"
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-200"
              />
            </div>
            {dryRunResult && (
              <div className="p-2 bg-[#060a12] border border-cyan-800 rounded text-[11px] text-cyan-200">
                Dry-Run Matched: <strong>{dryRunResult.matchedCount}</strong> events in {dryRunResult.executionTimeMs}ms
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
              <button
                onClick={handleDryRunDraft}
                className="px-3 py-1.5 bg-[#121b2f] hover:bg-cyan-950 text-cyan-300 border border-cyan-800 rounded"
              >
                Dry-Run Against Logs
              </button>
              <button
                onClick={() => setCreateModalOpen(false)}
                className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#182542] text-slate-300 rounded"
              >
                Cancel
              </button>
              <button
                onClick={handleCreateRule}
                className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
              >
                Create Detection
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
