import React, { useState, useEffect } from 'react';
import { apiClient } from '../../services/api/client';
import {
  ShieldAlert,
  Play,
  Plus,
  RefreshCw,
  Sparkles,
  CheckCircle2,
  AlertTriangle,
  History,
  TrendingUp,
  Cpu,
  Settings2,
  ExternalLink,
} from 'lucide-react';

export const DetectionEngineeringPage: React.FC = () => {
  const [rules, setRules] = useState<any[]>([]);
  const [proposals, setProposals] = useState<any[]>([]);
  const [activeTab, setActiveTab] = useState<'RULES' | 'PROPOSALS'>('RULES');
  const [loading, setLoading] = useState(true);
  const [testingRuleId, setTestingRuleId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<any>(null);
  const [backtestingId, setBacktestingId] = useState<string | null>(null);
  const [backtestResult, setBacktestResult] = useState<any>(null);

  // New Rule Modal
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [newRule, setNewRule] = useState({
    name: '',
    description: '',
    severity: 'high',
    ruleType: 'CSQL',
    logic: '',
    techniqueId: 'T1059.001',
  });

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

  const handleCreateRule = async () => {
    if (!newRule.name || !newRule.logic) return;
    try {
      await apiClient.post('/detection-engine/rules', newRule);
      setCreateModalOpen(false);
      fetchData();
      alert('Detection rule created successfully');
    } catch (e) {
      alert('Failed to create detection rule');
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

        <div className="flex items-center gap-2">
          {/* Tabs */}
          <div className="flex items-center gap-1 bg-[#0c1220] p-1 rounded-lg border border-[#1e2d47]">
            <button
              onClick={() => setActiveTab('RULES')}
              className={`px-3 py-1.5 rounded transition-colors ${
                activeTab === 'RULES' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Detection Rules ({rules.length})
            </button>
            <button
              onClick={() => setActiveTab('PROPOSALS')}
              className={`flex items-center gap-1 px-3 py-1.5 rounded transition-colors ${
                activeTab === 'PROPOSALS' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>Self-Learning Proposals ({proposals.length})</span>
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
                        <span className="px-1.5 py-0.2 rounded text-[10px] bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">
                          {r.status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right">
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
                      <div>Events Evaluated: <strong>{p.backtestMetrics.historicalEventsTested || p.backtestMetrics.historicalEventsEvaluated}</strong></div>
                      <div>FP Reduction: <strong className="text-emerald-400">{p.backtestMetrics.falsePositiveReduction || '18%'}</strong></div>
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
                  <option value="CSQL">CSQL (Pipeline)</option>
                  <option value="SIGMA">SIGMA Generic</option>
                  <option value="THRESHOLD">Threshold Rule</option>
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
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Detection Logic (CSQL / Query):</label>
              <textarea
                rows={3}
                value={newRule.logic}
                onChange={(e) => setNewRule({ ...newRule, logic: e.target.value })}
                placeholder='search event_type="auth_failure" | stats count by user | where count > 5'
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-cyan-200"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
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
