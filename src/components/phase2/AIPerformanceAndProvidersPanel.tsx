import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { aiApi, AIProviderConfig } from '../../services/api/ai';
import { Button } from '../ui/Button';
import { Bot, RefreshCw, Plus, Trash2, ShieldCheck, Activity, AlertTriangle, CheckCircle2 } from 'lucide-react';

export const AIPerformanceAndProvidersPanel: React.FC<{ canManageSettings: boolean }> = ({ canManageSettings }) => {
  const qc = useQueryClient();
  const [split, setSplit] = useState<'all' | 'tuning' | 'holdout'>('all');
  const [showAdd, setShowAdd] = useState(false);
  const [providerType, setProviderType] = useState('openai');
  const [displayName, setDisplayName] = useState('');
  const [modelName, setModelName] = useState('');
  const [endpointUrl, setEndpointUrl] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [priority, setPriority] = useState(20);
  const [sampleGroundTruth, setSampleGroundTruth] = useState('MALICIOUS');
  const [samplePredicted, setSamplePredicted] = useState('ALERT_POSITIVE');
  const [sampleSplit, setSampleSplit] = useState<'tuning' | 'holdout'>('holdout');
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const providersQ = useQuery({
    queryKey: ['ai-providers'],
    queryFn: aiApi.getProviders,
    retry: false,
  });

  const perfQ = useQuery({
    queryKey: ['ai-performance', split],
    queryFn: () => aiApi.getAiPerformance(split === 'all' ? undefined : split),
    retry: false,
  });

  const evalQ = useQuery({
    queryKey: ['ai-evaluation', split],
    queryFn: () => aiApi.getEvaluation(split === 'all' ? undefined : split),
    retry: false,
  });

  const datasetsQ = useQuery({
    queryKey: ['ai-datasets'],
    queryFn: aiApi.listDatasets,
    retry: false,
  });

  const snapshotMut = useMutation({
    mutationFn: () =>
      aiApi.createDatasetSnapshot({
        name: `Eval Snapshot ${new Date().toISOString().slice(0, 10)}`,
        version: '2.0.1',
        datasetSplit: split === 'all' ? 'holdout' : split,
      }),
    onSuccess: (res) => {
      setMsg(`Created versioned dataset ${res.id} (sha256=${String(res.sha256Manifest).slice(0, 12)}...).`);
      setErr(null);
      qc.invalidateQueries({ queryKey: ['ai-datasets'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Dataset snapshot failed')),
  });

  const compareMut = useMutation({
    mutationFn: () =>
      aiApi.compareCandidateModel({
        candidateVersion: '2.1.0-candidate',
        baselineVersion: '2.0.0',
        datasetId: datasetsQ.data?.datasets?.[0]?.id,
      }),
    onSuccess: (res) => {
      setMsg(`Evaluated candidate 2.1.0 vs 2.0.0: status=${res.status}.`);
      setErr(null);
      qc.invalidateQueries({ queryKey: ['ai-datasets'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Candidate comparison failed')),
  });

  const promoActionMut = useMutation({
    mutationFn: ({ id, act }: { id: string; act: 'approve' | 'rollback' }) =>
      act === 'approve'
        ? aiApi.approvePromotion(id, 'Approved via SOC AI Governance Console')
        : aiApi.rollbackPromotion(id, 'Rolled back to baseline via SOC AI Console'),
    onSuccess: (res) => {
      setMsg(`Model promotion ${res.id}: ${res.status}.`);
      setErr(null);
      qc.invalidateQueries({ queryKey: ['ai-datasets'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Promotion action failed')),
  });

  const addProviderMut = useMutation({
    mutationFn: () =>
      aiApi.upsertProvider({
        providerType,
        displayName: displayName || `${providerType.toUpperCase()} Model`,
        modelName: modelName || 'gpt-4o-mini',
        endpointUrl: endpointUrl.trim() || undefined,
        apiKey: apiKey.trim() || undefined,
        priority,
        isEnabled: true,
      }),
    onSuccess: () => {
      setShowAdd(false);
      setDisplayName('');
      setModelName('');
      setEndpointUrl('');
      setApiKey('');
      setMsg('AI provider saved with encrypted credentials.');
      setErr(null);
      qc.invalidateQueries({ queryKey: ['ai-providers'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Failed to save provider')),
  });

  const healthMut = useMutation({
    mutationFn: (id: string) => aiApi.checkProviderHealth(id),
    onSuccess: (res) => {
      setMsg(`Health checked for ${res.provider?.displayName}: ${res.health?.status}`);
      qc.invalidateQueries({ queryKey: ['ai-providers'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Health check failed')),
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => aiApi.deleteProvider(id),
    onSuccess: () => {
      setMsg('Provider removed.');
      qc.invalidateQueries({ queryKey: ['ai-providers'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Delete failed')),
  });

  const addEvalMut = useMutation({
    mutationFn: () =>
      aiApi.addEvaluationSample({
        datasetSplit: sampleSplit,
        groundTruthLabel: sampleGroundTruth,
        predictedLabel: samplePredicted,
        analystTimeSeconds: 420,
        aiTimeSeconds: 18,
      }),
    onSuccess: () => {
      setMsg(`Recorded ${sampleSplit} evaluation sample.`);
      qc.invalidateQueries({ queryKey: ['ai-performance'] });
      qc.invalidateQueries({ queryKey: ['ai-evaluation'] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Failed to record sample')),
  });

  const perf = perfQ.data;
  const totalEvalSamples = evalQ.data?.samples?.length ?? (
    (perf?.confirmedTruePositives ?? 0) +
    (perf?.confirmedFalsePositives ?? 0) +
    (perf?.confirmedTrueNegatives ?? 0) +
    (perf?.evaluatedFalseNegatives ?? 0) +
    (perf?.insufficientEvidence ?? 0) +
    (perf?.requiresHumanReview ?? 0)
  );
  const fmtMetric = (v: number | string | undefined | null) =>
    v === undefined || v === null ? 'N/A' : typeof v === 'number' ? `${(v * 100).toFixed(1)}%` : String(v);

  return (
    <div className="space-y-4 mt-6 bg-[#0c121e] border border-[#1f2d47] rounded-lg p-5 font-mono text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div className="flex items-center gap-2">
          <Bot className="w-4 h-4 text-cyan-400" />
          <h2 className="text-sm font-bold text-slate-100 uppercase tracking-wider">
            MULTI-MODEL AI ENGINE & ALERT FATIGUE EVALUATION
          </h2>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={split}
            onChange={(e) => setSplit(e.target.value as any)}
            className="bg-[#080d17] border border-[#1f2d47] rounded px-2.5 py-1 text-slate-200"
          >
            <option value="all">All Splits (Tuning + Holdout)</option>
            <option value="tuning">Tuning Split</option>
            <option value="holdout">Holdout Split</option>
          </select>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => {
              providersQ.refetch();
              perfQ.refetch();
              evalQ.refetch();
            }}
            leftIcon={<RefreshCw className="w-3 h-3" />}
          >
            Refresh
          </Button>
        </div>
      </div>

      {msg && (
        <div className="p-2.5 bg-emerald-950/40 border border-emerald-800/70 rounded text-emerald-200 flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> {msg}
          </span>
          <button onClick={() => setMsg(null)} className="text-slate-400 hover:text-white">×</button>
        </div>
      )}
      {err && (
        <div className="p-2.5 bg-red-950/50 border border-red-800 rounded text-red-200 flex items-center justify-between">
          <span>{err}</span>
          <button onClick={() => setErr(null)} className="text-slate-400 hover:text-white">×</button>
        </div>
      )}

      {/* Confusion Matrix & Classification Metrics */}
      <div className="grid grid-cols-2 md:grid-cols-7 gap-2.5">
        <div className="bg-[#080d17] border border-[#182235] rounded p-3">
          <div className="text-[10px] text-slate-400">PRECISION</div>
          <div className="text-lg font-bold text-cyan-300 mt-0.5">{fmtMetric(perf?.precision)}</div>
        </div>
        <div className="bg-[#080d17] border border-[#182235] rounded p-3">
          <div className="text-[10px] text-slate-400">RECALL</div>
          <div className="text-lg font-bold text-emerald-300 mt-0.5">{fmtMetric(perf?.recall)}</div>
        </div>
        <div className="bg-[#080d17] border border-[#182235] rounded p-3">
          <div className="text-[10px] text-slate-400">F1 SCORE</div>
          <div className="text-lg font-bold text-indigo-300 mt-0.5">{fmtMetric(perf?.f1Score)}</div>
        </div>
        <div className="bg-[#080d17] border border-[#182235] rounded p-3">
          <div className="text-[10px] text-slate-400">FALSE POSITIVE RATE</div>
          <div className="text-lg font-bold text-amber-300 mt-0.5">{fmtMetric(perf?.falsePositiveRate)}</div>
        </div>
        <div className="bg-[#080d17] border border-[#182235] rounded p-3">
          <div className="text-[10px] text-slate-400">ABSTENTION RATE</div>
          <div className="text-lg font-bold text-purple-300 mt-0.5">{fmtMetric(perf?.abstentionRate)}</div>
        </div>
        <div className="bg-[#080d17] border border-[#182235] rounded p-3">
          <div className="text-[10px] text-slate-400">CITATION ACCURACY</div>
          <div className="text-lg font-bold text-emerald-400 mt-0.5">{fmtMetric(perf?.evidenceCitationAccuracy)}</div>
        </div>
        <div className="bg-[#080d17] border border-[#182235] rounded p-3">
          <div className="text-[10px] text-slate-400">EVALUATED SAMPLES</div>
          <div className="text-lg font-bold text-slate-100 mt-0.5">{totalEvalSamples}</div>
        </div>
      </div>

      {perf && (
        <div className="grid grid-cols-3 md:grid-cols-6 gap-2 bg-[#080d17] border border-[#182235] rounded p-3 text-[11px]">
          <div>TP: <strong className="text-emerald-400">{perf.confirmedTruePositives}</strong></div>
          <div>FP: <strong className="text-amber-400">{perf.confirmedFalsePositives}</strong></div>
          <div>TN: <strong className="text-cyan-400">{perf.confirmedTrueNegatives}</strong></div>
          <div>FN: <strong className="text-red-400">{perf.evaluatedFalseNegatives}</strong></div>
          <div>INSUFFICIENT: <strong className="text-slate-300">{perf.insufficientEvidence}</strong></div>
          <div>NEEDS REVIEW: <strong className="text-indigo-300">{perf.requiresHumanReview}</strong></div>
        </div>
      )}

      {perf?.modelDriftIndicators?.driftDetected && (
        <div className="p-2.5 bg-amber-950/40 border border-amber-800/70 rounded text-amber-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-400" />
          <span>
            Model Drift Indicator ({perf.modelDriftIndicators.status}): Tuning F1 {String(perf.modelDriftIndicators.tuningF1)} vs Holdout F1 {String(perf.modelDriftIndicators.holdoutF1)}
          </span>
        </div>
      )}

      {/* Quick Labelled Ground Truth Recording */}
      <div className="flex flex-wrap items-center gap-2 bg-[#080d17] border border-[#182235] rounded p-3">
        <span className="text-slate-300 font-semibold">Record Labelled Eval Sample:</span>
        <select value={sampleSplit} onChange={(e) => setSampleSplit(e.target.value as any)} className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200">
          <option value="holdout">holdout</option>
          <option value="tuning">tuning</option>
        </select>
        <select value={sampleGroundTruth} onChange={(e) => setSampleGroundTruth(e.target.value)} className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200">
          <option value="MALICIOUS">GT: MALICIOUS</option>
          <option value="BENIGN">GT: BENIGN</option>
          <option value="UNCERTAIN">GT: UNCERTAIN</option>
        </select>
        <select value={samplePredicted} onChange={(e) => setSamplePredicted(e.target.value)} className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200">
          <option value="ALERT_POSITIVE">Pred: ALERT_POSITIVE</option>
          <option value="NO_ALERT_NEGATIVE">Pred: NO_ALERT_NEGATIVE</option>
          <option value="INSUFFICIENT_EVIDENCE">Pred: INSUFFICIENT_EVIDENCE</option>
          <option value="REQUIRES_HUMAN_REVIEW">Pred: REQUIRES_HUMAN_REVIEW</option>
        </select>
        <Button variant="secondary" size="xs" isLoading={addEvalMut.isPending} onClick={() => addEvalMut.mutate()}>
          Add Eval Sample
        </Button>
        <Button variant="secondary" size="xs" isLoading={snapshotMut.isPending} onClick={() => snapshotMut.mutate()}>
          Snapshot Versioned Dataset
        </Button>
        <Button variant="secondary" size="xs" isLoading={compareMut.isPending} onClick={() => compareMut.mutate()}>
          Compare Candidate vs Baseline
        </Button>
      </div>

      {/* Controlled Model Promotion & Rollback Gate */}
      {(datasetsQ.data?.datasets?.length || datasetsQ.data?.promotions?.length) ? (
        <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2 text-[11px]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-bold text-cyan-300">VERSIONED DATASETS &amp; CONTROLLED PROMOTIONS</span>
            <span className="text-slate-400">
              Datasets: {datasetsQ.data?.datasets?.length || 0} · Promotions require human review
            </span>
          </div>
          {(datasetsQ.data?.promotions || []).slice(0, 4).map((pr: any) => (
            <div key={pr.id} className="flex flex-wrap items-center justify-between gap-2 border-t border-[#182235] pt-2">
              <div>
                <strong className="text-slate-100">{pr.candidateVersion}</strong> vs {pr.baselineVersion} ·{' '}
                <span className="text-amber-300">{pr.status}</span>
                {pr.decisionNote && <span className="text-slate-400 block">{pr.decisionNote}</span>}
              </div>
              <div className="flex gap-1.5">
                {pr.status !== 'APPROVED_PROMOTED' && (
                  <Button size="xs" variant="primary" isLoading={promoActionMut.isPending} onClick={() => promoActionMut.mutate({ id: pr.id, act: 'approve' })}>
                    Approve Promotion
                  </Button>
                )}
                {pr.status === 'APPROVED_PROMOTED' && (
                  <Button size="xs" variant="secondary" isLoading={promoActionMut.isPending} onClick={() => promoActionMut.mutate({ id: pr.id, act: 'rollback' })}>
                    Rollback Model
                  </Button>
                )}
              </div>
            </div>
          ))}
        </div>
      ) : null}

      {/* Multi-Provider Registry */}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-slate-300 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-cyan-400" /> AI Model Providers ({providersQ.data?.length ?? 0})
          </span>
          {canManageSettings && (
            <Button variant="primary" size="xs" onClick={() => setShowAdd((v) => !v)} leftIcon={<Plus className="w-3 h-3" />}>
              Configure Provider
            </Button>
          )}
        </div>

        {showAdd && (
          <div className="grid grid-cols-1 md:grid-cols-6 gap-2 bg-[#080d17] border border-cyan-800/50 rounded p-3">
            <select value={providerType} onChange={(e) => setProviderType(e.target.value)} className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200">
              <option value="openai">OpenAI</option>
              <option value="gemini">Google Gemini</option>
              <option value="anthropic">Anthropic Claude</option>
              <option value="ollama">Ollama Local</option>
              <option value="private">Private OpenAI-Compatible</option>
            </select>
            <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Display Name" className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200" />
            <input value={modelName} onChange={(e) => setModelName(e.target.value)} placeholder="Model (e.g. gpt-4o-mini)" className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200" />
            <input value={endpointUrl} onChange={(e) => setEndpointUrl(e.target.value)} placeholder="Endpoint URL (optional)" className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200" />
            <input type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="API Key (encrypted)" className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200" />
            <div className="flex gap-1.5">
              <input type="number" value={priority} onChange={(e) => setPriority(Number(e.target.value) || 10)} className="w-16 bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200" title="Priority (lower=higher)" />
              <Button variant="primary" size="xs" isLoading={addProviderMut.isPending} onClick={() => addProviderMut.mutate()}>
                Save
              </Button>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {(providersQ.data || []).map((p: AIProviderConfig) => (
            <div key={p.id} className="bg-[#080d17] border border-[#182235] rounded p-3 flex flex-col justify-between gap-2">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-bold text-slate-100">{p.displayName}</div>
                  <div className="text-[10px] text-slate-400">
                    {p.providerType.toUpperCase()} · {p.modelName} · Priority {p.priority}
                  </div>
                </div>
                <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                  p.healthStatus === 'HEALTHY'
                    ? 'bg-emerald-950/60 text-emerald-300 border border-emerald-800/70'
                    : p.healthStatus === 'OFFLINE' || p.healthStatus === 'DEGRADED'
                    ? 'bg-red-950/60 text-red-300 border border-red-800/70'
                    : 'bg-slate-800 text-slate-300'
                }`}>
                  {p.healthStatus}
                </span>
              </div>
              {p.lastError && <div className="text-[10px] text-amber-300 truncate" title={p.lastError}>{p.lastError}</div>}
              <div className="flex items-center justify-between pt-1 border-t border-[#182235]">
                <button
                  onClick={() => healthMut.mutate(p.id)}
                  className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
                >
                  <ShieldCheck className="w-3 h-3" /> Check Health
                </button>
                {canManageSettings && p.providerType !== 'local' && (
                  <button
                    onClick={() => deleteMut.mutate(p.id)}
                    className="text-red-400 hover:text-red-300 inline-flex items-center gap-1"
                  >
                    <Trash2 className="w-3 h-3" /> Remove
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
