import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { evidenceApi, EvidenceCaptureResponse, EvidenceIntegrityVerificationResult } from '../../services/api/evidence';
import { assetsApi } from '../../services/api/assets';
import { dfirApi, ForensicJobItem, ForensicReportItem, ForensicAdapterInfo } from '../../services/api/dfir';
import { EvidenceItem } from '../../types';
import { IntegrityStatusBadge } from '../../components/evidence/IntegrityStatusBadge';
import { EvidenceVaultControls } from '../../components/phase2/EvidenceVaultControls';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimestamp, truncateHash } from '../../utils/formatters';
import {
  FileCheck2,
  Search,
  ExternalLink,
  ShieldCheck,
  ShieldAlert,
  Key,
  Shield,
  Cpu,
  FileText,
  Activity,
  Layers,
  CheckCircle2,
  AlertTriangle,
  RotateCcw,
  Play,
  Lock,
  Unlock,
  Copy,
  Download,
  Eye,
  X,
  Camera,
  HardDrive,
  WifiOff,
  RefreshCw,
} from 'lucide-react';
import { cn } from '../../utils/cn';

type ActiveTab = 'EVIDENCE_LEDGER' | 'FORENSIC_JOBS' | 'FORENSIC_REPORTS' | 'MITRE_COVERAGE' | 'SOAR_SEQUENCE';

export const EvidencePage: React.FC = () => {
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<ActiveTab>('EVIDENCE_LEDGER');
  const [searchQuery, setSearchQuery] = useState('');
  
  // Modals & Inspection states
  const [selectedReport, setSelectedReport] = useState<ForensicReportItem | null>(null);
  const [markdownDossier, setMarkdownDossier] = useState<string | null>(null);
  const [showNewJobModal, setShowNewJobModal] = useState(false);
  const [newJobModule, setNewJobModule] = useState('ENDPOINT_COLLECTION');
  const [newJobAdapter, setNewJobAdapter] = useState('CYBERSHARK_ENDPOINT_COLLECTOR');
  const [newJobCaseId, setNewJobCaseId] = useState('INC-2026-001');
  const [newJobEndpoint, setNewJobEndpoint] = useState('DESKTOP-001');

  // Live Snapshot Capture Modal states
  const [showCaptureModal, setShowCaptureModal] = useState(false);
  const [captureKind, setCaptureKind] = useState<'FIM' | 'INVENTORY'>('FIM');
  const [captureAssetId, setCaptureAssetId] = useState('');
  const [captureIncidentId, setCaptureIncidentId] = useState('');
  const [captureSearchFilter, setCaptureSearchFilter] = useState('');
  const [captureResult, setCaptureResult] = useState<EvidenceCaptureResponse | null>(null);
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [verifyBanner, setVerifyBanner] = useState<EvidenceIntegrityVerificationResult | null>(null);

  // SOAR Execution state
  const [soarIncidentId, setSoarIncidentId] = useState('INC-2026-001');
  const [soarTarget, setSoarTarget] = useState('DESKTOP-001');
  const [soarActionType, setSoarActionType] = useState('ISOLATE_ENDPOINT');
  const [soarResult, setSoarResult] = useState<Record<string, unknown> | null>(null);
  const [isExecutingSoar, setIsExecutingSoar] = useState(false);

  // Queries
  const { data: evidenceList, isLoading: loadingEvidence, isError: evidenceIsError, error: evidenceError, refetch: refetchEvidence } = useQuery({
    queryKey: ['evidence-inventory'],
    queryFn: evidenceApi.getEvidenceList,
  });

  const { data: availableAssets } = useQuery({
    queryKey: ['assets-list-for-evidence'],
    queryFn: assetsApi.getAssets,
    retry: false,
  });

  const { data: jobsList, isLoading: loadingJobs } = useQuery({
    queryKey: ['dfir-jobs'],
    queryFn: () => dfirApi.listJobs(),
    refetchInterval: 3000,
  });

  const { data: reportsList, isLoading: loadingReports } = useQuery({
    queryKey: ['dfir-reports'],
    queryFn: () => dfirApi.listReports(),
  });

  const { data: adaptersList } = useQuery({
    queryKey: ['dfir-adapters'],
    queryFn: dfirApi.listAdapters,
  });

  const { data: mitreCoverage } = useQuery({
    queryKey: ['mitre-coverage'],
    queryFn: dfirApi.getMitreCoverage,
  });

  // Verify Integrity Mutation
  const verifyMutation = useMutation({
    mutationFn: (evidenceId: string) => evidenceApi.verifyEvidenceIntegrity(evidenceId),
    onSuccess: (res) => {
      setVerifyBanner(res);
      queryClient.invalidateQueries({ queryKey: ['evidence-inventory'] });
    },
  });

  // Live FIM / Inventory Capture Mutation
  const liveCaptureMutation = useMutation({
    mutationFn: async () => {
      const targetAsset = captureAssetId.trim();
      if (!targetAsset) {
        throw new Error('Asset ID or Agent ID is required for live capture.');
      }
      if (captureKind === 'FIM') {
        return evidenceApi.captureFimSnapshot({
          assetId: targetAsset,
          incidentId: captureIncidentId.trim() || undefined,
          limit: 50,
          search: captureSearchFilter.trim() || undefined,
        });
      }
      return evidenceApi.captureInventorySnapshot({
        assetId: targetAsset,
        incidentId: captureIncidentId.trim() || undefined,
      });
    },
    onSuccess: (res) => {
      setCaptureError(null);
      setCaptureResult(res);
      queryClient.invalidateQueries({ queryKey: ['evidence-inventory'] });
      queryClient.invalidateQueries({ queryKey: ['dfir-attack-graph'] });
    },
    onError: (err: any) => {
      setCaptureResult(null);
      setCaptureError(
        String(err?.response?.data?.detail || err?.message || 'Live snapshot capture request failed')
      );
    },
  });

  // Working Copy Mutation
  const workingCopyMutation = useMutation({
    mutationFn: ({ evidenceId, objective }: { evidenceId: string; objective: string }) =>
      dfirApi.createWorkingCopy(evidenceId, objective),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['evidence-inventory'] });
    },
  });

  // Legal Hold Mutation
  const legalHoldMutation = useMutation({
    mutationFn: ({ evidenceId, enabled }: { evidenceId: string; enabled: boolean }) =>
      dfirApi.setLegalHold(evidenceId, enabled, 'Litigation preservation order'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['evidence-inventory'] });
    },
  });

  // Launch Job Mutation
  const launchJobMutation = useMutation({
    mutationFn: () =>
      dfirApi.submitJob({
        moduleType: newJobModule,
        toolAdapter: newJobAdapter,
        caseId: newJobCaseId,
        endpointId: newJobEndpoint,
        parameters: { collection_scope: ['RUNNING_PROCESSES', 'NETWORK_CONNECTIONS', 'LOGGED_IN_USERS'] },
      }),
    onSuccess: () => {
      setShowNewJobModal(false);
      queryClient.invalidateQueries({ queryKey: ['dfir-jobs'] });
    },
  });

  // View Report Markdown
  const viewReport = async (report: ForensicReportItem) => {
    setSelectedReport(report);
    try {
      const res = await dfirApi.exportReportMarkdown(report.id);
      setMarkdownDossier(res.markdown);
    } catch {
      setMarkdownDossier('# Error loading markdown export');
    }
  };

  // Run SOAR Sequence
  const handleRunSoarSequence = async () => {
    setIsExecutingSoar(true);
    try {
      const res = await dfirApi.executeEvidenceBeforeAction({
        incidentId: soarIncidentId,
        actionType: soarActionType,
        targetEntity: soarTarget,
      });
      setSoarResult(res);
      queryClient.invalidateQueries({ queryKey: ['evidence-inventory'] });
      queryClient.invalidateQueries({ queryKey: ['dfir-jobs'] });
    } catch (e: unknown) {
      setSoarResult({ success: false, error: String(e) });
    } finally {
      setIsExecutingSoar(false);
    }
  };

  const filteredEvidence = (evidenceList || []).filter((ev) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      ev.id.toLowerCase().includes(q) ||
      ev.sourceIdentity.toLowerCase().includes(q) ||
      ev.sourceType.toLowerCase().includes(q) ||
      ev.summary.toLowerCase().includes(q) ||
      (ev.contentHashSha256 && ev.contentHashSha256.includes(q))
    );
  });

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2.5 bg-cyan-950/70 border border-cyan-800/80 rounded text-cyan-400">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-base font-bold font-mono text-slate-100 uppercase tracking-wide flex items-center gap-2">
              DIGITAL FORENSICS, EVIDENCE INTELLIGENCE & SOAR SUITE
              <span className="text-[10px] px-2 py-0.5 bg-emerald-950/80 border border-emerald-700/80 text-emerald-300 rounded font-bold">
                COMMERCIAL V2.4
              </span>
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Cryptographically verified evidence chain of custody, asynchronous forensic collection, 22-section dossiers, and Evidence-Before-Action SOAR.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            onClick={() => {
              setCaptureKind('FIM');
              setCaptureResult(null);
              setCaptureError(null);
              if (!captureAssetId && availableAssets?.[0]) {
                setCaptureAssetId(availableAssets[0].id || availableAssets[0].hostname);
              }
              setShowCaptureModal(true);
            }}
            className="font-mono text-xs inline-flex items-center gap-1.5"
          >
            <Camera className="w-3.5 h-3.5 text-cyan-400" />
            <span>Capture FIM / Inventory</span>
          </Button>
          <Button
            size="sm"
            onClick={() => setShowNewJobModal(true)}
            className="bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs inline-flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Launch Forensic Job</span>
          </Button>
          <Link
            to="/evidence-graph"
            className="px-3 py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-xs font-mono font-medium transition-all text-slate-200"
          >
            Attack Graph →
          </Link>
        </div>
      </div>

      {/* Live Snapshot / Integrity Verification Feedback Banners */}
      {evidenceIsError && (
        <div className="p-3 bg-red-950/60 border border-red-800/80 rounded-lg font-mono text-xs text-red-200 flex items-center justify-between gap-3">
          <span>
            <strong>Failed to load Evidence Ledger:</strong>{' '}
            {String((evidenceError as any)?.response?.data?.detail || (evidenceError as any)?.message || 'API error')}
          </span>
          <Button variant="secondary" size="xs" onClick={() => refetchEvidence()}>
            Retry
          </Button>
        </div>
      )}

      {captureError && (
        <div className="p-3 bg-red-950/60 border border-red-800/80 rounded-lg font-mono text-xs text-red-200 flex items-center justify-between gap-3">
          <span>
            <strong>Live DFIR Capture Error:</strong> {captureError}
          </span>
          <button onClick={() => setCaptureError(null)} className="text-red-300 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {captureResult && !captureResult.engine_connected && (
        <div className="p-3 bg-amber-950/50 border border-amber-800/80 rounded-lg font-mono text-xs text-amber-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <WifiOff className="w-4 h-4 text-amber-400 flex-shrink-0" />
            <span>
              <strong>CyberShark Engine Offline:</strong>{' '}
              {captureResult.engine_error || 'Unable to acquire live FIM or Inventory snapshot from CyberShark Engine (:55000).'}
            </span>
          </div>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => liveCaptureMutation.mutate()}
            isLoading={liveCaptureMutation.isPending}
            leftIcon={<RefreshCw className="w-3 h-3" />}
          >
            Retry Capture
          </Button>
        </div>
      )}

      {captureResult && captureResult.captured && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-800/70 rounded-lg font-mono text-xs text-emerald-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
            <span>
              <strong>Live Snapshot Sealed:</strong> Evidence{' '}
              <strong>{captureResult.evidence?.id}</strong> captured from endpoint{' '}
              <strong>{captureResult.assetId}</strong> ({captureResult.fileCount ?? 1} records) with SHA-256 chain of custody.
            </span>
          </div>
          {captureResult.evidence?.id && (
            <Link to={`/evidence/${captureResult.evidence.id}`} className="text-cyan-300 hover:underline font-bold">
              Inspect Custody Chain →
            </Link>
          )}
        </div>
      )}

      {verifyBanner && (
        <div
          className={cn(
            'p-3 border rounded-lg font-mono text-xs flex flex-wrap items-center justify-between gap-3',
            verifyBanner.integrity_valid ?? verifyBanner.verified
              ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-200'
              : 'bg-red-950/60 border-red-800/80 text-red-200'
          )}
        >
          <span>
            <strong>Cryptographic Verification ({verifyBanner.evidenceId}):</strong>{' '}
            {verifyBanner.integrity_valid ?? verifyBanner.verified ? 'VALID' : 'HASH MISMATCH DETECTED'} · Expected:{' '}
            {truncateHash(verifyBanner.expectedSha256 || verifyBanner.hash)} · Computed:{' '}
            {truncateHash(verifyBanner.computedSha256 || verifyBanner.hash)}
          </span>
          <button onClick={() => setVerifyBanner(null)} className="hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex items-center gap-1 border-b border-[#1f2d47] pb-1 font-mono text-xs">
        <button
          onClick={() => setActiveTab('EVIDENCE_LEDGER')}
          className={cn(
            'px-3 py-1.5 rounded-t font-semibold transition-all flex items-center gap-2',
            activeTab === 'EVIDENCE_LEDGER'
              ? 'bg-[#15233c] text-cyan-300 border-b-2 border-cyan-400'
              : 'text-slate-400 hover:text-slate-200 hover:bg-[#0c1424]'
          )}
        >
          <FileCheck2 className="w-3.5 h-3.5" />
          <span>Evidence Ledger ({evidenceList?.length || 0})</span>
        </button>

        <button
          onClick={() => setActiveTab('FORENSIC_JOBS')}
          className={cn(
            'px-3 py-1.5 rounded-t font-semibold transition-all flex items-center gap-2',
            activeTab === 'FORENSIC_JOBS'
              ? 'bg-[#15233c] text-cyan-300 border-b-2 border-cyan-400'
              : 'text-slate-400 hover:text-slate-200 hover:bg-[#0c1424]'
          )}
        >
          <Cpu className="w-3.5 h-3.5" />
          <span>Forensic Jobs ({jobsList?.length || 0})</span>
        </button>

        <button
          onClick={() => setActiveTab('FORENSIC_REPORTS')}
          className={cn(
            'px-3 py-1.5 rounded-t font-semibold transition-all flex items-center gap-2',
            activeTab === 'FORENSIC_REPORTS'
              ? 'bg-[#15233c] text-cyan-300 border-b-2 border-cyan-400'
              : 'text-slate-400 hover:text-slate-200 hover:bg-[#0c1424]'
          )}
        >
          <FileText className="w-3.5 h-3.5" />
          <span>Forensic Dossiers ({reportsList?.length || 0})</span>
        </button>

        <button
          onClick={() => setActiveTab('MITRE_COVERAGE')}
          className={cn(
            'px-3 py-1.5 rounded-t font-semibold transition-all flex items-center gap-2',
            activeTab === 'MITRE_COVERAGE'
              ? 'bg-[#15233c] text-cyan-300 border-b-2 border-cyan-400'
              : 'text-slate-400 hover:text-slate-200 hover:bg-[#0c1424]'
          )}
        >
          <Layers className="w-3.5 h-3.5" />
          <span>MITRE Coverage ({mitreCoverage?.coveragePercentage || 0}%)</span>
        </button>

        <button
          onClick={() => setActiveTab('SOAR_SEQUENCE')}
          className={cn(
            'px-3 py-1.5 rounded-t font-semibold transition-all flex items-center gap-2',
            activeTab === 'SOAR_SEQUENCE'
              ? 'bg-[#15233c] text-cyan-300 border-b-2 border-cyan-400'
              : 'text-slate-400 hover:text-slate-200 hover:bg-[#0c1424]'
          )}
        >
          <Activity className="w-3.5 h-3.5 text-amber-400" />
          <span>Evidence-Before-Action SOAR</span>
        </button>
      </div>

      {/* TAB 1: EVIDENCE LEDGER */}
      {activeTab === 'EVIDENCE_LEDGER' && (
        <div className="space-y-4">
          <EvidenceVaultControls />
          <div className="bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs flex items-center justify-between">
            <div className="flex items-center gap-2 max-w-md bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded flex-1">
              <Search className="w-3.5 h-3.5 text-slate-500" />
              <input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search evidence ID, source, hash, classification..."
                className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
              />
            </div>
            <div className="flex items-center gap-3 text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-emerald-400"></span> Verified Cryptographic Seal
              </span>
              <span className="flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5 text-amber-400" /> Legal Hold Active
              </span>
            </div>
          </div>

          <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
            {loadingEvidence ? (
              <LoadingSpinner size="lg" text="Validating cryptographic SHA-256 signatures..." />
            ) : filteredEvidence.length === 0 ? (
              <EmptyState title="No Evidence Records Found" />
            ) : (
              <table className="w-full text-left font-mono text-xs border-collapse">
                <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
                  <tr>
                    <th className="py-2.5 px-3">Evidence ID</th>
                    <th className="py-2.5 px-3">Source Identity</th>
                    <th className="py-2.5 px-3">Source Type</th>
                    <th className="py-2.5 px-3">Trust Score</th>
                    <th className="py-2.5 px-3">Integrity Status</th>
                    <th className="py-2.5 px-3">SHA-256 Hash</th>
                    <th className="py-2.5 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#182235]/60">
                  {filteredEvidence.map((ev) => (
                    <tr key={ev.id} className="soc-table-row transition-colors">
                      <td className="py-2.5 px-3 font-bold text-cyan-300 whitespace-nowrap">
                        <Link to={`/evidence/${ev.id}`} className="hover:underline">
                          {ev.id}
                        </Link>
                      </td>
                      <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap font-sans max-w-[180px] truncate">
                        {ev.sourceIdentity}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className="text-[10px] px-1.5 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded font-semibold">
                          {ev.sourceType}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="flex items-baseline gap-1">
                          <span className="font-bold text-cyan-400">{ev.trustScore}</span>
                          <span className="text-[10px] text-slate-500">/100</span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <IntegrityStatusBadge verified={ev.integrityVerified} />
                      </td>
                      <td className="py-2.5 px-3 text-slate-500 whitespace-nowrap text-[11px]">
                        {truncateHash(ev.contentHashSha256)}
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap flex items-center justify-end gap-1.5">
                        <button
                          onClick={() => verifyMutation.mutate(ev.id)}
                          className="px-2 py-0.5 bg-[#16223b] hover:bg-emerald-700 text-slate-300 hover:text-white rounded text-[10px] border border-[#23334d]"
                          title="Verify SHA-256 Checksum"
                        >
                          Verify Hash
                        </button>
                        <button
                          onClick={() => workingCopyMutation.mutate({ evidenceId: ev.id, objective: 'Analyst triage copy' })}
                          className="px-2 py-0.5 bg-[#16223b] hover:bg-cyan-700 text-slate-300 hover:text-white rounded text-[10px] border border-[#23334d]"
                          title="Create Working Copy for Analysis"
                        >
                          Clone Copy
                        </button>
                        <button
                          onClick={() => legalHoldMutation.mutate({ evidenceId: ev.id, enabled: true })}
                          className="px-2 py-0.5 bg-[#16223b] hover:bg-amber-700 text-slate-300 hover:text-white rounded text-[10px] border border-[#23334d]"
                          title="Apply Legal Hold"
                        >
                          Legal Hold
                        </button>
                        <Link
                          to={`/evidence/${ev.id}`}
                          className="px-2 py-0.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] rounded text-[10px] text-slate-300 inline-flex items-center gap-1"
                        >
                          <span>Inspect</span>
                          <ExternalLink className="w-2.5 h-2.5" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: FORENSIC JOBS */}
      {activeTab === 'FORENSIC_JOBS' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="bg-[#0c121e] border border-[#1f2d47] p-3 rounded-lg">
              <span className="text-[11px] font-mono text-slate-400 uppercase">Active Worker Threads</span>
              <div className="text-xl font-bold font-mono text-cyan-400 mt-1">
                {(jobsList || []).filter((j) => j.status === 'RUNNING').length} Jobs Processing
              </div>
            </div>
            <div className="bg-[#0c121e] border border-[#1f2d47] p-3 rounded-lg">
              <span className="text-[11px] font-mono text-slate-400 uppercase">Completed Extractions</span>
              <div className="text-xl font-bold font-mono text-emerald-400 mt-1">
                {(jobsList || []).filter((j) => j.status === 'COMPLETED').length} Finished
              </div>
            </div>
            <div className="bg-[#0c121e] border border-[#1f2d47] p-3 rounded-lg">
              <span className="text-[11px] font-mono text-slate-400 uppercase">Registered Adapters</span>
              <div className="text-xl font-bold font-mono text-purple-400 mt-1">
                {adaptersList?.length || 6} Verified Engines
              </div>
            </div>
          </div>

          <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto">
            {loadingJobs ? (
              <LoadingSpinner size="lg" text="Loading asynchronous job queues..." />
            ) : (jobsList || []).length === 0 ? (
              <EmptyState title="No Forensic Analysis Jobs Recorded" />
            ) : (
              <table className="w-full text-left font-mono text-xs border-collapse">
                <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
                  <tr>
                    <th className="py-2.5 px-3">Job ID</th>
                    <th className="py-2.5 px-3">Case ID</th>
                    <th className="py-2.5 px-3">Module Type</th>
                    <th className="py-2.5 px-3">Adapter / Engine</th>
                    <th className="py-2.5 px-3">Target Endpoint</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Progress</th>
                    <th className="py-2.5 px-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#182235]/60">
                  {(jobsList || []).map((j) => (
                    <tr key={j.id} className="soc-table-row transition-colors">
                      <td className="py-2.5 px-3 font-bold text-cyan-300">{j.id}</td>
                      <td className="py-2.5 px-3 text-slate-300">{j.caseId}</td>
                      <td className="py-2.5 px-3 text-slate-300">{j.moduleType}</td>
                      <td className="py-2.5 px-3 text-slate-400 text-[11px]">{j.toolAdapter}</td>
                      <td className="py-2.5 px-3 text-slate-300">{j.endpointId || 'N/A'}</td>
                      <td className="py-2.5 px-3">
                        <span
                          className={cn(
                            'text-[10px] px-1.5 py-0.5 rounded font-bold uppercase',
                            j.status === 'COMPLETED'
                              ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-700'
                              : j.status === 'RUNNING'
                              ? 'bg-blue-950/80 text-blue-300 border border-blue-700 animate-pulse'
                              : j.status === 'AWAITING_APPROVAL'
                              ? 'bg-amber-950/80 text-amber-300 border border-amber-700'
                              : 'bg-slate-900 text-slate-400 border border-slate-700'
                          )}
                        >
                          {j.status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 w-36">
                        <div className="flex items-center gap-2">
                          <div className="w-full bg-[#16223b] rounded-full h-1.5 overflow-hidden">
                            <div
                              className="bg-cyan-400 h-1.5 rounded-full transition-all duration-300"
                              style={{ width: `${j.progressPercent || j.progress || 0}%` }}
                            />
                          </div>
                          <span className="text-[10px] text-slate-400">{j.progressPercent || j.progress || 0}%</span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        {j.status === 'AWAITING_APPROVAL' && (
                          <button
                            onClick={() => dfirApi.approveJob(j.id)}
                            className="px-2 py-0.5 bg-amber-600 hover:bg-amber-500 text-white rounded text-[10px]"
                          >
                            Approve
                          </button>
                        )}
                        {j.status === 'RUNNING' && (
                          <button
                            onClick={() => dfirApi.cancelJob(j.id)}
                            className="px-2 py-0.5 bg-rose-900 hover:bg-rose-800 text-rose-200 rounded text-[10px]"
                          >
                            Cancel
                          </button>
                        )}
                        {j.status === 'COMPLETED' && (
                          <span className="text-[10px] text-emerald-400 font-semibold">Done</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: FORENSIC REPORTS (22-SECTION DOSSIERS) */}
      {activeTab === 'FORENSIC_REPORTS' && (
        <div className="space-y-4">
          <div className="bg-[#0c121e] border border-[#1f2d47] p-3 rounded-lg flex items-center justify-between">
            <div>
              <h2 className="text-xs font-mono font-bold text-slate-200 uppercase">
                ISO/IEC 27037 & NIST SP 800-86 Compliant Investigation Dossiers
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Comprehensive 22-section forensic reports with formal epistemic distinction across direct observations, tool interpretations, and analyst verdicts.
              </p>
            </div>
          </div>

          <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto">
            {loadingReports ? (
              <LoadingSpinner size="lg" text="Retrieving forensic report archive..." />
            ) : (reportsList || []).length === 0 ? (
              <EmptyState title="No Forensic Dossiers Generated" />
            ) : (
              <table className="w-full text-left font-mono text-xs border-collapse">
                <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
                  <tr>
                    <th className="py-2.5 px-3">Report ID</th>
                    <th className="py-2.5 px-3">Case ID</th>
                    <th className="py-2.5 px-3">Title</th>
                    <th className="py-2.5 px-3">Lead Analyst</th>
                    <th className="py-2.5 px-3">Standard</th>
                    <th className="py-2.5 px-3">Confidence</th>
                    <th className="py-2.5 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#182235]/60">
                  {(reportsList || []).map((r) => (
                    <tr key={r.id} className="soc-table-row transition-colors">
                      <td className="py-2.5 px-3 font-bold text-cyan-300">{r.id}</td>
                      <td className="py-2.5 px-3 text-slate-300">{r.caseId}</td>
                      <td className="py-2.5 px-3 text-slate-200 font-sans max-w-[240px] truncate">{r.title}</td>
                      <td className="py-2.5 px-3 text-slate-300">{r.leadAnalyst}</td>
                      <td className="py-2.5 px-3 text-[10px] text-emerald-400">ISO/IEC 27037</td>
                      <td className="py-2.5 px-3 text-cyan-400 font-bold">{r.confidenceScore}%</td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        <button
                          onClick={() => viewReport(r)}
                          className="px-2.5 py-1 bg-cyan-900/80 hover:bg-cyan-700 text-cyan-200 hover:text-white rounded text-[11px] border border-cyan-700 inline-flex items-center gap-1"
                        >
                          <Eye className="w-3 h-3" />
                          <span>View 22-Section Dossier</span>
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: MITRE ATT&CK MATRIX & COVERAGE */}
      {activeTab === 'MITRE_COVERAGE' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3 font-mono text-xs">
            <div className="bg-[#0c121e] border border-[#1f2d47] p-3 rounded-lg">
              <span className="text-slate-400">Total Catalog Techniques</span>
              <div className="text-xl font-bold text-slate-100 mt-1">{mitreCoverage?.totalCatalogTechniques || 0}</div>
            </div>
            <div className="bg-[#0c121e] border border-[#1f2d47] p-3 rounded-lg">
              <span className="text-slate-400">Covered Techniques</span>
              <div className="text-xl font-bold text-emerald-400 mt-1">{mitreCoverage?.coveredTechniqueCount || 0}</div>
            </div>
            <div className="bg-[#0c121e] border border-[#1f2d47] p-3 rounded-lg">
              <span className="text-slate-400">Coverage Percentage</span>
              <div className="text-xl font-bold text-cyan-400 mt-1">{mitreCoverage?.coveragePercentage || 0}%</div>
            </div>
            <div className="bg-[#0c121e] border border-[#1f2d47] p-3 rounded-lg">
              <span className="text-slate-400">Identified Visibility Gaps</span>
              <div className="text-xl font-bold text-amber-400 mt-1">{mitreCoverage?.visibilityGaps?.length || 0}</div>
            </div>
          </div>

          <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
            <h3 className="text-xs font-mono font-bold text-slate-200 uppercase mb-3">
              ATT&CK Enterprise v15.1 Visibility Gaps Requiring Detection Coverage
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {(mitreCoverage?.visibilityGaps || []).slice(0, 8).map((gap) => (
                <div key={gap.id} className="bg-[#080d17] border border-[#182235] p-3 rounded font-mono text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-amber-400">{gap.id}</span>
                    <span className="text-[10px] px-1.5 py-0.5 bg-[#141b2a] text-slate-400 rounded">{gap.tactic}</span>
                  </div>
                  <div className="text-slate-200 font-bold mt-1">{gap.name}</div>
                  <div className="text-[11px] text-slate-400 mt-1 line-clamp-2">{gap.description}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: SOAR EVIDENCE-BEFORE-ACTION CONSOLE */}
      {activeTab === 'SOAR_SEQUENCE' && (
        <div className="space-y-4 font-mono text-xs">
          <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
            <h2 className="text-sm font-bold text-amber-300 uppercase flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              12-Step Evidence-Before-Action Autonomous Containment Policy
            </h2>
            <p className="text-slate-400 text-xs mt-1">
              Guarantees volatile memory and socket preservation under cryptographic hash custody prior to high-impact endpoint isolation or host termination.
            </p>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mt-4">
              <div>
                <label className="text-slate-400 block mb-1">Incident ID</label>
                <input
                  value={soarIncidentId}
                  onChange={(e) => setSoarIncidentId(e.target.value)}
                  className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Target Host / IP</label>
                <input
                  value={soarTarget}
                  onChange={(e) => setSoarTarget(e.target.value)}
                  className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Response Action</label>
                <select
                  value={soarActionType}
                  onChange={(e) => setSoarActionType(e.target.value)}
                  className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                >
                  <option value="ISOLATE_ENDPOINT">ISOLATE_ENDPOINT (Network Segmentation)</option>
                  <option value="BLOCK_IP">BLOCK_IP (Perimeter Shunning)</option>
                  <option value="REVOKE_USER_SESSION">REVOKE_USER_SESSION (IAM Invalidation)</option>
                </select>
              </div>
            </div>

            <div className="mt-4 flex items-center gap-3">
              <Button
                onClick={handleRunSoarSequence}
                disabled={isExecutingSoar}
                className="bg-amber-600 hover:bg-amber-500 text-white inline-flex items-center gap-2"
              >
                <ShieldAlert className="w-4 h-4" />
                <span>{isExecutingSoar ? 'Executing 12-Step Protocol...' : 'Execute Policy-Governed Containment'}</span>
              </Button>
            </div>
          </div>

          {/* Sequence Execution Results */}
          {soarResult && (
            <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-bold text-slate-200 uppercase">12-Step Execution Timeline</span>
                <span
                  className={cn(
                    'px-2 py-0.5 rounded text-[10px] font-bold uppercase',
                    soarResult.success
                      ? 'bg-emerald-950 text-emerald-300 border border-emerald-700'
                      : soarResult.awaitingApproval
                      ? 'bg-amber-950 text-amber-300 border border-amber-700'
                      : 'bg-rose-950 text-rose-300 border border-rose-700'
                  )}
                >
                  {soarResult.success ? 'EXECUTED' : soarResult.awaitingApproval ? 'AWAITING L3 APPROVAL' : 'FAILED'}
                </span>
              </div>

              {Array.isArray(soarResult.steps) && (
                <div className="space-y-1.5 mt-2">
                  {(soarResult.steps as Array<{ step: number; name: string; status?: string }>).map((step, idx) => (
                    <div
                      key={idx}
                      className="flex items-center justify-between p-2 bg-[#080d17] border border-[#182235] rounded"
                    >
                      <div className="flex items-center gap-2">
                        <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400" />
                        <span className="text-slate-400">Step {step.step}:</span>
                        <span className="text-slate-200 font-semibold">{step.name}</span>
                      </div>
                      <span className="text-[10px] text-emerald-400 font-bold">{step.status || 'VERIFIED'}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Modal: View 22-Section Forensic Dossier */}
      {selectedReport && markdownDossier && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0b101b] border border-[#1f2d47] rounded-lg max-w-4xl w-full max-h-[85vh] flex flex-col shadow-2xl">
            <div className="flex items-center justify-between p-4 border-b border-[#1f2d47]">
              <div>
                <h3 className="font-mono text-sm font-bold text-slate-100 flex items-center gap-2">
                  <FileText className="w-4 h-4 text-cyan-400" />
                  {selectedReport.title}
                </h3>
                <span className="text-[10px] font-mono text-slate-400">Case ID: {selectedReport.caseId} | ISO/IEC 27037 Standard</span>
              </div>
              <button
                onClick={() => {
                  setSelectedReport(null);
                  setMarkdownDossier(null);
                }}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-4 overflow-y-auto flex-1 font-mono text-xs text-slate-300 space-y-2 whitespace-pre-wrap leading-relaxed bg-[#060a12]">
              {markdownDossier}
            </div>

            <div className="p-3 border-t border-[#1f2d47] flex items-center justify-between bg-[#0c121e]">
              <span className="text-[11px] font-mono text-slate-400">Status: {selectedReport.status}</span>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  onClick={() => {
                    const blob = new Blob([markdownDossier], { type: 'text/markdown' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `${selectedReport.id}-dossier.md`;
                    a.click();
                  }}
                  className="bg-cyan-700 hover:bg-cyan-600 text-white font-mono text-xs inline-flex items-center gap-1"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download Markdown</span>
                </Button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Launch New Forensic Job */}
      {showNewJobModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0b101b] border border-[#1f2d47] rounded-lg max-w-lg w-full p-4 shadow-2xl space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-[#1f2d47] pb-3">
              <h3 className="font-bold text-sm text-slate-100 flex items-center gap-2">
                <Play className="w-4 h-4 text-cyan-400" />
                Launch Live Forensic Job
              </h3>
              <button onClick={() => setShowNewJobModal(false)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <label className="text-slate-400 block mb-1">Forensic Engine Adapter</label>
                <select
                  value={newJobAdapter}
                  onChange={(e) => {
                    setNewJobAdapter(e.target.value);
                    if (e.target.value.includes('MEMORY')) setNewJobModule('MEMORY_FORENSICS');
                    else if (e.target.value.includes('DISK')) setNewJobModule('DISK_FILE_FORENSICS');
                    else if (e.target.value.includes('NETWORK')) setNewJobModule('NETWORK_FORENSICS');
                    else if (e.target.value.includes('MALWARE')) setNewJobModule('MALWARE_ANALYSIS');
                    else if (e.target.value.includes('TIMELINE')) setNewJobModule('TIMELINE_RECONSTRUCTION');
                    else setNewJobModule('ENDPOINT_COLLECTION');
                  }}
                  className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                >
                  <option value="CYBERSHARK_ENDPOINT_COLLECTOR">CyberShark Endpoint Forensic Collector</option>
                  <option value="CYBERSHARK_MEMORY_ANALYZER">CyberShark Volatile Memory Forensics Engine</option>
                  <option value="CYBERSHARK_DISK_ANALYZER">CyberShark Disk and Artifact Forensics Engine</option>
                  <option value="CYBERSHARK_NETWORK_ANALYZER">CyberShark Network Packet & Flow Forensics Engine</option>
                  <option value="CYBERSHARK_MALWARE_ANALYZER">CyberShark Static Malware & IOC Engine</option>
                  <option value="CYBERSHARK_TIMELINE_RECONSTRUCTOR">CyberShark Forensic Timeline Reconstruction Engine</option>
                </select>
              </div>

              <div>
                <label className="text-slate-400 block mb-1">Target Endpoint / Workstation</label>
                <input
                  value={newJobEndpoint}
                  onChange={(e) => setNewJobEndpoint(e.target.value)}
                  className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                />
              </div>

              <div>
                <label className="text-slate-400 block mb-1">Associated Case / Incident ID</label>
                <input
                  value={newJobCaseId}
                  onChange={(e) => setNewJobCaseId(e.target.value)}
                  className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-[#1f2d47] pt-3">
              <Button size="sm" variant="ghost" onClick={() => setShowNewJobModal(false)}>
                Cancel
              </Button>
              <Button
                size="sm"
                onClick={() => launchJobMutation.mutate()}
                disabled={launchJobMutation.isPending}
                className="bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs"
              >
                {launchJobMutation.isPending ? 'Dispatching...' : 'Dispatch Job'}
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Capture Live FIM or Endpoint Inventory Snapshot */}
      {showCaptureModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0b101b] border border-[#1f2d47] rounded-lg max-w-lg w-full p-4 shadow-2xl space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-[#1f2d47] pb-3">
              <h3 className="font-bold text-sm text-slate-100 flex items-center gap-2">
                {captureKind === 'FIM' ? (
                  <Camera className="w-4 h-4 text-cyan-400" />
                ) : (
                  <HardDrive className="w-4 h-4 text-cyan-400" />
                )}
                Acquire Live Endpoint DFIR Snapshot
              </h3>
              <button onClick={() => setShowCaptureModal(false)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setCaptureKind('FIM')}
                className={cn(
                  'p-2 rounded border text-left transition-colors',
                  captureKind === 'FIM'
                    ? 'bg-cyan-950/60 border-cyan-500 text-cyan-200 font-bold'
                    : 'bg-[#080d17] border-[#1f2d47] text-slate-400 hover:text-slate-200'
                )}
              >
                <div>FIM Snapshot</div>
                <div className="text-[10px] font-sans text-slate-400">Live Syscheck file integrity state</div>
              </button>
              <button
                type="button"
                onClick={() => setCaptureKind('INVENTORY')}
                className={cn(
                  'p-2 rounded border text-left transition-colors',
                  captureKind === 'INVENTORY'
                    ? 'bg-cyan-950/60 border-cyan-500 text-cyan-200 font-bold'
                    : 'bg-[#080d17] border-[#1f2d47] text-slate-400 hover:text-slate-200'
                )}
              >
                <div>Inventory Snapshot</div>
                <div className="text-[10px] font-sans text-slate-400">Processes, open ports & packages</div>
              </button>
            </div>

            <div className="space-y-3">
              {availableAssets && availableAssets.length > 0 && (
                <div>
                  <label className="text-slate-400 block mb-1">Select Managed Endpoint</label>
                  <select
                    value={captureAssetId}
                    onChange={(e) => setCaptureAssetId(e.target.value)}
                    className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                  >
                    <option value="">-- Enter manual Asset / Agent ID below --</option>
                    {availableAssets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.hostname} ({a.id} · {a.ip})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div>
                <label className="text-slate-400 block mb-1">Target Asset or Agent ID *</label>
                <input
                  value={captureAssetId}
                  onChange={(e) => setCaptureAssetId(e.target.value)}
                  placeholder="e.g. AST-001 or 001"
                  className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                />
              </div>

              <div>
                <label className="text-slate-400 block mb-1">Link Incident ID (Optional)</label>
                <input
                  value={captureIncidentId}
                  onChange={(e) => setCaptureIncidentId(e.target.value)}
                  placeholder="e.g. INC-00124"
                  className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                />
              </div>

              {captureKind === 'FIM' && (
                <div>
                  <label className="text-slate-400 block mb-1">Path / Filename Filter (Optional)</label>
                  <input
                    value={captureSearchFilter}
                    onChange={(e) => setCaptureSearchFilter(e.target.value)}
                    placeholder="e.g. /etc/passwd or cmd.exe"
                    className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200"
                  />
                </div>
              )}
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-[#1f2d47] pt-3">
              <Button size="sm" variant="ghost" onClick={() => setShowCaptureModal(false)}>
                Close
              </Button>
              <Button
                size="sm"
                isLoading={liveCaptureMutation.isPending}
                onClick={() => {
                  liveCaptureMutation.mutate(undefined, {
                    onSettled: () => setShowCaptureModal(false),
                  });
                }}
                className="bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs"
              >
                Acquire Live Snapshot
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
