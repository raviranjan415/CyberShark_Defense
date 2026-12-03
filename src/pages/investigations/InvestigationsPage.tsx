import React, { useState, useEffect } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { apiClient, USE_MOCK_API } from '../../services/api/client';
import { incidentsApi } from '../../services/api/incidents';
import {
  investigationInventoryReportApi,
  collaborationApi,
  canUserAllowReportLevel,
  RequiredReportLevel,
  InvestigationInventoryReport,
} from '../../services/api/collaboration';
import { useAuthStore } from '../../store/authStore';
import { Modal } from '../../components/ui/Modal';
import { ShareArtifactModal } from '../../components/collaboration/ShareArtifactModal';
import {
  Share2,
  Plus,
  Clock,
  AlertCircle,
  FileCheck2,
  Download,
  Send,
  MessageSquare,
  Layers,
  RefreshCw,
  Sparkles,
  ShieldCheck,
  CheckCircle2,
  XCircle,
  Eye,
  FileText,
  FileJson,
  FileCode2,
  Copy,
  Check,
  Server,
  History,
  Lock,
} from 'lucide-react';

const REPORT_LEVEL_OPTIONS: Array<{ value: RequiredReportLevel; label: string }> = [
  { value: 'L1_ANALYST', label: 'L1 Analyst' },
  { value: 'L2_ANALYST', label: 'L2 Analyst' },
  { value: 'L3_ANALYST', label: 'L3 Analyst / SOC Lead' },
  { value: 'SOC_MANAGER', label: 'SOC Manager' },
];

const triggerBlobDownload = (blob: Blob, filename: string) => {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
};

export const InvestigationsPage: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { user } = useAuthStore();
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [activeInv, setActiveInv] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [newNote, setNewNote] = useState('');
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newPriority, setNewPriority] = useState('HIGH');
  const [selectedIncidentId, setSelectedIncidentId] = useState('');

  // Level-gated AI Inventory & History Reports state
  const [reports, setReports] = useState<InvestigationInventoryReport[]>([]);
  const [reportsLoading, setReportsLoading] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);
  const [reportActionBusyId, setReportActionBusyId] = useState<string | null>(null);
  const [reqLevel, setReqLevel] = useState<RequiredReportLevel>('L2_ANALYST');
  const [reqHistoryDays, setReqHistoryDays] = useState<number>(30);
  const [reqTitle, setReqTitle] = useState('');
  const [reqAllowanceNote, setReqAllowanceNote] = useState('');
  const [reqSubmitting, setReqSubmitting] = useState(false);
  const [rejectTargetId, setRejectTargetId] = useState<string | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [readerReport, setReaderReport] = useState<InvestigationInventoryReport | null>(null);
  const [readerLoading, setReaderLoading] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [shareReportTarget, setShareReportTarget] = useState<InvestigationInventoryReport | null>(null);
  const [warRoomBusy, setWarRoomBusy] = useState(false);

  const fetchReports = async (investigationId: string) => {
    if (USE_MOCK_API) {
      setReports([]);
      return;
    }
    setReportsLoading(true);
    setReportError(null);
    try {
      const list = await investigationInventoryReportApi.listReports(investigationId);
      setReports(list);
    } catch (e: any) {
      setReportError(String(e?.response?.data?.detail || e?.message || 'Failed to load AI inventory reports'));
    } finally {
      setReportsLoading(false);
    }
  };

  const loadInvestigationDetails = async (id: string) => {
    try {
      const res = await apiClient.get(`/investigations/${id}`);
      setActiveInv(res.data);
      setErrorMsg(null);
      setRejectTargetId(null);
      setRejectReason('');
      await fetchReports(id);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to load investigation details'));
    }
  };

  const fetchInvestigations = async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [invRes, incList] = await Promise.all([
        apiClient.get('/investigations'),
        incidentsApi.getIncidents().catch(() => []),
      ]);
      setInvestigations(invRes.data || []);
      setIncidents(incList || []);
      const requestedId = searchParams.get('id');
      if (requestedId) {
        await loadInvestigationDetails(requestedId);
      } else if (invRes.data?.length > 0 && !activeInv) {
        await loadInvestigationDetails(invRes.data[0].id);
      }
    } catch (e: any) {
      setErrorMsg(
        String(
          e?.response?.data?.detail ||
            e?.message ||
            (USE_MOCK_API ? 'Demo load failed' : 'Failed to load investigations from backend API')
        )
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchInvestigations();
  }, []);

  const handleCreate = async () => {
    if (!newTitle.trim()) return;
    try {
      const res = await apiClient.post('/investigations', {
        title: newTitle.trim(),
        priority: newPriority,
        incidentIds: selectedIncidentId ? [selectedIncidentId] : [],
      });
      setCreateModalOpen(false);
      setNewTitle('');
      setSelectedIncidentId('');
      await fetchInvestigations();
      await loadInvestigationDetails(res.data.id);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to create investigation workspace'));
    }
  };

  const handleAddNote = async () => {
    if (!newNote.trim() || !activeInv) return;
    try {
      await apiClient.post(`/investigations/${activeInv.id}/notes`, { note: newNote.trim() });
      setNewNote('');
      await loadInvestigationDetails(activeInv.id);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to append analyst note'));
    }
  };

  const handleExportPackage = async () => {
    if (!activeInv) return;
    try {
      const res = await apiClient.get(`/investigations/${activeInv.id}/export-package`, {
        responseType: 'blob',
      });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${activeInv.id}-forensic-package.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to export forensic package'));
    }
  };

  const handleOpenWarRoom = async () => {
    if (!activeInv || USE_MOCK_API) return;
    setWarRoomBusy(true);
    setReportError(null);
    try {
      const ch = await collaborationApi.createOrOpenChannel({
        channel_type: 'INVESTIGATION',
        investigation_id: activeInv.id,
        incident_id: activeInv.incidentIds?.[0] || undefined,
        name: `${activeInv.id} — ${(activeInv.title || 'War Room').slice(0, 40)}`,
      });
      navigate(`/soc-chat?channel=${encodeURIComponent(ch.id)}`);
    } catch (e: any) {
      setReportError(String(e?.response?.data?.detail || e?.message || 'Failed to open investigation war room'));
    } finally {
      setWarRoomBusy(false);
    }
  };

  const handleRequestReport = async (allowNow: boolean) => {
    if (!activeInv) return;
    setReqSubmitting(true);
    setReportError(null);
    try {
      await investigationInventoryReportApi.requestReport(activeInv.id, {
        required_level: reqLevel,
        history_window_days: reqHistoryDays,
        allow_now: allowNow,
        title: reqTitle.trim() || undefined,
        incident_id: activeInv.incidentIds?.[0] || undefined,
        allowance_note: reqAllowanceNote.trim() || undefined,
      });
      setReqTitle('');
      setReqAllowanceNote('');
      await fetchReports(activeInv.id);
    } catch (e: any) {
      const statusCode = e?.response?.status;
      const detail = e?.response?.data?.detail || e?.message || 'Failed to request AI inventory report';
      setReportError(statusCode === 403 ? `Requires ${reqLevel} authorization: ${detail}` : String(detail));
    } finally {
      setReqSubmitting(false);
    }
  };

  const handleAllowReport = async (rep: InvestigationInventoryReport) => {
    if (!activeInv) return;
    setReportActionBusyId(rep.id);
    setReportError(null);
    try {
      const updated = await investigationInventoryReportApi.allowAndGenerate(activeInv.id, rep.id);
      setReports((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      if (readerReport?.id === updated.id) setReaderReport(updated);
    } catch (e: any) {
      const statusCode = e?.response?.status;
      const detail = e?.response?.data?.detail || e?.message || 'Failed to allow & generate report';
      setReportError(
        statusCode === 403 ? `Requires ${rep.requiredLevel} authorization (${detail})` : String(detail)
      );
    } finally {
      setReportActionBusyId(null);
    }
  };

  const handleRejectReport = async (rep: InvestigationInventoryReport) => {
    if (!activeInv || !rejectReason.trim()) return;
    setReportActionBusyId(rep.id);
    setReportError(null);
    try {
      const updated = await investigationInventoryReportApi.rejectReport(
        activeInv.id,
        rep.id,
        rejectReason.trim()
      );
      setReports((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      setRejectTargetId(null);
      setRejectReason('');
    } catch (e: any) {
      setReportError(String(e?.response?.data?.detail || e?.message || 'Failed to reject report request'));
    } finally {
      setReportActionBusyId(null);
    }
  };

  const handleOpenReader = async (rep: InvestigationInventoryReport) => {
    if (!activeInv) return;
    setReaderReport(rep);
    if (rep.reportMarkdown && rep.inventorySnapshot && rep.historySummary) return;
    setReaderLoading(true);
    try {
      const full = await investigationInventoryReportApi.getReport(activeInv.id, rep.id);
      setReaderReport(full);
    } catch (e: any) {
      setReportError(String(e?.response?.data?.detail || e?.message || 'Failed to load full report contents'));
    } finally {
      setReaderLoading(false);
    }
  };

  const handleExportReport = async (rep: InvestigationInventoryReport, format: 'pdf' | 'json' | 'md') => {
    if (!activeInv) return;
    setReportActionBusyId(rep.id);
    setReportError(null);
    try {
      const { blob, filename } = await investigationInventoryReportApi.exportReportBlob(
        activeInv.id,
        rep.id,
        format
      );
      triggerBlobDownload(blob, filename);
    } catch (e: any) {
      setReportError(String(e?.response?.data?.detail || e?.message || `Failed to export ${format.toUpperCase()}`));
    } finally {
      setReportActionBusyId(null);
    }
  };

  const handleCopySha = (sha?: string) => {
    if (!sha || !navigator?.clipboard) return;
    navigator.clipboard.writeText(sha);
    setCopiedSha(true);
    setTimeout(() => setCopiedSha(false), 1800);
  };

  const callerCanAllowReq = canUserAllowReportLevel(user?.role, reqLevel);

  const linkedIncidents = activeInv?.incidents || [];
  const linkedEvidence = activeInv?.evidence || [];
  const graphNodes: Array<any> = activeInv?.entityGraph?.nodes || [];

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <Share2 className="w-5 h-5 text-cyan-400" />
              INVESTIGATIONS WORKSPACE
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 border border-cyan-800 text-cyan-300">
              SOC COLLABORATION
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Unified incident triage, correlated DFIR entity graphs, chronological evidence timelines, and cryptographic dossier export.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchInvestigations}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-[#0c1220] hover:bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded text-xs transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Sync</span>
          </button>
          <button
            onClick={() => setCreateModalOpen(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-bold transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>New Investigation</span>
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg text-xs text-red-200 flex items-center justify-between gap-3">
          <span className="flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-red-400" />
            {errorMsg}
          </span>
          <button onClick={fetchInvestigations} className="underline text-red-300 hover:text-white">
            Retry
          </button>
        </div>
      )}

      {/* Main Workspace Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Investigation Workspaces List */}
        <div className="lg:col-span-4 bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2 text-xs">
            <span className="font-bold text-slate-300">ACTIVE WORKSPACES</span>
            <span className="text-[10px] text-slate-500">{investigations.length} cases</span>
          </div>

          <div className="space-y-1.5 max-h-[75vh] overflow-y-auto no-scrollbar">
            {investigations.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                0 investigation workspaces recorded yet.
              </div>
            ) : (
              investigations.map((inv) => (
                <div
                  key={inv.id}
                  onClick={() => loadInvestigationDetails(inv.id)}
                  className={`p-2.5 rounded border cursor-pointer transition-all ${
                    activeInv?.id === inv.id
                      ? 'bg-[#121b2f] border-cyan-600/80 shadow-sm'
                      : 'bg-[#070b14] border-[#16223b] hover:bg-[#0e1626]'
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px] mb-1">
                    <span className="font-bold text-cyan-300">{inv.id}</span>
                    <span
                      className={`px-1.5 py-0.2 rounded text-[9px] uppercase font-bold ${
                        inv.priority === 'HIGH' || inv.priority === 'CRITICAL'
                          ? 'bg-red-950 text-red-300 border border-red-800'
                          : 'bg-amber-950 text-amber-300 border border-amber-800'
                      }`}
                    >
                      {inv.priority}
                    </span>
                  </div>
                  <div className="text-xs text-slate-200 font-semibold truncate">{inv.title}</div>
                  <div className="flex items-center justify-between text-[10px] text-slate-500 mt-2">
                    <span>Analyst: {inv.assignedAnalyst}</span>
                    <span className="text-cyan-400">{inv.status}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Right: Selected Investigation Deep Workspace */}
        {activeInv ? (
          <div className="lg:col-span-8 space-y-3">
            <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#182235] pb-2.5">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-cyan-400">{activeInv.id}</span>
                    <span className="px-2 py-0.2 rounded text-[10px] bg-red-950 text-red-300 border border-red-800 font-bold uppercase">
                      {activeInv.priority}
                    </span>
                    <span className="text-xs text-emerald-400 font-bold">{activeInv.status}</span>
                  </div>
                  <h2 className="text-sm font-bold text-white mt-1">{activeInv.title}</h2>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    onClick={handleOpenWarRoom}
                    disabled={USE_MOCK_API || warRoomBusy}
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-[#121b2f] hover:bg-emerald-950/70 border border-[#1e2d47] rounded text-xs text-emerald-300 hover:text-white transition-colors disabled:opacity-50"
                  >
                    <MessageSquare className="w-3.5 h-3.5" />
                    <span>{warRoomBusy ? 'Opening...' : 'Open Investigation War Room'}</span>
                  </button>
                  <Link
                    to={`/evidence-graph?caseId=${encodeURIComponent(activeInv.id)}`}
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-[#121b2f] hover:bg-indigo-600/80 border border-[#1e2d47] rounded text-xs text-indigo-300 hover:text-white transition-colors"
                  >
                    <Layers className="w-3.5 h-3.5" />
                    <span>Open Attack Graph</span>
                  </Link>
                  <button
                    onClick={handleExportPackage}
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-[#121b2f] hover:bg-cyan-950 hover:text-cyan-300 border border-[#1e2d47] rounded text-xs text-slate-200 transition-colors"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Export Forensic Package</span>
                  </button>
                </div>
              </div>

              {/* Linked Correlated Entities & Incidents */}
              <div className="bg-[#070b14] border border-[#16223b] rounded p-3 space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span className="font-bold flex items-center gap-1.5 text-cyan-300">
                    <Layers className="w-3.5 h-3.5" />
                    CORRELATED INCIDENTS & GRAPH ENTITIES
                  </span>
                  <span className="text-[10px]">
                    {linkedIncidents.length} incidents · {graphNodes.length} graph nodes
                  </span>
                </div>

                {linkedIncidents.length === 0 && graphNodes.length === 0 ? (
                  <div className="p-3 bg-[#050811] rounded border border-[#121b2f] text-xs text-slate-500">
                    No correlated entities attached to this workspace yet.
                  </div>
                ) : (
                  <div className="p-3 bg-[#050811] rounded border border-[#121b2f] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 text-xs">
                    {linkedIncidents.map((inc: any) => (
                      <Link
                        key={inc.id}
                        to={`/incidents/${inc.id}`}
                        className="p-2 bg-[#0c1220] border border-red-800/60 hover:border-cyan-500 rounded block"
                      >
                        <span className="text-[9px] text-slate-500 block">INCIDENT ({inc.severity})</span>
                        <span className="font-bold text-cyan-300 block truncate">{inc.id}</span>
                        <span className="text-[10px] text-slate-400 block truncate">{inc.title}</span>
                      </Link>
                    ))}
                    {graphNodes.map((n: any) => (
                      <div key={n.id} className="p-2 bg-[#0c1220] border border-[#1e2d47] rounded">
                        <span className="text-[9px] text-slate-500 block uppercase">{n.type || 'Entity'}</span>
                        <span className="font-bold text-slate-100 block truncate">{n.label || n.id}</span>
                        {n.subLabel && <span className="text-[10px] text-cyan-400 block truncate">{n.subLabel}</span>}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Forensic Timeline */}
              <div className="space-y-2">
                <span className="text-xs font-bold text-slate-300 flex items-center gap-1.5">
                  <Clock className="w-3.5 h-3.5 text-cyan-400" />
                  CHRONOLOGICAL FORENSIC TIMELINE
                </span>
                <div className="space-y-1.5 text-xs">
                  {(activeInv.timeline || []).length === 0 ? (
                    <div className="text-slate-500">No timeline entries recorded yet.</div>
                  ) : (
                    activeInv.timeline.map((t: any, idx: number) => (
                      <div
                        key={idx}
                        className="p-2 rounded bg-[#070b14] border border-[#16223b] flex items-start gap-2.5"
                      >
                        <span className="text-[10px] text-cyan-400 whitespace-nowrap">{t.time || t.timestamp}</span>
                        <span className="px-1.5 py-0.2 rounded text-[9px] bg-red-950 text-red-300 border border-red-900 uppercase">
                          {t.stage}
                        </span>
                        <span className="text-slate-300">{t.event || t.description}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Linked Evidence Items */}
              <div className="space-y-2">
                <span className="text-xs font-bold text-slate-300 flex items-center gap-1.5">
                  <FileCheck2 className="w-3.5 h-3.5 text-emerald-400" />
                  EVIDENCE REPOSITORY & INTEGRITY CHAIN ({linkedEvidence.length})
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                  {linkedEvidence.map((ev: any) => (
                    <Link
                      key={ev.id}
                      to={`/evidence/${ev.id}`}
                      className="p-2.5 rounded bg-[#070b14] border border-[#16223b] hover:border-cyan-600 space-y-1 block"
                    >
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="font-bold text-slate-200">{ev.id}</span>
                        <span className="text-emerald-400 font-bold">Trust: {ev.trustScore}%</span>
                      </div>
                      <div className="text-[10px] text-slate-400 truncate">{ev.summary}</div>
                      <div className="text-[9px] text-slate-500 truncate font-mono">
                        SHA-256: {ev.contentHashSha256}
                      </div>
                    </Link>
                  ))}
                </div>
              </div>

              {/* Analyst Notes Log & Submission */}
              <div className="space-y-2 pt-2 border-t border-[#182235]">
                <span className="text-xs font-bold text-slate-300 flex items-center gap-1.5">
                  <MessageSquare className="w-3.5 h-3.5 text-cyan-400" />
                  ANALYST INVESTIGATION NOTES
                </span>

                <div className="space-y-1.5 max-h-40 overflow-y-auto no-scrollbar">
                  {activeInv.notes?.map((n: any, idx: number) => (
                    <div key={idx} className="p-2 rounded bg-[#070b14] border border-[#16223b] text-xs">
                      <div className="flex items-center justify-between text-[10px] text-slate-400 mb-0.5">
                        <span className="font-bold text-cyan-300">{n.author}</span>
                        <span>{n.timestamp}</span>
                      </div>
                      <div className="text-slate-200">{n.note}</div>
                    </div>
                  ))}
                </div>

                <div className="flex gap-2 pt-1">
                  <input
                    type="text"
                    value={newNote}
                    onChange={(e) => setNewNote(e.target.value)}
                    placeholder="Add forensic finding or containment update..."
                    className="flex-1 bg-[#060a12] border border-[#1e2d47] rounded px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    onKeyDown={(e) => e.key === 'Enter' && handleAddNote()}
                  />
                  <button
                    onClick={handleAddNote}
                    className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-bold flex items-center gap-1 transition-colors"
                  >
                    <Send className="w-3 h-3" />
                    <span>Post</span>
                  </button>
                </div>
              </div>
            </div>

            {/* Level-Gated AI Inventory & History Reports Panel */}
            <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#182235] pb-2.5">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-purple-400" />
                  <div>
                    <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                      AI Inventory & History Reports (Level-Gated)
                    </h3>
                    <p className="text-[10px] text-slate-400">
                      Generates grounded endpoint/forwarder snapshots & historical correlation only after tier authorization.
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded bg-[#121b2f] border border-[#1e2d47] text-[10px] text-cyan-300 font-bold">
                    Your Role: {user?.role || 'L1_ANALYST'}
                  </span>
                  <button
                    onClick={() => fetchReports(activeInv.id)}
                    disabled={reportsLoading || USE_MOCK_API}
                    className="p-1.5 rounded bg-[#121b2f] border border-[#1e2d47] text-slate-400 hover:text-cyan-300 transition-colors disabled:opacity-50"
                    title="Refresh reports"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${reportsLoading ? 'animate-spin' : ''}`} />
                  </button>
                </div>
              </div>

              {USE_MOCK_API && (
                <div className="p-2.5 rounded bg-amber-950/30 border border-amber-800/50 text-[11px] text-amber-300">
                  Demo Mode is active. Connect to live CyberShark backend to request and authorize AI Inventory & History Reports.
                </div>
              )}

              {reportError && (
                <div className="p-2.5 rounded bg-red-950/40 border border-red-800/70 text-[11px] text-red-300 flex items-center gap-2">
                  <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                  <span>{reportError}</span>
                </div>
              )}

              {/* Request New Level-Gated Report Form */}
              <div className="p-3 rounded bg-[#070b14] border border-[#16223b] space-y-2.5">
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">Required Tier Level:</label>
                    <select
                      value={reqLevel}
                      onChange={(e) => setReqLevel(e.target.value as RequiredReportLevel)}
                      className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1.5 text-xs text-slate-100"
                    >
                      {REPORT_LEVEL_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label} ({opt.value})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">History Window:</label>
                    <select
                      value={reqHistoryDays}
                      onChange={(e) => setReqHistoryDays(Number(e.target.value))}
                      className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1.5 text-xs text-slate-100"
                    >
                      <option value={7}>Last 7 Days</option>
                      <option value={30}>Last 30 Days</option>
                      <option value={90}>Last 90 Days</option>
                      <option value={365}>Last 365 Days</option>
                    </select>
                  </div>
                  <div className="sm:col-span-2">
                    <label className="text-[10px] text-slate-400 block mb-1">Custom Report Title (Optional):</label>
                    <input
                      type="text"
                      value={reqTitle}
                      onChange={(e) => setReqTitle(e.target.value)}
                      placeholder={`e.g. ${activeInv.id} Endpoint Inventory & Lateral History`}
                      className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                </div>

                {callerCanAllowReq && (
                  <div>
                    <input
                      type="text"
                      value={reqAllowanceNote}
                      onChange={(e) => setReqAllowanceNote(e.target.value)}
                      placeholder="Optional allowance justification note for audit chain..."
                      className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                )}

                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-1">
                  <div className="text-[10px]">
                    {callerCanAllowReq ? (
                      <span className="text-emerald-400 flex items-center gap-1">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        <span>Authorized to approve {reqLevel} — immediate generation available</span>
                      </span>
                    ) : (
                      <span className="text-amber-300 flex items-center gap-1">
                        <Lock className="w-3.5 h-3.5" />
                        <span>Requires {reqLevel} authorization to generate — submit for tier approval</span>
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleRequestReport(false)}
                      disabled={USE_MOCK_API || reqSubmitting}
                      className="px-2.5 py-1.5 bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-slate-200 rounded text-[11px] font-bold transition-colors disabled:opacity-50"
                    >
                      Submit Request (Pending Approval)
                    </button>
                    {callerCanAllowReq && (
                      <button
                        onClick={() => handleRequestReport(true)}
                        disabled={USE_MOCK_API || reqSubmitting}
                        className="px-3 py-1.5 bg-purple-600 hover:bg-purple-500 text-white rounded text-[11px] font-bold flex items-center gap-1.5 transition-colors disabled:opacity-50"
                      >
                        <Sparkles className="w-3.5 h-3.5" />
                        <span>{reqSubmitting ? 'Generating...' : 'Allow & Generate Now'}</span>
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {/* Reports Queue & History */}
              <div className="space-y-2">
                {reportsLoading && reports.length === 0 ? (
                  <div className="text-[11px] text-slate-400 p-3 text-center">Loading AI inventory reports...</div>
                ) : reports.length === 0 ? (
                  <div className="text-[11px] text-slate-500 p-4 text-center bg-[#070b14] border border-[#16223b] rounded">
                    0 AI Inventory & History Reports requested for {activeInv.id} yet.
                  </div>
                ) : (
                  reports.map((rep) => {
                    const userCanAllow = canUserAllowReportLevel(user?.role, rep.requiredLevel);
                    const isBusy = reportActionBusyId === rep.id;
                    const statusStyle =
                      rep.status === 'GENERATED'
                        ? 'bg-emerald-950/60 text-emerald-300 border-emerald-700/70'
                        : rep.status === 'PENDING_ALLOWANCE'
                        ? 'bg-amber-950/60 text-amber-300 border-amber-700/70'
                        : rep.status === 'REJECTED'
                        ? 'bg-red-950/60 text-red-300 border-red-700/70'
                        : 'bg-cyan-950/60 text-cyan-300 border-cyan-700/70';

                    return (
                      <div
                        key={rep.id}
                        className="p-2.5 rounded bg-[#070b14] border border-[#16223b] space-y-2"
                      >
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-[11px] font-bold text-cyan-300">{rep.id}</span>
                            <span className={`px-1.5 py-0.5 rounded border text-[9px] font-bold uppercase ${statusStyle}`}>
                              {rep.status.replace('_', ' ')}
                            </span>
                            <span className="px-1.5 py-0.5 rounded bg-purple-950/60 border border-purple-700/60 text-purple-300 text-[9px] font-bold">
                              Level: {rep.requiredLevel}
                            </span>
                            <span className="text-[10px] text-slate-400">{rep.historyWindowDays}d history</span>
                          </div>
                          <span className="text-[10px] text-slate-500">
                            Requested by {rep.requestedBy} ({rep.requestedByRole})
                          </span>
                        </div>

                        <div className="text-xs font-semibold text-slate-100">{rep.title}</div>

                        {rep.status === 'GENERATED' && (
                          <div className="flex flex-wrap items-center gap-3 text-[10px] text-slate-400">
                            <span className="text-purple-300">AI: {rep.aiProviderUsed || 'Deterministic'}</span>
                            <span>Assets: {rep.inventorySnapshot?.assetsCount ?? 0}</span>
                            <span>Forwarders: {rep.inventorySnapshot?.forwardersCount ?? 0}</span>
                            <span>
                              Correlated Incidents: {rep.historySummary?.correlatedHistoricalIncidentCount ?? 0}
                            </span>
                            {rep.reportSha256 && (
                              <span className="font-mono text-slate-500">
                                SHA-256: {rep.reportSha256.slice(0, 14)}...
                              </span>
                            )}
                          </div>
                        )}

                        {rep.allowanceNote && (
                          <div className="text-[10px] text-slate-400 italic">
                            Decision Note ({rep.allowedBy || rep.allowedByRole}): {rep.allowanceNote}
                          </div>
                        )}

                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          {rep.status === 'PENDING_ALLOWANCE' && (
                            <>
                              {userCanAllow ? (
                                <>
                                  <button
                                    onClick={() => handleAllowReport(rep)}
                                    disabled={isBusy}
                                    className="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[11px] font-bold flex items-center gap-1 transition-colors disabled:opacity-50"
                                  >
                                    <CheckCircle2 className="w-3 h-3" />
                                    <span>{isBusy ? 'Generating...' : 'Allow & Generate AI Report'}</span>
                                  </button>
                                  <button
                                    onClick={() => {
                                      setRejectTargetId(rejectTargetId === rep.id ? null : rep.id);
                                      setRejectReason('');
                                    }}
                                    disabled={isBusy}
                                    className="px-2.5 py-1 bg-red-950/60 hover:bg-red-900/80 border border-red-800/70 text-red-300 rounded text-[11px] font-bold flex items-center gap-1 transition-colors disabled:opacity-50"
                                  >
                                    <XCircle className="w-3 h-3" />
                                    <span>Reject</span>
                                  </button>
                                </>
                              ) : (
                                <span className="px-2 py-1 rounded bg-[#0c1220] border border-[#1e2d47] text-[10px] text-amber-300 flex items-center gap-1">
                                  <Lock className="w-3 h-3" />
                                  <span>Requires {rep.requiredLevel} authorization</span>
                                </span>
                              )}
                            </>
                          )}

                          {(rep.status === 'GENERATED' || rep.status === 'ALLOWED') && (
                            <>
                              <button
                                onClick={() => handleOpenReader(rep)}
                                className="px-2.5 py-1 bg-[#121b2f] hover:bg-cyan-950 border border-[#1e2d47] text-cyan-300 rounded text-[11px] font-bold flex items-center gap-1 transition-colors"
                              >
                                <Eye className="w-3 h-3" />
                                <span>View Report</span>
                              </button>
                              <button
                                onClick={() => handleExportReport(rep, 'pdf')}
                                disabled={isBusy}
                                className="px-2 py-1 bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-slate-200 rounded text-[11px] flex items-center gap-1 transition-colors disabled:opacity-50"
                              >
                                <FileText className="w-3 h-3 text-rose-400" />
                                <span>PDF</span>
                              </button>
                              <button
                                onClick={() => handleExportReport(rep, 'json')}
                                disabled={isBusy}
                                className="px-2 py-1 bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-slate-200 rounded text-[11px] flex items-center gap-1 transition-colors disabled:opacity-50"
                              >
                                <FileJson className="w-3 h-3 text-amber-400" />
                                <span>JSON</span>
                              </button>
                              <button
                                onClick={() => handleExportReport(rep, 'md')}
                                disabled={isBusy}
                                className="px-2 py-1 bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-slate-200 rounded text-[11px] flex items-center gap-1 transition-colors disabled:opacity-50"
                              >
                                <FileCode2 className="w-3 h-3 text-cyan-400" />
                                <span>MD</span>
                              </button>
                              <button
                                onClick={() => setShareReportTarget(rep)}
                                className="px-2.5 py-1 bg-indigo-600/80 hover:bg-indigo-500 text-white rounded text-[11px] font-bold flex items-center gap-1 transition-colors"
                              >
                                <Share2 className="w-3 h-3" />
                                <span>Share Internally</span>
                              </button>
                            </>
                          )}
                        </div>

                        {rejectTargetId === rep.id && (
                          <div className="flex items-center gap-2 pt-2 border-t border-[#182235]">
                            <input
                              type="text"
                              value={rejectReason}
                              onChange={(e) => setRejectReason(e.target.value)}
                              placeholder="Enter rejection reason (required)..."
                              className="flex-1 bg-[#060a12] border border-red-800/60 rounded px-2.5 py-1 text-xs text-slate-100 focus:outline-none"
                            />
                            <button
                              onClick={() => handleRejectReport(rep)}
                              disabled={!rejectReason.trim() || isBusy}
                              className="px-2.5 py-1 bg-red-600 hover:bg-red-500 text-white rounded text-xs font-bold disabled:opacity-50"
                            >
                              Confirm Reject
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        ) : (
          <div className="lg:col-span-8 bg-[#0c1220] border border-[#182235] rounded-lg p-12 text-center text-slate-500">
            Select or create an investigation workspace to begin DFIR correlation.
          </div>
        )}
      </div>

      {/* AI Inventory & History Report Reader Modal */}
      <Modal
        isOpen={Boolean(readerReport)}
        onClose={() => setReaderReport(null)}
        title={readerReport ? `${readerReport.id} — ${readerReport.title}` : 'AI Inventory Report'}
        subtitle={
          readerReport
            ? `Investigation ${readerReport.investigationId} • Required Tier: ${readerReport.requiredLevel} • History Window: ${readerReport.historyWindowDays}d`
            : undefined
        }
        maxWidth="4xl"
      >
        {readerReport && (
          <div className="space-y-4 font-mono text-xs text-slate-200">
            {readerLoading ? (
              <div className="p-6 text-center text-slate-400">Loading grounded report details...</div>
            ) : (
              <>
                {/* Chain-of-Custody & Authorization Bar */}
                <div className="p-3 rounded bg-[#070b14] border border-[#16223b] grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
                  <div>
                    <span className="text-slate-500 block text-[10px]">AUTHORIZATION & AI</span>
                    <span className="text-emerald-300 font-bold">
                      Allowed by {readerReport.allowedBy || 'N/A'} ({readerReport.allowedByRole || 'N/A'})
                    </span>
                    <div className="text-[10px] text-purple-300">
                      AI Provider: {readerReport.aiProviderUsed || 'CyberShark Deterministic'}
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[10px]">TELEMETRY GROUNDING</span>
                    <span>
                      {readerReport.inventorySnapshot?.assetsCount ?? 0} assets •{' '}
                      {readerReport.inventorySnapshot?.forwardersCount ?? 0} forwarders
                    </span>
                    <div className="text-[10px] text-cyan-300">
                      CyberShark Engine:{' '}
                      {readerReport.inventorySnapshot?.engineConnected ? 'CONNECTED' : 'STANDBY / DB'}
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[10px]">INTEGRITY SHA-256</span>
                    <div className="flex items-center gap-1.5">
                      <span className="truncate text-[10px] text-slate-300">
                        {readerReport.reportSha256 || 'Not hashed yet'}
                      </span>
                      {readerReport.reportSha256 && (
                        <button
                          onClick={() => handleCopySha(readerReport.reportSha256)}
                          className="p-1 rounded bg-[#121b2f] hover:bg-[#192642] text-slate-300 shrink-0"
                          title="Copy SHA-256"
                        >
                          {copiedSha ? (
                            <Check className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                {/* Historical Correlation Summary */}
                <div className="p-3 rounded bg-[#070b14] border border-[#16223b] space-y-2">
                  <div className="flex items-center gap-1.5 text-[11px] font-bold text-amber-300 uppercase">
                    <History className="w-3.5 h-3.5" />
                    <span>
                      Historical Correlation ({readerReport.historySummary?.windowDays ?? readerReport.historyWindowDays}d)
                    </span>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
                    <div className="p-2 rounded bg-[#0c1220] border border-[#182235]">
                      <div className="text-[10px] text-slate-400">Org Incidents Scanned</div>
                      <div className="text-sm font-bold text-white">
                        {readerReport.historySummary?.totalOrgIncidentsScanned ?? 0}
                      </div>
                    </div>
                    <div className="p-2 rounded bg-[#0c1220] border border-[#182235]">
                      <div className="text-[10px] text-slate-400">Correlated Historical</div>
                      <div className="text-sm font-bold text-amber-300">
                        {readerReport.historySummary?.correlatedHistoricalIncidentCount ?? 0}
                      </div>
                    </div>
                    <div className="p-2 rounded bg-[#0c1220] border border-[#182235]">
                      <div className="text-[10px] text-slate-400">Matched Telemetry Events</div>
                      <div className="text-sm font-bold text-cyan-300">
                        {readerReport.historySummary?.matchedHistoricalEventsCount ?? 0}
                      </div>
                    </div>
                    <div className="p-2 rounded bg-[#0c1220] border border-[#182235]">
                      <div className="text-[10px] text-slate-400">Recurring Hosts</div>
                      <div className="text-[11px] font-bold text-slate-200 truncate">
                        {readerReport.historySummary?.recurringHosts?.join(', ') || 'None'}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Inventory Snapshot Preview */}
                {(readerReport.inventorySnapshot?.assets?.length || 0) > 0 && (
                  <div className="p-3 rounded bg-[#070b14] border border-[#16223b] space-y-2">
                    <div className="flex items-center gap-1.5 text-[11px] font-bold text-cyan-300 uppercase">
                      <Server className="w-3.5 h-3.5" />
                      <span>Captured Endpoint Inventory Snapshot</span>
                    </div>
                    <div className="max-h-40 overflow-y-auto space-y-1 no-scrollbar">
                      {readerReport.inventorySnapshot?.assets?.slice(0, 10).map((asset: any, idx: number) => (
                        <div
                          key={asset.id || idx}
                          className="flex flex-wrap items-center justify-between gap-2 px-2 py-1 rounded bg-[#0c1220] border border-[#182235] text-[10px]"
                        >
                          <span className="font-bold text-slate-100">{asset.hostname || asset.id}</span>
                          <span className="text-slate-400">{asset.ipAddress || asset.ip || 'N/A'}</span>
                          <span className="text-slate-400">{asset.os || 'Unknown OS'}</span>
                          <span className="text-cyan-300">{asset.status || asset.forwarderStatus || 'RECORDED'}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Grounded Markdown Report */}
                <div className="p-3 rounded bg-[#060a12] border border-[#1e2d47] max-h-80 overflow-y-auto">
                  <pre className="whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-slate-200">
                    {readerReport.reportMarkdown || 'No narrative content available.'}
                  </pre>
                </div>

                {/* Actions */}
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#182235]">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      onClick={() => handleExportReport(readerReport, 'pdf')}
                      className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-slate-200 rounded text-xs flex items-center gap-1.5"
                    >
                      <FileText className="w-3.5 h-3.5 text-rose-400" />
                      <span>Download PDF</span>
                    </button>
                    <button
                      onClick={() => handleExportReport(readerReport, 'json')}
                      className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-slate-200 rounded text-xs flex items-center gap-1.5"
                    >
                      <FileJson className="w-3.5 h-3.5 text-amber-400" />
                      <span>Download JSON</span>
                    </button>
                    <button
                      onClick={() => handleExportReport(readerReport, 'md')}
                      className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-slate-200 rounded text-xs flex items-center gap-1.5"
                    >
                      <FileCode2 className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Download MD</span>
                    </button>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => setShareReportTarget(readerReport)}
                      className="px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 text-white rounded text-xs font-bold flex items-center gap-1.5"
                    >
                      <Share2 className="w-3.5 h-3.5" />
                      <span>Share Internally</span>
                    </button>
                    <button
                      onClick={() => setReaderReport(null)}
                      className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#192642] text-slate-300 rounded text-xs"
                    >
                      Close
                    </button>
                  </div>
                </div>
              </>
            )}
          </div>
        )}
      </Modal>

      {/* One-Click Internal Share Modal */}
      <ShareArtifactModal
        isOpen={Boolean(shareReportTarget)}
        onClose={() => setShareReportTarget(null)}
        artifactType="INVESTIGATION_REPORT"
        artifactId={shareReportTarget?.id}
        artifactLabel={
          shareReportTarget
            ? `${shareReportTarget.id} (${shareReportTarget.requiredLevel}) — ${shareReportTarget.title}`
            : undefined
        }
        defaultNote={
          shareReportTarget && activeInv
            ? `Sharing level-gated AI Inventory & History Report ${shareReportTarget.id} for ${activeInv.id}.`
            : ''
        }
        extraPayload={
          shareReportTarget && activeInv
            ? {
                investigationId: activeInv.id,
                incidentId: shareReportTarget.incidentId || activeInv.incidentIds?.[0] || null,
                title: shareReportTarget.title,
                requiredLevel: shareReportTarget.requiredLevel,
                status: shareReportTarget.status,
                reportSha256: shareReportTarget.reportSha256,
                assetsCount: shareReportTarget.inventorySnapshot?.assetsCount ?? 0,
                forwardersCount: shareReportTarget.inventorySnapshot?.forwardersCount ?? 0,
                correlatedHistoricalIncidentCount:
                  shareReportTarget.historySummary?.correlatedHistoricalIncidentCount ?? 0,
                aiProviderUsed: shareReportTarget.aiProviderUsed,
              }
            : undefined
        }
      />

      {/* New Investigation Modal */}
      {createModalOpen && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-md w-full p-4 space-y-3 font-mono text-xs shadow-2xl">
            <h3 className="text-sm font-bold text-white border-b border-[#182235] pb-2">
              CREATE INVESTIGATION WORKSPACE
            </h3>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Case Title:</label>
              <input
                type="text"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="e.g. Lateral Movement Triage"
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              />
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Link Correlated Incident (Optional):</label>
              <select
                value={selectedIncidentId}
                onChange={(e) => setSelectedIncidentId(e.target.value)}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              >
                <option value="">None linked yet</option>
                {incidents.map((inc) => (
                  <option key={inc.id} value={inc.id}>
                    {inc.id} — {inc.title.slice(0, 32)}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Priority:</label>
              <select
                value={newPriority}
                onChange={(e) => setNewPriority(e.target.value)}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              >
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
              <button
                onClick={() => setCreateModalOpen(false)}
                className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#182542] text-slate-300 rounded"
              >
                Cancel
              </button>
              <button
                onClick={handleCreate}
                className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
              >
                Create Workspace
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
