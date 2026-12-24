import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiClient } from '../../services/api/client';
import { connectorsApi, UploadPreviewResponse, UploadCommitResponse } from '../../services/api/connectors';
import {
  Database,
  Cloud,
  Terminal,
  Radio,
  ShieldCheck,
  Globe2,
  Plus,
  RefreshCw,
  CheckCircle2,
  Upload,
  AlertTriangle,
  ListFilter,
  Search,
  Trash2,
  Download,
} from 'lucide-react';

export const DataSourcesPage: React.FC = () => {
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState<'CONNECTORS' | 'CATALOG' | 'UPLOAD' | 'DLQ' | 'WATCHLISTS'>('CONNECTORS');

  const [connectors, setConnectors] = useState<any[]>([]);
  const [catalogAdapters, setCatalogAdapters] = useState<any[]>([]);
  const [selectedCategory, setSelectedCategory] = useState<string>('All');
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [step, setStep] = useState(1);

  const [wizType, setWizType] = useState('AWS_CLOUDTRAIL');
  const [wizName, setWizName] = useState('AWS Production CloudTrail');
  const [wizCategory, setWizCategory] = useState('Cloud');
  const [wizEndpointUrl, setWizEndpointUrl] = useState('');
  const [wizSecretToken, setWizSecretToken] = useState('');
  const [testResult, setTestResult] = useState<any>(null);
  const [testing, setTesting] = useState(false);

  // Interactive File Upload state
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadSourcetype, setUploadSourcetype] = useState('UPLOADED_FILE');
  const [uploadSourceName, setUploadSourceName] = useState('Manual Upload');
  const [uploadTargetIndex, setUploadTargetIndex] = useState('cybershark-logs');
  const [uploadFormat, setUploadFormat] = useState('auto');
  const [previewData, setPreviewData] = useState<UploadPreviewResponse | null>(null);
  const [commitData, setCommitData] = useState<UploadCommitResponse | null>(null);
  const [uploading, setUploading] = useState(false);

  // Dead-Letter Queue state
  const [dlqItems, setDlqItems] = useState<any[]>([]);

  // Watchlists state
  const [watchlists, setWatchlists] = useState<any[]>([]);
  const [selectedWlId, setSelectedWlId] = useState<string | null>(null);
  const [wlEntries, setWlEntries] = useState<any[]>([]);
  const [newWlName, setNewWlName] = useState('');
  const [newWlCategory, setNewWlCategory] = useState('malicious_ips');
  const [newEntryVal, setNewEntryVal] = useState('');
  const [newEntrySev, setNewEntrySev] = useState('high');

  const categories = [
    { label: 'All', icon: Database },
    { label: 'Cloud', icon: Cloud },
    { label: 'Operating systems', icon: Terminal },
    { label: 'Network', icon: Radio },
    { label: 'Security products', icon: ShieldCheck },
    { label: 'Applications', icon: Globe2 },
  ];

  const fetchConnectors = async () => {
    setLoading(true);
    try {
      const [listRes, catRes] = await Promise.all([
        connectorsApi.getConnectors(),
        connectorsApi.getCatalog().catch(() => ({ adapters: [] })),
      ]);
      setConnectors(listRes || []);
      setCatalogAdapters(catRes?.adapters || []);
      setErrorMsg(null);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to load connectors'));
    } finally {
      setLoading(false);
    }
  };

  const fetchDlq = async () => {
    try {
      const res = await apiClient.get('/ingest/dlq');
      setDlqItems(res.data?.items || []);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to load DLQ'));
    }
  };

  const fetchWatchlists = async () => {
    try {
      const res = await apiClient.get('/watchlists');
      const lists = res.data || [];
      setWatchlists(lists);
      if (lists.length > 0 && !selectedWlId) {
        setSelectedWlId(lists[0].id);
      }
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to load watchlists'));
    }
  };

  const fetchWlEntries = async (wlId: string) => {
    try {
      const res = await apiClient.get(`/watchlists/${wlId}/entries`);
      setWlEntries(res.data || []);
    } catch {
      setWlEntries([]);
    }
  };

  useEffect(() => {
    fetchConnectors();
  }, []);

  useEffect(() => {
    if (activeTab === 'DLQ') fetchDlq();
    if (activeTab === 'WATCHLISTS') fetchWatchlists();
  }, [activeTab]);

  useEffect(() => {
    if (selectedWlId && activeTab === 'WATCHLISTS') fetchWlEntries(selectedWlId);
  }, [selectedWlId, activeTab]);

  const handleTestConnection = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const cfg: Record<string, any> = { region: 'us-east-1' };
      if (wizEndpointUrl.trim()) cfg.url = wizEndpointUrl.trim();
      if (wizSecretToken.trim()) cfg.token = wizSecretToken.trim();
      const res = await apiClient.post('/connectors/test-connection', {
        type: wizType,
        category: wizCategory,
        config: cfg,
      });
      setTestResult(res.data);
      setStep(3);
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Connection test failed');
    } finally {
      setTesting(false);
    }
  };

  const handleSaveConnector = async () => {
    try {
      const cfg: Record<string, any> = {};
      if (wizEndpointUrl.trim()) cfg.url = wizEndpointUrl.trim();
      if (wizSecretToken.trim()) cfg.token = wizSecretToken.trim();
      await apiClient.post('/connectors', {
        name: wizName,
        type: wizType,
        category: wizCategory,
        config: cfg,
        parser: testResult?.recommendedParser || 'json_generic',
      });
      setWizardOpen(false);
      setStep(1);
      fetchConnectors();
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Failed to save connector');
    }
  };

  const handleSyncConnector = async (connId: string) => {
    setSyncingId(connId);
    try {
      await apiClient.post(`/connectors/${connId}/sync`);
      fetchConnectors();
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Connector sync failed'));
    } finally {
      setSyncingId(null);
    }
  };

  const handleDeleteConnector = async (connId: string) => {
    try {
      await apiClient.delete(`/connectors/${connId}`);
      fetchConnectors();
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Delete failed');
    }
  };

  const handlePreviewUpload = async (fileObj?: File) => {
    const f = fileObj || uploadFile;
    if (!f) return;
    setUploading(true);
    setCommitData(null);
    setErrorMsg(null);
    try {
      const form = new FormData();
      form.append('file', f);
      form.append('sourcetype', uploadSourcetype);
      form.append('source_name', uploadSourceName);
      form.append('target_index', uploadTargetIndex);
      if (uploadFormat && uploadFormat !== 'auto') {
        form.append('file_format', uploadFormat);
      }
      const data = await connectorsApi.previewUpload(form);
      setPreviewData(data);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Upload preview failed'));
    } finally {
      setUploading(false);
    }
  };

  const handleCommitUpload = async () => {
    if (!uploadFile) return;
    setUploading(true);
    setErrorMsg(null);
    try {
      const form = new FormData();
      form.append('file', uploadFile);
      form.append('sourcetype', uploadSourcetype);
      form.append('source_name', uploadSourceName);
      form.append('target_index', uploadTargetIndex);
      if (uploadFormat && uploadFormat !== 'auto') {
        form.append('file_format', uploadFormat);
      }
      const data = await connectorsApi.commitUpload(form);
      setCommitData(data);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Upload commit failed'));
    } finally {
      setUploading(false);
    }
  };

  const handleRetryDlq = async (evId: string) => {
    try {
      await apiClient.post(`/ingest/dlq/${evId}/retry`, {});
      fetchDlq();
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'DLQ retry failed');
    }
  };

  const handleCreateWatchlist = async () => {
    if (!newWlName.trim()) return;
    try {
      const res = await apiClient.post('/watchlists', { name: newWlName, category: newWlCategory });
      setNewWlName('');
      setSelectedWlId(res.data.id);
      fetchWatchlists();
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Failed to create watchlist');
    }
  };

  const handleAddWlEntry = async () => {
    if (!selectedWlId || !newEntryVal.trim()) return;
    try {
      await apiClient.post(`/watchlists/${selectedWlId}/entries`, { value: newEntryVal, severity: newEntrySev });
      setNewEntryVal('');
      fetchWlEntries(selectedWlId);
      fetchWatchlists();
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Failed to add entry');
    }
  };

  const handleExportWlCsv = async () => {
    if (!selectedWlId) return;
    const res = await apiClient.get(`/watchlists/${selectedWlId}/export-csv`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const a = document.createElement('a');
    a.href = url;
    a.download = `watchlist_${selectedWlId}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  };

  const filteredConnectors = selectedCategory === 'All'
    ? connectors
    : connectors.filter((c) => (c.category || '').toLowerCase() === selectedCategory.toLowerCase());

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <Database className="w-5 h-5 text-cyan-400" />
              DATA SOURCES, FILE UPLOAD, DLQ & WATCHLISTS
            </h1>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Splunk Add Data ingestion hub: API connectors with encrypted secrets, direct file upload wizard, Dead-Letter Queue recovery, and Reference Watchlists.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(['CONNECTORS', 'CATALOG', 'UPLOAD', 'DLQ', 'WATCHLISTS'] as const).map((tb) => (
            <button
              key={tb}
              onClick={() => setActiveTab(tb)}
              className={`px-3 py-1.5 rounded border text-xs font-bold ${
                activeTab === tb ? 'bg-cyan-600 text-white border-cyan-500' : 'bg-[#0c1220] border-[#1e2d47] text-slate-400'
              }`}
            >
              {tb === 'CONNECTORS'
                ? 'Connectors'
                : tb === 'CATALOG'
                ? `Adapter Catalog (${catalogAdapters.length || 16})`
                : tb === 'UPLOAD'
                ? 'Upload File (Add Data)'
                : tb === 'DLQ'
                ? 'Dead-Letter Queue'
                : 'Watchlists'}
            </button>
          ))}
          {activeTab === 'CONNECTORS' && (
            <button
              onClick={() => {
                setWizardOpen(true);
                setStep(1);
              }}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Connector</span>
            </button>
          )}
        </div>
      </div>

      {errorMsg && (
        <div className="p-2.5 bg-red-950/60 border border-red-800 rounded text-red-200 flex justify-between">
          <span>{errorMsg}</span>
          <button onClick={() => setErrorMsg(null)} className="underline">Dismiss</button>
        </div>
      )}

      {/* TAB 1: CONNECTORS */}
      {activeTab === 'CONNECTORS' && (
        <div className="space-y-3">
          <div className="flex items-center gap-1.5 overflow-x-auto pb-1 no-scrollbar">
            {categories.map((cat) => {
              const Icon = cat.icon;
              return (
                <button
                  key={cat.label}
                  onClick={() => setSelectedCategory(cat.label)}
                  className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs transition-colors whitespace-nowrap ${
                    selectedCategory === cat.label
                      ? 'bg-cyan-600 text-white border-cyan-500 font-bold'
                      : 'bg-[#0c1220] border-[#1e2d47] text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{cat.label}</span>
                </button>
              );
            })}
          </div>

          <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
            <div className="p-3 border-b border-[#182235] flex items-center justify-between">
              <span className="font-bold text-slate-100">CONFIGURED INGESTION CONNECTORS</span>
              <span className="text-[10px] text-slate-400">{loading ? 'Loading...' : `${filteredConnectors.length} connector(s)`}</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                  <tr>
                    <th className="py-2.5 px-3">Connector Name</th>
                    <th className="py-2.5 px-3">Category / Type</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Events Processed</th>
                    <th className="py-2.5 px-3">Diagnostics / Last Error</th>
                    <th className="py-2.5 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#182235]">
                  {filteredConnectors.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-slate-500">0 configured connectors in tenant scope.</td>
                    </tr>
                  ) : (
                    filteredConnectors.map((c) => (
                      <tr key={c.id} className="hover:bg-[#121b2f]">
                        <td className="py-2.5 px-3">
                          <div className="font-bold text-slate-200">{c.name}</div>
                          <div className="text-[10px] text-cyan-400">{c.id}</div>
                        </td>
                        <td className="py-2.5 px-3 text-slate-300">{c.category} / {c.type}</td>
                        <td className="py-2.5 px-3">
                          <div className="flex flex-wrap items-center gap-1">
                            <span className={`px-2 py-0.5 rounded text-[10px] border font-bold ${
                              c.status === 'CONNECTED' ? 'bg-emerald-950 text-emerald-300 border-emerald-800' :
                              c.status === 'ERROR' || c.status === 'BLOCKED' ? 'bg-red-950 text-red-300 border-red-800' :
                              'bg-amber-950 text-amber-300 border-amber-800'
                            }`}>
                              {c.status}
                            </span>
                            {c.circuitBreaker?.state && c.circuitBreaker.state !== 'CLOSED' && (
                              <span className="px-1.5 py-0.5 rounded text-[9px] bg-orange-950 text-orange-300 border border-orange-800">
                                CB: {c.circuitBreaker.state}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 text-slate-200 font-bold">{(c.eventsProcessed || 0).toLocaleString()}</td>
                        <td className="py-2.5 px-3 text-slate-400 text-[11px] max-w-xs truncate">{c.lastError || c.healthDetails}</td>
                        <td className="py-2.5 px-3 text-right space-x-1.5 whitespace-nowrap">
                          <button
                            onClick={() => handleSyncConnector(c.id)}
                            disabled={syncingId === c.id}
                            className="px-2 py-1 bg-[#121b2f] hover:bg-cyan-950 border border-[#1e2d47] text-cyan-300 rounded"
                          >
                            <RefreshCw className={`w-3 h-3 inline mr-1 ${syncingId === c.id ? 'animate-spin' : ''}`} />
                            Sync Now
                          </button>
                          <button
                            onClick={() => handleDeleteConnector(c.id)}
                            className="px-2 py-1 bg-[#121b2f] hover:bg-red-950 border border-[#1e2d47] text-red-400 rounded"
                          >
                            Delete
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 1B: 16-ADAPTER ENTERPRISE CONNECTOR CATALOG */}
      {activeTab === 'CATALOG' && (
        <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2">
            <div>
              <span className="font-bold text-slate-100">16-ADAPTER ENTERPRISE TELEMETRY CATALOG</span>
              <p className="text-[11px] text-slate-400">
                External adapters lacking SDKs or credentials are explicitly marked BLOCKED rather than simulated.
              </p>
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
            {catalogAdapters.map((ad: any) => (
              <div key={ad.id} className="bg-[#080d17] border border-[#182235] rounded p-3 flex flex-col justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-bold text-slate-100">{ad.name}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold border ${
                      ad.availability === 'AVAILABLE'
                        ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                        : ad.availability === 'BLOCKED'
                        ? 'bg-red-950 text-red-300 border-red-800'
                        : 'bg-amber-950 text-amber-300 border-amber-800'
                    }`}>
                      {ad.availability}
                    </span>
                  </div>
                  <div className="text-[10px] text-cyan-400">{ad.category} · {ad.protocol}</div>
                  <p className="text-[11px] text-slate-400">{ad.description}</p>
                  <div className="text-[10px] text-slate-500">{ad.statusDetail}</div>
                </div>
                <button
                  onClick={() => {
                    setWizType(ad.type);
                    setWizName(ad.name);
                    setWizCategory(ad.category);
                    setActiveTab('CONNECTORS');
                    setWizardOpen(true);
                    setStep(1);
                  }}
                  className="w-full py-1.5 bg-[#121b2f] hover:bg-cyan-700 border border-[#1e2d47] rounded text-cyan-300 hover:text-white font-bold"
                >
                  Configure Adapter
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 2: INTERACTIVE FILE UPLOAD INGESTION (SPLUNK ADD DATA PARITY) */}
      {activeTab === 'UPLOAD' && (
        <div className="space-y-4">
          <div
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const f = e.dataTransfer.files?.[0];
              if (f) {
                setUploadFile(f);
                handlePreviewUpload(f);
              }
            }}
            className="bg-[#0c1220] border-2 border-dashed border-[#1f2d47] hover:border-cyan-500 rounded-lg p-6 text-center space-y-3"
          >
            <Upload className="w-7 h-7 text-cyan-400 mx-auto" />
            <div className="text-slate-200 font-bold">
              Drag & Drop `.log`, `.txt`, `.json`, `.jsonl`, `.csv`, `.xml`, `.cef`, `.leef`, or `.evtx`
            </div>
            <input
              type="file"
              accept=".log,.txt,.json,.jsonl,.csv,.xml,.cef,.leef,.evtx"
              onChange={(e) => {
                const f = e.target.files?.[0] || null;
                setUploadFile(f);
                if (f) handlePreviewUpload(f);
              }}
              className="text-xs text-slate-300"
            />
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 max-w-4xl mx-auto text-left pt-2">
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Format Override</label>
                <select
                  value={uploadFormat}
                  onChange={(e) => setUploadFormat(e.target.value)}
                  className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                >
                  <option value="auto">Auto-Detect</option>
                  <option value="json">JSON</option>
                  <option value="jsonl">JSONL / NDJSON</option>
                  <option value="csv">CSV</option>
                  <option value="syslog">Syslog</option>
                  <option value="cef">CEF</option>
                  <option value="leef">LEEF</option>
                  <option value="xml">XML</option>
                  <option value="evtx">Windows EVTX</option>
                </select>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Sourcetype</label>
                <input value={uploadSourcetype} onChange={(e) => setUploadSourcetype(e.target.value)} className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100" />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Source Name</label>
                <input value={uploadSourceName} onChange={(e) => setUploadSourceName(e.target.value)} className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100" />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Target Index Prefix</label>
                <input value={uploadTargetIndex} onChange={(e) => setUploadTargetIndex(e.target.value)} className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100" />
              </div>
            </div>
            <div className="flex justify-center gap-2 pt-2">
              <button
                onClick={() => handlePreviewUpload()}
                disabled={!uploadFile || uploading}
                className="px-4 py-1.5 bg-[#121b2f] border border-[#1e2d47] rounded text-cyan-300 font-bold disabled:opacity-50"
              >
                Preview First 20 Rows
              </button>
              <button
                onClick={handleCommitUpload}
                disabled={!uploadFile || uploading}
                className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold disabled:opacity-50"
              >
                {uploading ? 'Indexing...' : 'Commit & Index Events'}
              </button>
            </div>
          </div>

          {commitData && (
            <div className="p-3 bg-emerald-950/40 border border-emerald-700 rounded-lg flex flex-wrap items-center justify-between gap-2 text-emerald-200">
              <span>
                Batch <strong>{commitData.upload_batch_id}</strong> committed: Ingested{' '}
                <strong>{commitData.ingested_count}</strong>, Duplicates{' '}
                <strong>{commitData.duplicate_count ?? 0}</strong>, DLQ{' '}
                <strong>{commitData.dlq_count}</strong>, Failed{' '}
                <strong>{commitData.failed_count}</strong>
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => navigate(`/search?q=${encodeURIComponent(commitData.searchQuery || `upload_batch_id="${commitData.upload_batch_id}"`)}`)}
                  className="px-3 py-1 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold inline-flex items-center gap-1"
                >
                  <Search className="w-3.5 h-3.5" /> Search Uploaded Events
                </button>
                <button
                  onClick={() => navigate(`/logs?query=${encodeURIComponent(commitData.upload_batch_id)}`)}
                  className="px-3 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] text-cyan-300 rounded font-bold inline-flex items-center gap-1"
                >
                  <ListFilter className="w-3.5 h-3.5" /> Open Logs Explorer
                </button>
              </div>
            </div>
          )}

          {previewData && (
            <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
              <div className="flex flex-wrap justify-between border-b border-[#182235] pb-2">
                <span className="font-bold text-cyan-300">
                  LIVE PREVIEW ({previewData.previewRows?.length || 0} of {previewData.totalRowsDetected} rows | Format: {previewData.detectedFormat})
                </span>
                <span className="text-slate-400">
                  Timestamp Field: <strong className="text-slate-200">{previewData.detectedTimestampField}</strong> | Parse Errors: {previewData.parseErrorsCount}
                </span>
              </div>
              <div className="flex flex-wrap gap-1">
                {(previewData.extractedFields || []).slice(0, 20).map((fld: string) => (
                  <span key={fld} className="px-1.5 py-0.5 bg-[#080d17] border border-[#1e2d47] rounded text-[10px] text-cyan-300">
                    {fld}
                  </span>
                ))}
              </div>
              <pre className="p-3 bg-[#060a12] border border-[#182235] rounded text-[10px] text-slate-200 max-h-64 overflow-auto">
                {JSON.stringify(previewData.previewRows, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: DEAD-LETTER QUEUE */}
      {activeTab === 'DLQ' && (
        <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
          <div className="p-3 border-b border-[#182235] flex justify-between items-center">
            <span className="font-bold text-amber-300 flex items-center gap-1.5">
              <AlertTriangle className="w-4 h-4" /> DEAD-LETTER QUEUE (cybershark-dlq-*) — {dlqItems.length} record(s)
            </span>
            <button onClick={fetchDlq} className="px-2.5 py-1 bg-[#121b2f] border border-[#1e2d47] rounded text-slate-300">Refresh</button>
          </div>
          {dlqItems.length === 0 ? (
            <div className="py-10 text-center text-slate-500">Dead-Letter Queue is empty — all telemetry parsed cleanly.</div>
          ) : (
            <table className="w-full text-left">
              <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                <tr>
                  <th className="py-2 px-3">DLQ ID</th>
                  <th className="py-2 px-3">Parse Error</th>
                  <th className="py-2 px-3">Raw Event</th>
                  <th className="py-2 px-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]">
                {dlqItems.map((item) => (
                  <tr key={item.event_id || item.id}>
                    <td className="py-2 px-3 text-cyan-300">{item.event_id || item.id}</td>
                    <td className="py-2 px-3 text-red-300">{item.parse_error || item.reason}</td>
                    <td className="py-2 px-3 text-slate-300 max-w-md truncate">{item.raw_event}</td>
                    <td className="py-2 px-3 text-right">
                      <button
                        onClick={() => handleRetryDlq(item.event_id || item.id)}
                        className="px-2.5 py-1 bg-cyan-700 hover:bg-cyan-600 text-white rounded text-[10px]"
                      >
                        Retry Ingestion
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* TAB 4: WATCHLISTS */}
      {activeTab === 'WATCHLISTS' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <div className="lg:col-span-4 bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-3">
            <div className="font-bold text-slate-200 flex items-center gap-1.5">
              <ListFilter className="w-4 h-4 text-cyan-400" /> REFERENCE WATCHLISTS
            </div>
            <div className="space-y-1.5">
              <input
                value={newWlName}
                onChange={(e) => setNewWlName(e.target.value)}
                placeholder="Watchlist name (e.g. Threat IPs)"
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              />
              <div className="flex gap-1.5">
                <select
                  value={newWlCategory}
                  onChange={(e) => setNewWlCategory(e.target.value)}
                  className="flex-1 bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                >
                  <option value="malicious_ips">malicious_ips</option>
                  <option value="privileged_users">privileged_users</option>
                  <option value="critical_hosts">critical_hosts</option>
                  <option value="blocked_domains">blocked_domains</option>
                </select>
                <button onClick={handleCreateWatchlist} className="px-3 py-1.5 bg-cyan-600 text-white rounded font-bold">
                  Create
                </button>
              </div>
            </div>
            <div className="space-y-1.5">
              {watchlists.map((wl) => (
                <div
                  key={wl.id}
                  onClick={() => setSelectedWlId(wl.id)}
                  className={`p-2 rounded border cursor-pointer flex justify-between items-center ${
                    selectedWlId === wl.id ? 'bg-[#121b2f] border-cyan-600' : 'bg-[#080d17] border-[#182235]'
                  }`}
                >
                  <div>
                    <div className="font-bold text-slate-200">{wl.name}</div>
                    <div className="text-[10px] text-cyan-400">{wl.category}</div>
                  </div>
                  <span className="text-[10px] text-slate-400">{wl.entryCount} entries</span>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-8 bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-3">
            <div className="flex flex-wrap justify-between items-center border-b border-[#182235] pb-2 gap-2">
              <span className="font-bold text-slate-200">WATCHLIST ENTRIES</span>
              {selectedWlId && (
                <button onClick={handleExportWlCsv} className="px-2.5 py-1 bg-[#121b2f] border border-[#1e2d47] rounded text-cyan-300 inline-flex items-center gap-1">
                  <Download className="w-3 h-3" /> Export CSV
                </button>
              )}
            </div>
            {selectedWlId && (
              <div className="flex gap-2">
                <input
                  value={newEntryVal}
                  onChange={(e) => setNewEntryVal(e.target.value)}
                  placeholder="IOC value (IP, domain, username, hostname)"
                  className="flex-1 bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                />
                <select value={newEntrySev} onChange={(e) => setNewEntrySev(e.target.value)} className="bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100">
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                </select>
                <button onClick={handleAddWlEntry} className="px-3 py-1.5 bg-cyan-600 text-white rounded font-bold">
                  Add Indicator
                </button>
              </div>
            )}
            <table className="w-full text-left">
              <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                <tr>
                  <th className="py-2 px-3">Indicator Value</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Expires At</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]">
                {wlEntries.map((ent) => (
                  <tr key={ent.id}>
                    <td className="py-2 px-3 text-cyan-300 font-bold">{ent.value}</td>
                    <td className="py-2 px-3 uppercase">{ent.severity}</td>
                    <td className="py-2 px-3 text-slate-400">{ent.expiresAt || 'Never'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Add Data Wizard Modal */}
      {wizardOpen && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-2xl w-full p-4 space-y-4 font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#182235] pb-2.5">
              <div className="flex items-center gap-2">
                <Database className="w-4 h-4 text-cyan-400" />
                <span className="font-bold text-white">DATA ONBOARDING WIZARD — STEP {step} OF 3</span>
              </div>
              <button onClick={() => setWizardOpen(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            {step === 1 && (
              <div className="space-y-3">
                <div>
                  <label className="text-[10px] text-slate-400 block mb-1">Connector Name:</label>
                  <input type="text" value={wizName} onChange={(e) => setWizName(e.target.value)} className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100" />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">Category:</label>
                    <select value={wizCategory} onChange={(e) => setWizCategory(e.target.value)} className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100">
                      <option value="Cloud">Cloud</option>
                      <option value="Operating systems">Operating systems</option>
                      <option value="Network">Network</option>
                      <option value="Security products">Security products</option>
                      <option value="Applications">Applications</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">Connector Type:</label>
                    <select value={wizType} onChange={(e) => setWizType(e.target.value)} className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100">
                      <option value="AWS_CLOUDTRAIL">AWS CloudTrail</option>
                      <option value="WINDOWS_EVENT">Windows Event Log</option>
                      <option value="LINUX_AUTH">Linux Syslog / Auth</option>
                      <option value="CYBERSHARK_ENGINE">CyberShark Engine EDR</option>
                      <option value="NGINX">Nginx Web Server</option>
                      <option value="FIREWALL">Firewall / CEF Syslog</option>
                    </select>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">API Poll URL (optional):</label>
                    <input value={wizEndpointUrl} onChange={(e) => setWizEndpointUrl(e.target.value)} placeholder="https://api.example.com/events" className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100" />
                  </div>
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">API Token / Secret (encrypted at rest):</label>
                    <input type="password" value={wizSecretToken} onChange={(e) => setWizSecretToken(e.target.value)} className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100" />
                  </div>
                </div>
                <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
                  <button onClick={() => setWizardOpen(false)} className="px-3 py-1.5 bg-[#121b2f] text-slate-300 rounded">Cancel</button>
                  <button onClick={() => setStep(2)} className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold">Next: Test Connection →</button>
                </div>
              </div>
            )}

            {step === 2 && (
              <div className="space-y-3">
                <div className="p-3 bg-[#070b14] rounded border border-[#16223b]">Testing reachability and schema validation for {wizName}.</div>
                <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
                  <button onClick={() => setStep(1)} className="px-3 py-1.5 bg-[#121b2f] text-slate-300 rounded">Back</button>
                  <button onClick={handleTestConnection} disabled={testing} className="px-4 py-1.5 bg-cyan-600 text-white rounded font-bold">
                    {testing ? 'Testing...' : 'Validate Connection'}
                  </button>
                </div>
              </div>
            )}

            {step === 3 && testResult && (
              <div className="space-y-3">
                <div className="p-2.5 bg-emerald-950/40 border border-emerald-800 rounded flex items-center justify-between text-emerald-300">
                  <span className="font-bold flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4" />
                    Status: {testResult.status} ({testResult.latencyMs}ms)
                  </span>
                </div>
                <pre className="p-3 bg-[#060a12] border border-[#1e2d47] rounded text-cyan-200 overflow-x-auto text-[10px] max-h-48">
                  {JSON.stringify(testResult.sampleEvent, null, 2)}
                </pre>
                <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
                  <button onClick={() => setStep(2)} className="px-3 py-1.5 bg-[#121b2f] text-slate-300 rounded">Back</button>
                  <button onClick={handleSaveConnector} className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold">Deploy Connector</button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
