import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { reportsApi } from '../../services/api/audit';
import { ReportItem } from '../../types';
import { Button } from '../../components/ui/Button';
import { Modal } from '../../components/ui/Modal';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimestamp, formatBytes } from '../../utils/formatters';
import { FileText, Download, Plus, CheckCircle2, ShieldCheck, AlertTriangle, RefreshCw } from 'lucide-react';
import { cn } from '../../utils/cn';

export const ReportsPage: React.FC = () => {
  const queryClient = useQueryClient();
  const [generateModalOpen, setGenerateModalOpen] = useState(false);
  const [reportType, setReportType] = useState<string>('POSTURE');
  const [fileFormat, setFileFormat] = useState<'PDF' | 'CSV' | 'JSON' | 'HTML' | 'DOCX'>('PDF');
  const [asyncWorker, setAsyncWorker] = useState(false);
  const [reportTitle, setReportTitle] = useState('');
  const [selectedJurisdiction, setSelectedJurisdiction] = useState<string>('');
  const [downloadSuccess, setDownloadSuccess] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const { data: reports, isLoading, isError, error, refetch: refetchReports } = useQuery({
    queryKey: ['reports-list'],
    queryFn: reportsApi.getReports,
    refetchInterval: (query) => {
      const list = (query.state.data as any[] | undefined) || [];
      return list.some((r) => r.status === 'GENERATING' || r.jobStatus === 'QUEUED') ? 2000 : false;
    },
  });

  const complianceCenterQ = useQuery({
    queryKey: ['compliance-center', selectedJurisdiction],
    queryFn: () => reportsApi.getComplianceCenter(selectedJurisdiction || undefined),
    retry: false,
  });

  const updateJurisdictionMut = useMutation({
    mutationFn: (jur: string) => reportsApi.updateOrgCompliancePolicy({ jurisdiction: jur }),
    onSuccess: (_data, jur) => {
      setSelectedJurisdiction(jur);
      queryClient.invalidateQueries({ queryKey: ['compliance-center'] });
      setDownloadSuccess(`Updated organization jurisdiction policy to ${jur}.`);
    },
    onError: (e: any) => setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Jurisdiction update failed')),
  });

  const { data: reportCatalog } = useQuery({
    queryKey: ['reports-catalog'],
    queryFn: reportsApi.getCatalog,
    retry: false,
  });

  const {
    data: complianceData,
    isLoading: complianceLoading,
    refetch: refetchCompliance,
  } = useQuery({
    queryKey: ['reports-compliance'],
    queryFn: reportsApi.getComplianceReport,
  });

  const generateMutation = useMutation({
    mutationFn: (type: string) =>
      reportsApi.generateReport(type, reportTitle, fileFormat, {}, asyncWorker),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['reports-list'] });
      setGenerateModalOpen(false);
      setReportTitle('');
      setErrorMsg(null);
      if (res.jobStatus === 'QUEUED' || res.status === 'GENERATING') {
        setDownloadSuccess(`Report ${res.id} queued via background worker; polling live completion...`);
      }
    },
    onError: (err: any) => {
      setErrorMsg(String(err?.response?.data?.detail || err?.message || 'Report generation failed'));
    },
  });

  const reviewMutation = useMutation({
    mutationFn: (reportId: string) => reportsApi.reviewReport(reportId, 'REVIEWED', 'Reviewer sign-off completed'),
    onSuccess: () => {
      refetchReports();
      setDownloadSuccess('Report promoted to REVIEWED.');
    },
    onError: (err: any) => setErrorMsg(String(err?.response?.data?.detail || err?.message || 'Review update failed')),
  });

  const handleDownload = async (r: ReportItem) => {
    try {
      const ext = (r.format || 'PDF').toLowerCase();
      await reportsApi.downloadReportBlob(r.id, `${r.id}.${ext}`, r.format);
      setDownloadSuccess(`Report ${r.id} (${r.format}) exported successfully.`);
      setTimeout(() => setDownloadSuccess(null), 3000);
    } catch (err: any) {
      setErrorMsg(String(err?.response?.data?.detail || err?.message || 'Report download failed'));
    }
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded text-indigo-400">
            <FileText className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              SECURITY OPERATIONS REPORTS & POSTURE BRIEFINGS
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Executive compliance summaries, forensic case exports, and telemetry health audits.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="primary"
            size="xs"
            onClick={() => setGenerateModalOpen(true)}
            leftIcon={<Plus className="w-3.5 h-3.5" />}
          >
            Generate New Report
          </Button>
        </div>
      </div>

      {downloadSuccess && (
        <div className="bg-emerald-950/40 border border-emerald-800/80 p-3 rounded-lg flex items-center gap-2 text-xs font-mono text-emerald-300">
          <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          <span>{downloadSuccess}</span>
        </div>
      )}

      {errorMsg && (
        <div className="bg-red-950/60 border border-red-800 p-3 rounded-lg text-xs font-mono text-red-200">
          {errorMsg}
        </div>
      )}

      {isError && (
        <div className="bg-red-950/60 border border-red-800 p-3 rounded-lg text-xs font-mono text-red-200">
          Failed to load reports: {String((error as any)?.response?.data?.detail || (error as any)?.message || 'API error')}
        </div>
      )}

      {/* Live Regulatory Compliance Posture Cards */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-4 space-y-3 font-mono text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
            <span className="font-bold text-slate-100 uppercase">
              COMPLIANCE FRAMEWORKS POSTURE ({complianceData?.brand || 'CyberShark Defense'})
            </span>
          </div>
          <div className="flex items-center gap-3 text-[11px] text-slate-400">
            <span>Monitored Assets: <strong className="text-cyan-300">{complianceData?.monitoredAssets ?? 0}</strong></span>
            <span>DB Alerts: <strong className="text-slate-200">{complianceData?.databaseAlerts ?? 0}</strong></span>
            <button
              onClick={() => {
                setReportType('COMPLIANCE');
                setGenerateModalOpen(true);
              }}
              className="px-2.5 py-1 bg-[#121b2f] hover:bg-cyan-600 hover:text-white border border-[#1e2d47] rounded text-cyan-300"
            >
              Export Compliance Report
            </button>
            <button
              onClick={() => refetchCompliance()}
              className="p-1 bg-[#121b2f] border border-[#1e2d47] rounded text-slate-300 hover:text-white"
              title="Refresh Compliance Frameworks"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${complianceLoading ? 'animate-spin text-cyan-400' : ''}`} />
            </button>
          </div>
        </div>

        {complianceData && !complianceData.indexer_connected && (
          <div className="p-2.5 bg-amber-950/40 border border-amber-800/70 rounded text-amber-200 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>
                <strong>CyberShark Indexer Compliance Feed Offline:</strong>{' '}
                {complianceData.indexer_error || 'Live control hit counts unavailable while Indexer is unreachable.'}
              </span>
            </div>
            <button onClick={() => refetchCompliance()} className="underline text-amber-300 shrink-0">Retry</button>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {complianceData?.frameworks && Object.keys(complianceData.frameworks).length > 0 ? (
            Object.entries(complianceData.frameworks).map(([key, fw]) => {
              const ctrlArr = Array.isArray(fw.topControls)
                ? fw.topControls
                : fw.topControls && typeof fw.topControls === 'object'
                  ? Object.entries(fw.topControls).map(([control, count]) => ({
                      control,
                      count: Number(count || 0),
                    }))
                  : [];
              return (
                <div key={key} className="p-3 bg-[#080d17] border border-[#182235] rounded space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-cyan-300">{fw.framework}</span>
                    <span className="px-2 py-0.5 rounded text-[10px] bg-indigo-950/60 border border-indigo-800 text-indigo-300 font-bold">
                      {fw.alertHits} alert hits
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {ctrlArr.length > 0 ? (
                      ctrlArr.slice(0, 6).map((c) => (
                        <span
                          key={c.control}
                          className="px-1.5 py-0.5 bg-[#0c1220] border border-[#1e2d47] rounded text-[10px] text-slate-300"
                        >
                          {c.control}: {c.count}
                        </span>
                      ))
                    ) : (
                      <span className="text-[10px] text-slate-500">0 active control violations</span>
                    )}
                  </div>
                </div>
              );
            })
          ) : (
            <div className="col-span-full py-4 text-center text-slate-500">
              {complianceLoading ? 'Evaluating framework mappings...' : 'No compliance framework telemetry available yet.'}
            </div>
          )}
        </div>
      </div>

      {/* Configurable Regulatory Compliance Center (India DPDPA / CERT-In, EU GDPR / NIS2 / DORA, US CCPA / HIPAA / FTC) */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-4 space-y-3 font-mono text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
          <div>
            <div className="font-bold text-cyan-300 uppercase">
              MULTI-JURISDICTION COMPLIANCE CENTER (INDIA · EUROPE · UNITED STATES)
            </div>
            <div className="text-[11px] text-slate-400">
              {complianceCenterQ.data?.disclaimer ||
                'Advisory readiness mapping only — never declares legal compliance or auto-submits regulatory reports.'}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Organization Regulatory Jurisdiction"
              value={selectedJurisdiction || complianceCenterQ.data?.jurisdiction || 'GLOBAL'}
              onChange={(e) => setSelectedJurisdiction(e.target.value)}
              className="bg-[#080d17] border border-[#1f2d47] rounded px-2.5 py-1 text-slate-200"
            >
              <option value="GLOBAL">All Jurisdictions (Global)</option>
              <option value="INDIA">India (DPDPA, DPDP Rules, CERT-In 6h)</option>
              <option value="EUROPE">Europe (GDPR, NIS2, DORA)</option>
              <option value="UNITED_STATES">United States (CCPA/CPRA, HIPAA, FTC Safeguards)</option>
            </select>
            <Button
              variant="secondary"
              size="xs"
              isLoading={updateJurisdictionMut.isPending}
              onClick={() => updateJurisdictionMut.mutate(selectedJurisdiction || complianceCenterQ.data?.jurisdiction || 'GLOBAL')}
            >
              Save Org Jurisdiction
            </Button>
            {(['pdf', 'csv', 'json'] as const).map((fmt) => (
              <button
                key={fmt}
                onClick={async () => {
                  try {
                    const blob = await reportsApi.exportComplianceCenter(
                      fmt,
                      selectedJurisdiction || complianceCenterQ.data?.jurisdiction || undefined,
                    );
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `cybershark-compliance-center.${fmt}`;
                    a.click();
                    URL.revokeObjectURL(url);
                  } catch (e: any) {
                    setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Compliance export failed'));
                  }
                }}
                className="px-2 py-1 rounded bg-[#121b2f] border border-[#1e2d47] text-cyan-300 hover:text-white uppercase text-[10px]"
              >
                Export {fmt}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {(complianceCenterQ.data?.frameworks || []).map((reg: any) => (
            <div key={reg.id} className="p-3 bg-[#080d17] border border-[#182235] rounded space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300">
                  {reg.jurisdiction}
                </span>
                <span
                  className={
                    reg.applicability === 'APPLICABLE'
                      ? 'text-[10px] text-emerald-300 font-bold'
                      : 'text-[10px] text-slate-500'
                  }
                >
                  {reg.applicability}
                </span>
              </div>
              <div className="font-bold text-slate-100">{reg.regulation}</div>
              <div className="text-[10px] text-slate-400">
                {reg.version} · Effective {reg.effectiveDate}
              </div>
              <div className="text-[11px] text-cyan-300">
                Readiness: {reg.evidenceReadinessCount} / {reg.totalProvisions} provisions backed by evidence
              </div>
              {(reg.provisions || []).slice(0, 2).map((p: any) => (
                <div key={p.code} className="text-[10px] text-slate-400 border-t border-[#182235] pt-1">
                  <strong className="text-slate-200">{p.code}</strong>: {p.assessmentResult}
                  {p.missingEvidence?.length > 0 && (
                    <span className="text-amber-300 block">Missing: {p.missingEvidence.join(', ')}</span>
                  )}
                </div>
              ))}
            </div>
          ))}
        </div>

        {complianceCenterQ.data?.incidentReportingDrafts?.length > 0 && (
          <div className="p-2.5 bg-[#080d17] border border-amber-900/50 rounded text-[11px] text-amber-200">
            <strong>Regulator Notification Drafts (Manual Human Submission Only · autoSubmitted=false):</strong>{' '}
            {complianceCenterQ.data.incidentReportingDrafts
              .map((d: any) => `${d.incidentId} [${d.severity}] (${d.status})`)
              .join(' · ')}
          </div>
        )}
      </div>

      {/* Reports Table */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
        {isLoading ? (
          <LoadingSpinner size="lg" text="Loading security report archives..." />
        ) : !reports || reports.length === 0 ? (
          <EmptyState title="No Reports Generated" />
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Report ID</th>
                <th className="py-2.5 px-3">Report Title</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">Format</th>
                <th className="py-2.5 px-3">Lifecycle / Ver</th>
                <th className="py-2.5 px-3">Size</th>
                <th className="py-2.5 px-3">Generated At</th>
                <th className="py-2.5 px-3">Generated By</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {reports.map((r: any) => (
                <tr key={r.id} className="soc-table-row transition-colors">
                  <td className="py-2.5 px-3 font-bold text-cyan-300 whitespace-nowrap">{r.id}</td>
                  <td className="py-2.5 px-3 text-slate-100 font-sans font-semibold max-w-[280px] truncate">
                    {r.title}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="text-[10px] px-1.5 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded font-semibold">
                      {r.type}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="text-cyan-400 font-bold text-[10px] bg-cyan-950/60 border border-cyan-800/80 px-2 py-0.5 rounded">
                      {r.format}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="flex items-center gap-1.5 text-[10px]">
                      <span className={`px-1.5 py-0.5 rounded border ${
                        r.reviewStatus === 'REVIEWED' || r.reviewStatus === 'APPROVED'
                          ? 'bg-emerald-950/50 border-emerald-700 text-emerald-300'
                          : 'bg-amber-950/50 border-amber-700 text-amber-300'
                      }`}>
                        {r.reviewStatus || 'DRAFT'} v{r.version || 1}
                      </span>
                      {r.jobStatus && r.jobStatus !== 'COMPLETED' && (
                        <span className="text-cyan-300">{r.jobStatus} ({r.progressPct ?? 0}%)</span>
                      )}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                    {formatBytes(r.sizeBytes)}
                  </td>
                  <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap text-[11px]">
                    {formatTimestamp(r.generatedAt)}
                  </td>
                  <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">{r.generatedBy}</td>
                  <td className="py-2.5 px-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      {(r.reviewStatus || 'DRAFT') === 'DRAFT' && (
                        <Button
                          variant="ghost"
                          size="xs"
                          isLoading={reviewMutation.isPending}
                          onClick={() => reviewMutation.mutate(r.id)}
                        >
                          Mark Reviewed
                        </Button>
                      )}
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() => handleDownload(r)}
                        leftIcon={<Download className="w-3 h-3" />}
                      >
                        Export
                      </Button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Generate Report Modal */}
      <Modal
        isOpen={generateModalOpen}
        onClose={() => setGenerateModalOpen(false)}
        title="GENERATE COMPLIANCE & SECURITY REPORT"
        subtitle="Compile synchronized telemetry, AI triage, and audit provenance."
      >
        <div className="space-y-4 font-mono text-xs">
          <div>
            <label className="text-slate-300 font-semibold block mb-1">
              Select Report Type ({reportCatalog?.length || 18} enterprise templates)
            </label>
            <select
              value={reportType}
              onChange={(e) => setReportType(e.target.value)}
              className="w-full bg-[#080d17] border border-[#1f2d47] text-slate-100 p-2 rounded text-xs"
            >
              {(reportCatalog && reportCatalog.length > 0
                ? reportCatalog
                : [
                    { type: 'POSTURE', name: 'Security Posture Summary' },
                    { type: 'INCIDENT', name: 'Incident Summary & Root Cause' },
                    { type: 'EXECUTIVE_SUMMARY', name: 'Executive SOC Posture Summary' },
                    { type: 'ALERT_METRICS', name: 'Alert Volume & Triage Metrics' },
                    { type: 'SLA_COMPLIANCE', name: 'SLA & MTTR Compliance Audit' },
                    { type: 'FORENSIC_CHAIN_OF_CUSTODY', name: 'DFIR Evidence Chain of Custody' },
                    { type: 'MITRE_COVERAGE', name: 'MITRE ATT&CK Coverage Gap' },
                    { type: 'COMPLIANCE', name: 'Regulatory Compliance Mapping' },
                  ]
              ).map((item: any) => (
                <option key={item.type} value={item.type}>
                  {item.type} — {item.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="text-slate-300 font-semibold block mb-1">Export Format (5 Supported Formats)</label>
            <div className="flex flex-wrap gap-2">
              {(['PDF', 'CSV', 'JSON', 'HTML', 'DOCX'] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => setFileFormat(fmt)}
                  className={cn(
                    'px-3 py-1.5 rounded border text-xs',
                    fileFormat === fmt
                      ? 'bg-cyan-500/20 border-cyan-500 text-cyan-300 font-bold'
                      : 'bg-[#080d17] border-[#182235] text-slate-400'
                  )}
                >
                  {fmt}
                </button>
              ))}
            </div>
          </div>

          <label className="flex items-center gap-2 text-slate-300">
            <input type="checkbox" checked={asyncWorker} onChange={(e) => setAsyncWorker(e.target.checked)} />
            Generate asynchronously via background worker & poll live status
          </label>

          <div>
            <label className="text-slate-300 font-semibold block mb-1">Report Title / Description</label>
            <input
              value={reportTitle}
              onChange={(e) => setReportTitle(e.target.value)}
              placeholder="e.g. Q3 2026 Executive Threat & Posture Briefing"
              className="w-full bg-[#080d17] border border-[#1f2d47] text-slate-100 p-2 rounded text-xs focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="border-t border-[#182235] pt-3 flex items-center justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setGenerateModalOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              isLoading={generateMutation.isPending}
              onClick={() => generateMutation.mutate(reportType)}
            >
              Compile & Sign Report
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
};
