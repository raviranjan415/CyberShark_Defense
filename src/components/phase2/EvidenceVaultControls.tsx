import React, { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { evidenceApi } from '../../services/api/evidence';
import { Button } from '../ui/Button';
import { Upload, Link2, Download, CheckCircle2, ShieldAlert } from 'lucide-react';

export const EvidenceVaultControls: React.FC<{ selectedEvidenceId?: string }> = ({ selectedEvidenceId }) => {
  const qc = useQueryClient();
  const [file, setFile] = useState<File | null>(null);
  const [caseId, setCaseId] = useState('');
  const [summary, setSummary] = useState('');
  const [targetEvidenceId, setTargetEvidenceId] = useState(selectedEvidenceId || '');
  const [accessLink, setAccessLink] = useState<{ evidenceId: string; token: string; expiresAt: string } | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const uploadMut = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error('Select a forensic artifact file first.');
      const form = new FormData();
      form.append('file', file);
      if (caseId.trim()) form.append('caseId', caseId.trim());
      if (summary.trim()) form.append('summary', summary.trim());
      form.append('sourceType', 'ANALYST_UPLOAD');
      return evidenceApi.uploadEvidenceFile(form);
    },
    onSuccess: (ev: any) => {
      setFile(null);
      setSummary('');
      setTargetEvidenceId(ev.id || '');
      setStatusMsg(`Uploaded & vaulted ${ev.id} (SHA-256: ${String(ev.contentHashSha256 || '').slice(0, 16)}...)`);
      setErrorMsg(null);
      qc.invalidateQueries({ queryKey: ['evidence-inventory'] });
    },
    onError: (e: any) => setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Evidence upload failed')),
  });

  const linkMut = useMutation({
    mutationFn: () => {
      const id = targetEvidenceId.trim() || selectedEvidenceId || '';
      if (!id) throw new Error('Enter an Evidence ID to mint an expiring access link.');
      return evidenceApi.createAccessLink(id, { expiresInMinutes: 15, maxDownloads: 3 });
    },
    onSuccess: (res) => {
      setAccessLink(res);
      setErrorMsg(null);
      setStatusMsg(`Minted expiring read-only download token for ${res.evidenceId}`);
    },
    onError: (e: any) => setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to generate access link')),
  });

  const handleTokenDownload = async () => {
    if (!accessLink) return;
    try {
      const { blob, sha256 } = await evidenceApi.downloadEvidenceByToken(accessLink.evidenceId, accessLink.token);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${accessLink.evidenceId}.bin`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      setStatusMsg(`Downloaded ${accessLink.evidenceId} (SHA-256 verified: ${sha256 || 'ok'})`);
      setErrorMsg(null);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Download blocked by vault integrity check'));
    }
  };

  return (
    <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg p-4 space-y-3 font-mono text-xs">
      <div className="text-slate-100 font-bold uppercase tracking-wider flex items-center gap-2">
        <Upload className="w-4 h-4 text-cyan-400" />
        READ-ONLY FORENSIC VAULT UPLOAD & EXPIRING CUSTODY LINKS
      </div>

      {statusMsg && (
        <div className="p-2 bg-emerald-950/40 border border-emerald-800/70 rounded text-emerald-200 flex items-center gap-1.5">
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> <span>{statusMsg}</span>
        </div>
      )}
      {errorMsg && (
        <div className="p-2 bg-red-950/50 border border-red-800 rounded text-red-200 flex items-center gap-1.5">
          <ShieldAlert className="w-3.5 h-3.5 text-red-400" /> <span>{errorMsg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
          <div className="text-[10px] text-slate-400 uppercase font-bold">Streaming Upload to Read-Only Vault</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <input
              type="file"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              className="text-[11px] text-slate-300 bg-[#0e1526] border border-[#1f2d47] rounded p-1"
            />
            <input
              value={caseId}
              onChange={(e) => setCaseId(e.target.value)}
              placeholder="Case / Incident ID (optional)"
              className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
            />
          </div>
          <div className="flex gap-2">
            <input
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="Artifact description..."
              className="flex-1 bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
            />
            <Button variant="primary" size="xs" isLoading={uploadMut.isPending} disabled={!file} onClick={() => uploadMut.mutate()} leftIcon={<Upload className="w-3 h-3" />}>
              Vault File
            </Button>
          </div>
        </div>

        <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
          <div className="text-[10px] text-slate-400 uppercase font-bold">Expiring Hash-Verified Download Token</div>
          <div className="flex gap-2">
            <input
              value={targetEvidenceId}
              onChange={(e) => setTargetEvidenceId(e.target.value)}
              placeholder="Evidence ID (e.g. EVD-...)"
              className="flex-1 bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1 text-slate-200"
            />
            <Button variant="secondary" size="xs" isLoading={linkMut.isPending} onClick={() => linkMut.mutate()} leftIcon={<Link2 className="w-3 h-3" />}>
              Mint Link (15m)
            </Button>
          </div>
          {accessLink && (
            <div className="flex items-center justify-between gap-2 p-2 bg-[#0e1526] border border-cyan-800/60 rounded text-[11px]">
              <span className="text-cyan-300 truncate">Token ready (exp: {new Date(accessLink.expiresAt).toLocaleTimeString()})</span>
              <Button variant="primary" size="xs" onClick={handleTokenDownload} leftIcon={<Download className="w-3 h-3" />}>
                Download Verified File
              </Button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
