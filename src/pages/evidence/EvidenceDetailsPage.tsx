import React, { useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { evidenceApi, EvidenceIntegrityVerificationResult } from '../../services/api/evidence';
import { TrustScoreCard } from '../../components/evidence/TrustScoreCard';
import { ProvenanceChain } from '../../components/evidence/ProvenanceChain';
import { IntegrityStatusBadge } from '../../components/evidence/IntegrityStatusBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, ErrorState } from '../../components/ui/LoadingStates';
import { formatTimestamp } from '../../utils/formatters';
import {
  FileCheck2,
  ArrowLeft,
  Key,
  ShieldCheck,
  ShieldAlert,
  Code,
  Share2,
  ArrowRightLeft,
  CheckCircle2,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const EvidenceDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [verifyResult, setVerifyResult] = useState<EvidenceIntegrityVerificationResult | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [previousCustodian, setPreviousCustodian] = useState('CyberShark DFIR Collector');
  const [newCustodian, setNewCustodian] = useState('');
  const [transferNotes, setTransferNotes] = useState('');
  const [transferFeedback, setTransferFeedback] = useState<string | null>(null);

  const { data: evidence, isLoading } = useQuery({
    queryKey: ['evidence-detail', id],
    queryFn: () => evidenceApi.getEvidenceById(id || 'EV-10234'),
  });

  const { data: custodyData } = useQuery({
    queryKey: ['evidence-custody', id],
    queryFn: () => evidenceApi.getCustodyChain(id || 'EV-10234'),
    enabled: Boolean(id),
    retry: false,
  });

  const verifyMutation = useMutation({
    mutationFn: () => evidenceApi.verifyEvidenceIntegrity(evidence!.id),
    onSuccess: (res) => {
      setVerifyError(null);
      setVerifyResult(res);
      queryClient.invalidateQueries({ queryKey: ['evidence-detail', id] });
      queryClient.invalidateQueries({ queryKey: ['evidence-custody', id] });
    },
    onError: (err: any) => {
      setVerifyError(
        String(err?.response?.data?.detail || err?.message || 'Integrity verification failed')
      );
    },
  });

  const transferMutation = useMutation({
    mutationFn: () =>
      evidenceApi.transferCustody(evidence!.id, {
        previousCustodian: previousCustodian.trim() || 'Active Custodian',
        newCustodian: newCustodian.trim(),
        notes: transferNotes.trim() || 'Custody handoff recorded in CyberShark DFIR Ledger',
      }),
    onSuccess: () => {
      setTransferFeedback(`Transferred custody to ${newCustodian.trim()}`);
      setNewCustodian('');
      setTransferNotes('');
      queryClient.invalidateQueries({ queryKey: ['evidence-custody', id] });
      queryClient.invalidateQueries({ queryKey: ['evidence-detail', id] });
    },
    onError: (err: any) => {
      setVerifyError(
        String(err?.response?.data?.detail || err?.message || 'Custody transfer failed')
      );
    },
  });

  if (isLoading) {
    return <LoadingSpinner size="lg" text={`Verifying cryptographic hash for ${id}...`} />;
  }

  if (!evidence) {
    return (
      <ErrorState
        title="Evidence Record Not Found"
        message={`No evidence artifact matching ID ${id} was found in the provenance ledger.`}
        onRetry={() => navigate('/evidence')}
      />
    );
  }

  const effectiveIntegrityValid =
    verifyResult?.integrity_valid ??
    verifyResult?.verified ??
    custodyData?.integrity_valid ??
    evidence.integrity_valid ??
    evidence.integrityVerified;

  const custodyEntries = custodyData?.chainOfCustody || evidence.chainOfCustody || [];

  const provenanceSteps =
    custodyEntries.length > 0
      ? custodyEntries.map((entry) => ({
          step: entry.newCustodian
            ? `${entry.action} (${entry.previousCustodian || 'Origin'} → ${entry.newCustodian})`
            : entry.action,
          actor: entry.actorRole ? `${entry.actor} (${entry.actorRole})` : entry.actor,
          timestamp: entry.timestamp,
          signature: entry.hashSha256 || evidence.contentHashSha256,
        }))
      : evidence.provenanceHistory;

  return (
    <div className="space-y-4">
      {/* Header Profile Box */}
      <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Link
            to="/evidence"
            className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:text-cyan-300"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Evidence Ledger</span>
          </Link>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="primary"
              size="xs"
              isLoading={verifyMutation.isPending}
              onClick={() => verifyMutation.mutate()}
              leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
            >
              Verify SHA-256 Integrity
            </Button>
            <Link
              to={`/evidence-graph${evidence.associatedIncidents?.[0] ? `?incidentId=${encodeURIComponent(evidence.associatedIncidents[0])}` : ''}`}
              className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:underline px-2 py-1"
            >
              <Share2 className="w-3.5 h-3.5" />
              <span>Inspect in Attack Graph</span>
            </Link>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-[#182235] pt-3">
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-cyan-950/60 border border-cyan-800/80 rounded-lg text-cyan-400">
              <FileCheck2 className="w-6 h-6" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-base font-bold font-mono text-cyan-400">{evidence.id}</h1>
                <span className="text-[10px] font-mono px-2 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded font-semibold">
                  {evidence.sourceType}
                </span>
                <IntegrityStatusBadge
                  verified={effectiveIntegrityValid}
                  showHash
                  hash={evidence.contentHashSha256}
                />
              </div>
              <p className="text-xs text-slate-300 mt-1 font-sans font-medium">
                {evidence.summary}
              </p>
            </div>
          </div>

          <div className="text-right font-mono text-xs text-slate-400 space-y-0.5">
            <div>Collected: {formatTimestamp(evidence.timestamp)}</div>
            <div>Ledger Version: v{evidence.version}.0</div>
          </div>
        </div>

        {verifyError && (
          <div className="p-2.5 bg-red-950/60 border border-red-800 rounded font-mono text-xs text-red-200">
            {verifyError}
          </div>
        )}

        {verifyResult && (
          <div
            className={cn(
              'p-3 rounded border font-mono text-xs space-y-1',
              effectiveIntegrityValid
                ? 'bg-emerald-950/40 border-emerald-800/80 text-emerald-200'
                : 'bg-red-950/60 border-red-800/80 text-red-200'
            )}
          >
            <div className="flex items-center gap-2 font-bold">
              {effectiveIntegrityValid ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-4 h-4 text-red-400" />
              )}
              <span>
                Cryptographic Verification Result:{' '}
                {verifyResult.verificationStatus || (effectiveIntegrityValid ? 'VERIFIED' : 'TAMPERED')}
              </span>
            </div>
            <div className="text-[11px] break-all text-slate-300">
              Expected SHA-256: {verifyResult.expectedSha256 || evidence.contentHashSha256}
            </div>
            <div className="text-[11px] break-all text-slate-300">
              Computed SHA-256: {verifyResult.computedSha256 || verifyResult.hash}
            </div>
          </div>
        )}
      </div>

      {/* 9-Dimensional Trust Score Component */}
      <TrustScoreCard
        overallScore={verifyResult?.trustScore ?? evidence.trustScore}
        dimensions={evidence.trustDimensions}
        verified={effectiveIntegrityValid}
      />

      {/* Technical Metadata & Scope Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono text-xs">
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
          <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
            Operational Scope & Access Policy
          </h3>
          <div className="space-y-2 text-xs">
            <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
              <span className="text-slate-500 text-[10px] block uppercase">Spatial Scope</span>
              <span className="text-slate-200 font-sans">{evidence.spatialScope}</span>
            </div>
            <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
              <span className="text-slate-500 text-[10px] block uppercase">Temporal Window</span>
              <span className="text-slate-200">{evidence.temporalScope}</span>
            </div>
            <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
              <span className="text-slate-500 text-[10px] block uppercase">Collection Method</span>
              <span className="text-slate-200 font-sans">{evidence.collectionMethod}</span>
            </div>
            <div className="bg-[#080d17] p-2.5 rounded border border-[#182235]">
              <span className="text-slate-500 text-[10px] block uppercase">Access & Governance Policy</span>
              <span className="text-indigo-300 font-bold">{evidence.accessPolicy}</span>
            </div>
          </div>
        </div>

        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
              Cross-Source Agreement & Hash Seal
            </h3>
            <span className="text-[10px] text-slate-500">
              {evidence.crossSourceMatches.length} Independent Matches
            </span>
          </div>

          {evidence.crossSourceMatches.length === 0 ? (
            <div className="p-4 bg-[#080d17] rounded border border-[#182235] text-slate-500 text-xs">
              Primary sensor capture with zero conflicting peer records.
            </div>
          ) : (
            <div className="space-y-2">
              {evidence.crossSourceMatches.map((match) => (
                <div
                  key={match.evidenceId}
                  className="p-3 bg-[#080d17] border border-[#182235] rounded flex items-center justify-between"
                >
                  <div>
                    <span className="font-semibold text-slate-200 block font-sans">
                      {match.sourceName}
                    </span>
                    <Link
                      to={`/evidence/${match.evidenceId}`}
                      className="text-cyan-400 hover:underline text-[11px] block mt-0.5"
                    >
                      Cross Evidence: {match.evidenceId}
                    </Link>
                  </div>
                  <div className="text-right">
                    <span className="text-emerald-400 font-bold">{match.matchScore}% Match</span>
                    <span className="text-[10px] text-slate-500 block">Corroborated</span>
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="bg-[#080d17] p-3 rounded border border-cyan-900/40 space-y-1 mt-2">
            <div className="flex items-center gap-1.5 text-cyan-400 font-bold text-[10px] uppercase">
              <Key className="w-3.5 h-3.5" />
              <span>Immutable Content SHA-256 Digest</span>
            </div>
            <span className="text-slate-300 break-all text-[11px] block">
              {evidence.contentHashSha256}
            </span>
          </div>
        </div>
      </div>

      {/* Immutable Provenance Chain Visualizer */}
      <ProvenanceChain
        steps={provenanceSteps}
        contentHash={evidence.contentHashSha256}
      />

      {/* Interactive Chain of Custody Ledger & Transfer Control */}
      <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-4 font-mono text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
          <div className="flex items-center gap-2 text-slate-200">
            <ArrowRightLeft className="w-4 h-4 text-cyan-400" />
            <h3 className="text-xs font-semibold uppercase tracking-wider">
              DFIR CHAIN OF CUSTODY LOG ({custodyEntries.length} EVENTS)
            </h3>
          </div>
          {transferFeedback && (
            <span className="text-emerald-400 text-[11px]">{transferFeedback}</span>
          )}
        </div>

        {custodyEntries.length > 0 && (
          <div className="space-y-2 max-h-60 overflow-y-auto">
            {custodyEntries.map((entry) => (
              <div
                key={entry.id}
                className="p-2.5 bg-[#080d17] border border-[#182235] rounded flex flex-wrap items-center justify-between gap-2"
              >
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="text-cyan-300 font-bold">{entry.action}</span>
                    <span className="text-slate-400">by {entry.actor}</span>
                    {entry.newCustodian && (
                      <span className="text-amber-300">
                        ({entry.previousCustodian || 'Origin'} → {entry.newCustodian})
                      </span>
                    )}
                  </div>
                  {entry.notes && (
                    <div className="text-[11px] text-slate-400 font-sans">{entry.notes}</div>
                  )}
                </div>
                <div className="text-right text-[10px] text-slate-500">
                  <div>{formatTimestamp(entry.timestamp)}</div>
                  <div className={entry.verificationPassed === false ? 'text-red-400' : 'text-emerald-400'}>
                    {entry.verificationPassed === false ? 'CHECK FAILED' : 'HASH SEALED'}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (newCustodian.trim()) transferMutation.mutate();
          }}
          className="grid grid-cols-1 md:grid-cols-4 gap-2 pt-2 border-t border-[#182235]"
        >
          <input
            value={previousCustodian}
            onChange={(e) => setPreviousCustodian(e.target.value)}
            placeholder="Previous Custodian"
            className="bg-[#080d17] border border-[#1f2d47] rounded px-2.5 py-1.5 text-xs text-slate-200"
          />
          <input
            value={newCustodian}
            onChange={(e) => setNewCustodian(e.target.value)}
            placeholder="New Custodian (e.g. L3 Lead / Legal) *"
            required
            className="bg-[#080d17] border border-[#1f2d47] rounded px-2.5 py-1.5 text-xs text-slate-200"
          />
          <input
            value={transferNotes}
            onChange={(e) => setTransferNotes(e.target.value)}
            placeholder="Handoff justification / notes"
            className="bg-[#080d17] border border-[#1f2d47] rounded px-2.5 py-1.5 text-xs text-slate-200"
          />
          <Button
            type="submit"
            size="xs"
            variant="secondary"
            isLoading={transferMutation.isPending}
            leftIcon={<ArrowRightLeft className="w-3 h-3" />}
          >
            Record Custody Transfer
          </Button>
        </form>
      </div>

      {/* Raw Payload Sample */}
      <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-2">
        <div className="flex items-center gap-2 text-slate-200">
          <Code className="w-4 h-4 text-cyan-400" />
          <h3 className="text-xs font-semibold uppercase tracking-wider font-mono">
            Raw Telemetry Payload Sample
          </h3>
        </div>
        <pre className="bg-[#080d17] border border-[#182235] rounded p-3 text-[11px] text-cyan-300 font-mono overflow-x-auto whitespace-pre-wrap">
          {evidence.rawPayloadSample}
        </pre>
      </div>
    </div>
  );
};
