import React from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { evidenceApi } from '../../services/api/evidence';
import { TrustScoreCard } from '../../components/evidence/TrustScoreCard';
import { ProvenanceChain } from '../../components/evidence/ProvenanceChain';
import { IntegrityStatusBadge } from '../../components/evidence/IntegrityStatusBadge';
import { TechnicalId } from '../../components/security/TechnicalId';
import { LoadingSpinner, ErrorState } from '../../components/ui/LoadingStates';
import { formatTimestamp } from '../../utils/formatters';
import {
  FileCheck2,
  ArrowLeft,
  Key,
  ShieldCheck,
  Globe,
  Clock,
  Layers,
  GitCompare,
  Code,
  Share2,
} from 'lucide-react';

export const EvidenceDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const { data: evidence, isLoading } = useQuery({
    queryKey: ['evidence-detail', id],
    queryFn: () => evidenceApi.getEvidenceById(id || 'EV-10234'),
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

  return (
    <div className="space-y-4">
      {/* Header Profile Box */}
      <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg space-y-3">
        <div className="flex items-center justify-between">
          <Link
            to="/evidence"
            className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:text-cyan-300"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Evidence Ledger</span>
          </Link>

          <Link
            to="/evidence-graph"
            className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:underline"
          >
            <Share2 className="w-3.5 h-3.5" />
            <span>Inspect in Relationship Graph</span>
          </Link>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-[#182235] pt-3">
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-cyan-950/60 border border-cyan-800/80 rounded-lg text-cyan-400">
              <FileCheck2 className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold font-mono text-cyan-400">{evidence.id}</h1>
                <span className="text-[10px] font-mono px-2 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded font-semibold">
                  {evidence.sourceType}
                </span>
                <IntegrityStatusBadge verified={evidence.integrityVerified} />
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
      </div>

      {/* 9-Dimensional Trust Score Component */}
      <TrustScoreCard
        overallScore={evidence.trustScore}
        dimensions={evidence.trustDimensions}
        verified={evidence.integrityVerified}
      />

      {/* Technical Metadata & Scope Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono text-xs">
        {/* Spatial & Temporal Scope */}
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

        {/* Cross-Source Correlation */}
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
              Cross-Source Agreement & Validation
            </h3>
            <span className="text-[10px] text-slate-500">
              {evidence.crossSourceMatches.length} Independent Matches
            </span>
          </div>

          {evidence.crossSourceMatches.length === 0 ? (
            <div className="p-4 bg-[#080d17] rounded border border-[#182235] text-slate-500 text-xs">
              Primary sensor detection with zero peer conflict detected.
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

          {/* Cryptographic Content Hash */}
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
        steps={evidence.provenanceHistory}
        contentHash={evidence.contentHashSha256}
      />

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
