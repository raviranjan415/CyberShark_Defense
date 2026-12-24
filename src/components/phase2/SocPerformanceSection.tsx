import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { connectorsApi } from '../../services/api/connectors';
import { Card } from '../ui/Card';
import { Cpu, Clock, CheckCircle2, Activity, RefreshCw, ShieldCheck } from 'lucide-react';

export const SocPerformanceSection: React.FC = () => {
  const [showFormulas, setShowFormulas] = useState(false);

  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ['soc-performance-metrics'],
    queryFn: connectorsApi.getSocPerformance,
    refetchInterval: 20000,
    retry: false,
  });

  const fmtMin = (val: number | null | undefined) => (val == null ? 'N/A' : `${val.toFixed(1)}m`);
  const fmtPct = (val: number | null | undefined) => (val == null ? 'N/A' : `${val.toFixed(1)}%`);

  return (
    <Card
      title="ENTERPRISE SOC PERFORMANCE, SLA & HOST TELEMETRY"
      subtitle="Live MTTD / MTTA / MTTI / MTTR timing, source coverage, evidence integrity, and system resource metrics"
      action={
        <div className="flex items-center gap-2 font-mono text-[11px]">
          <button
            onClick={() => setShowFormulas((v) => !v)}
            className="px-2 py-0.5 rounded bg-[#121b2f] border border-[#1f2d47] text-indigo-300 hover:text-white"
          >
            {showFormulas ? 'Hide Formulas' : 'Metric Formulas'}
          </button>
          <button
            onClick={() => refetch()}
            className="px-2 py-0.5 rounded bg-[#121b2f] border border-[#1f2d47] text-cyan-300 hover:text-white inline-flex items-center gap-1"
          >
            <RefreshCw className="w-3 h-3" /> Sync
          </button>
        </div>
      }
    >
      {isLoading ? (
        <div className="text-xs font-mono text-slate-400">Calculating SOC performance telemetry...</div>
      ) : isError || !data ? (
        <div className="text-xs font-mono text-amber-300">Unable to load SOC performance metrics.</div>
      ) : (
        <div className="space-y-3 font-mono text-xs">
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2.5">
            <div className="bg-[#080d17] border border-[#182235] rounded p-2.5">
              <div className="text-[10px] text-slate-400 flex items-center gap-1"><Clock className="w-3 h-3 text-cyan-400" /> MTTD</div>
              <div className="text-sm font-bold text-cyan-300 mt-0.5">{fmtMin(data.mttdMinutes)}</div>
            </div>
            <div className="bg-[#080d17] border border-[#182235] rounded p-2.5">
              <div className="text-[10px] text-slate-400">MTTA</div>
              <div className="text-sm font-bold text-slate-100 mt-0.5">{fmtMin(data.mttaMinutes)}</div>
            </div>
            <div className="bg-[#080d17] border border-[#182235] rounded p-2.5">
              <div className="text-[10px] text-slate-400">MTTI</div>
              <div className="text-sm font-bold text-slate-100 mt-0.5">{fmtMin(data.mttiMinutes)}</div>
            </div>
            <div className="bg-[#080d17] border border-[#182235] rounded p-2.5">
              <div className="text-[10px] text-slate-400">MTTR (RESPOND)</div>
              <div className="text-sm font-bold text-indigo-300 mt-0.5">{fmtMin(data.mttrRespondMinutes)}</div>
            </div>
            <div className="bg-[#080d17] border border-[#182235] rounded p-2.5">
              <div className="text-[10px] text-slate-400">MTTR (RESOLVE)</div>
              <div className="text-sm font-bold text-emerald-300 mt-0.5">{fmtMin(data.mttrResolveMinutes)}</div>
            </div>
            <div className="bg-[#080d17] border border-[#182235] rounded p-2.5">
              <div className="text-[10px] text-slate-400 flex items-center gap-1"><CheckCircle2 className="w-3 h-3 text-emerald-400" /> SLA MET</div>
              <div className="text-sm font-bold text-emerald-400 mt-0.5">{fmtPct(data.slaCompliancePct)}</div>
            </div>
            <div className="bg-[#080d17] border border-[#182235] rounded p-2.5">
              <div className="text-[10px] text-slate-400">SOURCE COV</div>
              <div className="text-sm font-bold text-cyan-300 mt-0.5">{fmtPct(data.sourceCoveragePct)}</div>
            </div>
            <div className="bg-[#080d17] border border-[#182235] rounded p-2.5">
              <div className="text-[10px] text-slate-400 flex items-center gap-1"><ShieldCheck className="w-3 h-3 text-emerald-400" /> EVIDENCE HASH</div>
              <div className="text-sm font-bold text-emerald-300 mt-0.5">{fmtPct(data.evidenceIntegrityPct)}</div>
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5 bg-[#080d17] border border-[#182235] rounded p-3 text-[11px]">
            <div className="flex items-center gap-1.5 text-slate-300">
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
              Alert→Inc: <strong>{fmtPct(data.alertToIncidentConversionPct)}</strong>
            </div>
            <div className="text-slate-300">FP Rate: <strong>{fmtPct(data.falsePositiveRatePct)}</strong></div>
            <div className="text-slate-300">SOAR Success: <strong>{fmtPct(data.automationSuccessRatePct)}</strong></div>
            <div className="text-slate-300">
              Sources: <strong className="text-emerald-300">{data.healthySourcesCount}</strong> healthy /{' '}
              <strong className="text-amber-300">{data.delayedSourcesCount}</strong> delayed /{' '}
              <strong className="text-red-300">{data.missingSourcesCount}</strong> silent
            </div>
            <div className="text-slate-300 flex items-center gap-1">
              <Cpu className="w-3.5 h-3.5 text-indigo-400" />
              CPU <strong>{data.systemPerformance?.cpuPercent ?? 0}%</strong> · RAM{' '}
              <strong>{data.systemPerformance?.memoryRssMb ?? 0}MB</strong> · Queue{' '}
              <strong>{data.systemPerformance?.queueBacklog ?? 0}</strong>
            </div>
          </div>

          {showFormulas && data.formulas && (
            <div className="bg-[#080d17] border border-indigo-900/50 rounded p-3 space-y-1 text-[10px] text-slate-300">
              <div className="font-bold text-indigo-300 uppercase mb-1">Verified Telemetry Computation Formulas</div>
              {Object.entries(data.formulas).map(([k, formula]) => (
                <div key={k} className="flex flex-wrap gap-2">
                  <span className="text-cyan-300 w-48">{k}:</span>
                  <span className="text-slate-400">{String(formula)}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </Card>
  );
};
